package alert

import (
	"context"
	"fmt"
	"time"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
)

// An Alert reads OK when the thing it watches is fine, and also when nobody is measuring it: a
// collector that stopped, an exporter that fails and a metric that is gone all leave a window with
// no rows or points, which an `above` rule reads as 0. So an incident closes as recovered only with
// EVIDENCE that data arrived in every piece of the recovery time, asked of HyperDX in the pass that
// has a candidate (incident.Recovered.Evidence).
//
// The evidence is NOT the Alert's own query: for a log or span alert 0 matching rows is the healthy
// case. It is the rows of the same source that spec.evidenceWhere names as proof of collection, or,
// when that is empty, every row of the source; for a metric, the points of the same metric name
// without the Alert's labels. A metric that is not there at all is no evidence. The limit: a source
// holds several streams that reach it by different ways (container logs through the node collectors,
// events through the deployment collector, OTLP logs from programs), so without evidenceWhere a
// stream that still arrives vouches for one that has stopped; and when only ONE node's collector
// fails, the other nodes' rows still match even with it.

// evidencePiece is the length of one piece of the judged window and the recovery time: the Alert's
// interval, at least 5 minutes (a 1-minute alert gets 5-minute pieces, or its incidents would
// practically never close) and at most 15, so a 1d alert's window is about a hundred pieces in one question.
func evidencePiece(a *v1alpha1.Alert) (time.Duration, string) {
	switch d := a.IntervalDuration(); {
	case d >= 15*time.Minute:
		return 15 * time.Minute, "15m"
	default:
		return 5 * time.Minute, "5m"
	}
}

// evidenceMin is the least that is looked at, however short the window and the recovery are.
const evidenceMin = time.Hour

// evidenceLag is the newest time left out of the question: data can still be on its way there.
const evidenceLag = 2 * time.Minute

// evidenceFrom is where the evidence begins: the LATER of stateSince (rounded down to the interval,
// because HyperDX judges aligned windows) less one evaluation span
// (interval times consecutiveWindows, WarmupSpan) and now less the recovery time (at most recovered)
// less TWO spans; at least an hour before now. An alert judged over a day is not vouched for by its
// last hour: collection down from 00:00 to 22:00 reads OK at midnight, and the incident must not
// close at 01:00. And an alert OK for three days, judged at 00:00 over the day before, has its latest
// judged window from 36 to 12 hours ago when it is 12:00: two spans back always cover it, and the
// question stays bounded however long the alert has been OK.
func evidenceFrom(a *v1alpha1.Alert, since, at time.Time, recovered time.Duration) time.Time {
	span := a.WarmupSpan()
	// HyperDX judges aligned windows: the window that gave the OK began at the interval boundary
	// at or before stateSince, so the evidence starts there, not at stateSince itself.
	from := since.Truncate(a.IntervalDuration()).Add(-span)
	if recovered <= 0 || at.Sub(since) < recovered {
		recovered = at.Sub(since)
	}
	if bound := at.Add(-recovered - 2*span); bound.After(from) {
		from = bound
	}
	if hour := at.Add(-evidenceMin); hour.Before(from) {
		return hour
	}
	return from
}

// bucketReader is the part of the HyperDX client the evidence reads.
type bucketReader interface {
	GroupBuckets(ctx context.Context, source map[string]any, sel hyperdx.Select, granularity string, start, end time.Time) ([]hyperdx.Bucket, error)
}

// evidenceQuery is what an Alert's evidence asks of HyperDX.
type evidenceQuery struct {
	read   bucketReader
	source map[string]any
	// sel counts all rows of a source, or aggregates the points of one metric name, never filtered.
	sel         hyperdx.Select
	metric      bool
	piece       time.Duration
	granularity string
}

// evidence is the question for a.
func (e *external) evidence(a *v1alpha1.Alert) *evidenceQuery {
	return newEvidenceQuery(e.hdx, a, e.tileSource, e.sel)
}

// newEvidenceQuery builds the question for a, whose tile aggregates tile over source: a metric
// Alert's source is the metric source and its select names the metric, any other Alert's is its
// rows' source.
func newEvidenceQuery(read bucketReader, a *v1alpha1.Alert, source map[string]any, tile hyperdx.Select) *evidenceQuery {
	piece, name := evidencePiece(a)
	q := &evidenceQuery{read: read, source: source, piece: piece, granularity: name}
	if a.IsMetric() {
		fn := tile.AggFn
		if fn == "increase" { // a counter's increase is judged on its sum: the same points
			fn = "sum"
		}
		q.sel = hyperdx.Select{AggFn: fn, Level: tile.Level, MetricName: tile.MetricName, MetricType: tile.MetricType}
		q.metric = true
		return q
	}
	// A row alert's evidence is the rows its author names as proof of collection (evidenceWhere),
	// every row of the source when none; never the alert's own where.
	q.sel = hyperdx.CountSelect(a.Spec.EvidenceWhere)
	return q
}

// check is nil when every piece from `from` (the start of the judged window, see evidenceFrom) to
// the newest complete piece before at less evidenceLag has data. A piece with none, a read that
// fails and a timeout are an error that says which: the incident stays open.
func (q *evidenceQuery) check(ctx context.Context, from, at time.Time) error {
	return q.checkSince(ctx, from, at, time.Time{})
}

// checkSince is check, and when since is not zero (the instant the Alert turned OK) it also needs at
// least ONE complete piece that begins at or after since to have data, whatever the recovery time is:
// a recoveredAfter shorter than one piece plus the lag would otherwise be judged only on pieces from
// before the recovery, which a collector that stopped meanwhile still fills. A short recoveredAfter
// then simply waits about one piece and the lag longer.
func (q *evidenceQuery) checkSince(ctx context.Context, from, at, since time.Time) error {
	if q == nil || q.read == nil || q.source == nil {
		return fmt.Errorf("no source to read the evidence from")
	}
	end := at.Add(-evidenceLag).UTC().Truncate(q.piece)
	n := int((end.Sub(from) + q.piece - 1) / q.piece)
	if n < 1 {
		n = 1
	}
	start := end.Add(-time.Duration(n) * q.piece)
	buckets, err := q.read.GroupBuckets(ctx, q.source, q.sel, q.granularity, start, end)
	if err != nil {
		return fmt.Errorf("the question to HyperDX failed (%v)", err)
	}
	have := map[time.Time]hyperdx.Bucket{}
	for _, b := range buckets {
		have[b.Start.UTC()] = b
	}
	what := "rows"
	if q.metric {
		what = "points of " + q.sel.MetricName
	}
	after := since.IsZero()
	for i := 0; i < n; i++ {
		s := start.Add(time.Duration(i) * q.piece)
		b, ok := have[s]
		if !ok || !b.Has || (!q.metric && b.Value <= 0) {
			return fmt.Errorf("no %s from %s to %s", what, s.Format(time.RFC3339), s.Add(q.piece).Format(time.RFC3339))
		}
		if !s.Before(since) {
			after = true
		}
	}
	if !after {
		return fmt.Errorf("no complete %s piece has begun since the alert turned OK at %s yet (the newest judged one began %s)",
			q.piece, since.UTC().Format(time.RFC3339), start.Add(time.Duration(n-1)*q.piece).Format(time.RFC3339))
	}
	return nil
}
