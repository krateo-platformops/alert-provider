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

// evidencePiece is the length of one piece of the recovery time: the Alert's interval, at most 15
// minutes, at least a minute.
func evidencePiece(a *v1alpha1.Alert) (time.Duration, string) {
	switch d := a.IntervalDuration(); {
	case d >= 15*time.Minute:
		return 15 * time.Minute, "15m"
	case d >= 5*time.Minute:
		return 5 * time.Minute, "5m"
	default:
		return time.Minute, "1m"
	}
}

// evidenceSpan is the most of the recovery time that is looked at: the last hour.
const evidenceSpan = time.Hour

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

// check is nil when every piece of the recovery time before at has data: the last min(at-since, 1h)
// in whole pieces, ending at the last piece that is complete. A piece with none, a read that fails
// and a timeout are an error that says which: the incident stays open.
func (q *evidenceQuery) check(ctx context.Context, since, at time.Time) error {
	if q == nil || q.read == nil || q.source == nil {
		return fmt.Errorf("no source to read the evidence from")
	}
	span := min(at.Sub(since), evidenceSpan)
	n := int((span + q.piece - 1) / q.piece)
	if n < 1 {
		n = 1
	}
	end := at.UTC().Truncate(q.piece)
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
	for i := 0; i < n; i++ {
		s := start.Add(time.Duration(i) * q.piece)
		b, ok := have[s]
		if !ok || !b.Has || (!q.metric && b.Value <= 0) {
			return fmt.Errorf("no %s from %s to %s", what, s.Format(time.RFC3339), s.Add(q.piece).Format(time.RFC3339))
		}
	}
	return nil
}
