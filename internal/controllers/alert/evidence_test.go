package alert

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
)

// fakeBuckets answers GroupBuckets with the buckets it holds, and remembers the question.
type fakeBuckets struct {
	buckets []hyperdx.Bucket
	// byWhere, when set, answers by the question's where: a source holds several streams, and a
	// where picks the ones that are still arriving.
	byWhere     map[string][]hyperdx.Bucket
	err         error
	source      map[string]any
	sel         hyperdx.Select
	granularity string
	start, end  time.Time
	calls       int
}

func (f *fakeBuckets) GroupBuckets(_ context.Context, source map[string]any, sel hyperdx.Select, granularity string, start, end time.Time) ([]hyperdx.Bucket, error) {
	f.calls++
	f.source, f.sel, f.granularity, f.start, f.end = source, sel, granularity, start, end
	if f.byWhere != nil {
		return f.byWhere[sel.Where], f.err
	}
	return f.buckets, f.err
}

// pieces are one bucket per piece between start and end, each with value v.
func pieces(start, end time.Time, piece time.Duration, v float64) []hyperdx.Bucket {
	var out []hyperdx.Bucket
	for s := start; s.Before(end); s = s.Add(piece) {
		out = append(out, hyperdx.Bucket{Start: s, Value: v, Has: true})
	}
	return out
}

var evidenceAt = time.Date(2026, 12, 22, 12, 7, 30, 0, time.UTC)

func logAlert() *v1alpha1.Alert {
	a := alertCR("rec", "w", v1alpha1.AlertStatus{})
	a.Spec.Where = "ResourceAttributes['x'] = 'y'"
	a.Spec.Interval = "15m"
	return a
}

// A log alert's evidence is every row of its source, NOT its own where: 0 matching rows is the
// healthy case. One bucket of the last hour in 15-minute pieces must hold rows.
// MUTATION: reading the alert's own where, or accepting a missing piece, fails these rows.
func TestLogEvidenceIsTheWholeSourceInEveryPiece(t *testing.T) {
	source := map[string]any{"id": "src-logs"}
	end := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	start := end.Add(-time.Hour)
	for _, c := range []struct {
		name    string
		buckets []hyperdx.Bucket
		err     error
		wantErr string // "" = evidence
	}{
		{"rows in all four pieces", pieces(start, end, 15*time.Minute, 120), nil, ""},
		{"collection stopped: the last piece is empty", pieces(start, end.Add(-15*time.Minute), 15*time.Minute, 120), nil, "no rows from 2026-12-22T11:45:00Z"},
		{"collection stopped before the hour: the first piece is empty", pieces(start.Add(15*time.Minute), end, 15*time.Minute, 120), nil, "no rows from 2026-12-22T11:00:00Z"},
		{"a piece that reads zero", append(pieces(start, end.Add(-15*time.Minute), 15*time.Minute, 5), hyperdx.Bucket{Start: end.Add(-15 * time.Minute), Value: 0, Has: true}), nil, "no rows from 2026-12-22T11:45:00Z"},
		{"a piece with no value", append(pieces(start, end.Add(-15*time.Minute), 15*time.Minute, 5), hyperdx.Bucket{Start: end.Add(-15 * time.Minute)}), nil, "no rows from 2026-12-22T11:45:00Z"},
		{"no buckets at all", nil, nil, "no rows from"},
		{"the question fails", nil, &httpx.StatusError{Code: 502, Body: "near 'x'"}, "the question to HyperDX failed (HTTP status 502)"},
		{"the question times out", nil, context.DeadlineExceeded, "the question to HyperDX failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeBuckets{buckets: c.buckets, err: c.err}
			q := newEvidenceQuery(f, logAlert(), source, hyperdx.CountSelect("ResourceAttributes['x'] = 'y'"))
			err := q.check(context.Background(), evidenceAt.Add(-time.Hour), evidenceAt)
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("evidence refused: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Fatalf("error %v, want one containing %q", err, c.wantErr)
			}
			// the question is the whole source, whatever the alert counts
			eq(t, "where", f.sel.Where, "")
			eq(t, "agg", f.sel.AggFn, "count")
			eq(t, "source", f.source["id"], "src-logs")
			eq(t, "granularity", f.granularity, "15m")
			if !f.start.Equal(start) || !f.end.Equal(end) {
				t.Errorf("range %v to %v, want %v to %v", f.start, f.end, start, end)
			}
		})
	}
}

// The window is looked at from `from` to the newest complete piece, in whole pieces (at least one),
// and the newest two minutes are left out: data can still be on its way there.
func TestEvidenceCoversTheWindowInWholePieces(t *testing.T) {
	end := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		before time.Duration // `from` before the end of the last complete piece
		pieces int
	}{{time.Minute, 1}, {15 * time.Minute, 1}, {16 * time.Minute, 2}, {45 * time.Minute, 3}, {61 * time.Minute, 5}, {25 * time.Hour, 100}} {
		f := &fakeBuckets{}
		f.buckets = pieces(end.Add(-time.Duration(c.pieces)*15*time.Minute), end, 15*time.Minute, 3)
		q := newEvidenceQuery(f, logAlert(), map[string]any{"id": "s"}, hyperdx.CountSelect(""))
		if err := q.check(context.Background(), end.Add(-c.before), evidenceAt); err != nil {
			t.Errorf("from %v before the end: %v", c.before, err)
		}
		eq(t, "pieces", int(f.end.Sub(f.start)/(15*time.Minute)), c.pieces)
		if !f.end.Equal(end) {
			t.Errorf("the question ends %v, want the last complete piece %v", f.end, end)
		}
	}
	// the newest two minutes are left out: 12:05:30 is not 12:00..12:15's complete piece, and 12:15:30
	// ends at 12:00 too, since 12:13:30 is inside the piece 12:00..12:15
	f := &fakeBuckets{buckets: pieces(end.Add(-time.Hour), end.Add(15*time.Minute), 15*time.Minute, 3)}
	q := newEvidenceQuery(f, logAlert(), map[string]any{"id": "s"}, hyperdx.CountSelect(""))
	_ = q.check(context.Background(), end.Add(-time.Hour), end.Add(16*time.Minute))
	if !f.end.Equal(end) {
		t.Errorf("at 12:16 the newest two minutes and the open piece are left out: ends %v, want %v", f.end, end)
	}
	_ = q.check(context.Background(), end.Add(-time.Hour), end.Add(17*time.Minute+30*time.Second))
	if !f.end.Equal(end.Add(15 * time.Minute)) {
		t.Errorf("at 12:17:30 the piece 12:00 to 12:15 is complete and older than two minutes: ends %v", f.end)
	}
}

// A piece is the interval, at least 5 minutes and at most 15.
func TestEvidencePieceFollowsTheInterval(t *testing.T) {
	for interval, want := range map[string]string{"1m": "5m", "5m": "5m", "15m": "15m", "30m": "15m", "1h": "15m", "1d": "15m"} {
		a := logAlert()
		a.Spec.Interval = interval
		_, name := evidencePiece(a)
		eq(t, interval, name, want)
	}
}

// Where the evidence begins: the later of stateSince less one span and now less the recovery time
// less two spans, at least an hour before now.
// MUTATION: one span before the recovery time fails the three-day row (11 hours of the judged window).
func TestEvidenceBeginsWithTheJudgedWindow(t *testing.T) {
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		interval string
		windows  int32
		okFor    time.Duration
		want     time.Duration // the evidence begins this long before at
	}{
		{"15m, just recovered", "15m", 1, 61 * time.Minute, 90 * time.Minute}, // since 10:59 rounds down to 10:45, less 15 minutes
		{"1m, short span: an hour", "1m", 1, 61 * time.Minute, time.Hour + time.Minute + time.Minute},
		{"1d, OK for 61 minutes", "1d", 1, 61 * time.Minute, 36 * time.Hour},    // since rounds down to 00:00 of the day, less a day
		{"6h x2, OK for 61 minutes", "6h", 2, 61 * time.Minute, 18 * time.Hour}, // since rounds down to 06:00, less twelve hours
		{"1d, OK for three days", "1d", 1, 72 * time.Hour, time.Hour + 48*time.Hour},
		{"15m, OK for a month", "15m", 1, 30 * 24 * time.Hour, time.Hour + 30*time.Minute},
	} {
		a := logAlert()
		a.Spec.Interval = c.interval
		a.Spec.ConsecutiveWindows = c.windows
		eq(t, c.name, at.Sub(evidenceFrom(a, at.Add(-c.okFor), at, time.Hour)), c.want)
	}
}

// An alert OK for three days, now 12:00, judged at 00:00 over the day before (36 to 12 hours ago):
// a gap 30 hours ago keeps the incident open though the last 25 hours are full.
// MUTATION: the window of one span before the recovery time fails this.
func TestEvidenceOfALongOKDayAlertCoversTheLatestJudgedWindow(t *testing.T) {
	a := logAlert()
	a.Spec.Interval = "1d"
	at := time.Date(2026, 12, 23, 12, 2, 0, 0, time.UTC)
	since := at.Add(-72 * time.Hour)
	end := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	from := evidenceFrom(a, since, at, time.Hour)
	full := pieces(end.Add(-60*time.Hour), end, 15*time.Minute, 20)
	var gap []hyperdx.Bucket
	for _, b := range full {
		if !b.Start.Before(end.Add(-30*time.Hour)) && b.Start.Before(end.Add(-29*time.Hour)) {
			continue
		}
		gap = append(gap, b)
	}
	f := &fakeBuckets{buckets: gap}
	q := newEvidenceQuery(f, a, map[string]any{"id": "s"}, hyperdx.CountSelect(""))
	if err := q.check(context.Background(), from, at); err == nil || !strings.Contains(err.Error(), "2026-12-22T06:00:00Z") {
		t.Errorf("a gap 30 hours ago was not seen: %v", err)
	}
	if n := int(f.end.Sub(f.start) / (15 * time.Minute)); n > 200 {
		t.Errorf("the question is not bounded: %d pieces", n)
	}
	f.buckets = full
	if err := q.check(context.Background(), from, at); err != nil {
		t.Errorf("a full period: %v", err)
	}
}

// A 1d alert is judged over the whole day: collection down for hours during it and back for the last hour
// is not evidence, though the last hour is full.
// MUTATION: asking only about the last hour fails this.
func TestEvidenceOfADayAlertCoversTheDay(t *testing.T) {
	a := logAlert()
	a.Spec.Interval = "1d"
	at := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	since := at.Add(-61 * time.Minute)
	end := time.Date(2026, 12, 23, 0, 45, 0, 0, time.UTC) // 01:00 less the two minutes, in whole 15 minutes
	from := evidenceFrom(a, since, at, time.Hour)
	full := pieces(end.Add(-49*time.Hour), end, 15*time.Minute, 20)
	var gap []hyperdx.Bucket
	for _, b := range full {
		// down from 00:00 to 22:00 the day before
		if b.Start.Before(time.Date(2026, 12, 22, 22, 0, 0, 0, time.UTC)) && !b.Start.Before(time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)) {
			continue
		}
		gap = append(gap, b)
	}
	f := &fakeBuckets{buckets: gap}
	q := newEvidenceQuery(f, a, map[string]any{"id": "s"}, hyperdx.CountSelect(""))
	if err := q.check(context.Background(), from, at); err == nil || !strings.Contains(err.Error(), "2026-12-22T00:00:00Z") {
		t.Errorf("a day with a gap of 22 hours was vouched for by its last hour: %v", err)
	}
	eq(t, "pieces in one question", int(f.end.Sub(f.start)/(15*time.Minute)), 195) // from the day before the judged day
	f.buckets = full
	if err := q.check(context.Background(), from, at); err != nil {
		t.Errorf("a full day: %v", err)
	}
}

// A metric alert's evidence is the points of the same metric name without its labels, groups or
// formula. A metric that is not there at all is no evidence; a point of 0 is evidence.
// MUTATION: keeping the alert's labels in the question, or reading a missing bucket as data, fails this.
func TestMetricEvidenceIsThePointsOfTheSameName(t *testing.T) {
	a := alertCR("m", "", v1alpha1.AlertStatus{})
	a.Spec.MetricRef = &v1alpha1.MetricRef{Name: "vol"}
	a.Spec.Interval = "5m"
	tile := hyperdx.Select{AggFn: "increase", Where: "ResourceAttributes['a'] = 'b'", MetricName: "k8s.volume.used", MetricType: "sum",
		GroupBy: []hyperdx.GroupKey{{}}, Formula: "A"}
	end := time.Date(2026, 12, 22, 12, 5, 0, 0, time.UTC)
	f := &fakeBuckets{buckets: pieces(end.Add(-time.Hour), end, 5*time.Minute, 0)} // a gauge that reads 0 is a point
	q := newEvidenceQuery(f, a, map[string]any{"id": "metrics"}, tile)
	if err := q.check(context.Background(), evidenceAt.Add(-time.Hour), evidenceAt); err != nil {
		t.Fatalf("points of 0 refused: %v", err)
	}
	eq(t, "question", []any{f.sel.AggFn, f.sel.Where, f.sel.MetricName, f.sel.MetricType, len(f.sel.GroupBy), f.sel.Formula, f.granularity},
		[]any{"sum", "", "k8s.volume.used", "sum", 0, "", "5m"})
	// the metric is gone
	f.buckets = nil
	err := q.check(context.Background(), evidenceAt.Add(-time.Hour), evidenceAt)
	if err == nil || !strings.Contains(err.Error(), "no points of k8s.volume.used") {
		t.Errorf("a metric that is not there: %v", err)
	}
}

// No source to read from is no evidence, and a nil question never panics.
func TestNoSourceIsNoEvidence(t *testing.T) {
	var q *evidenceQuery
	if q.check(context.Background(), evidenceAt.Add(-time.Hour), evidenceAt) == nil {
		t.Error("a nil question gave evidence")
	}
	if newEvidenceQuery(&fakeBuckets{}, logAlert(), nil, hyperdx.CountSelect("")).check(context.Background(), evidenceAt.Add(-time.Hour), evidenceAt) == nil {
		t.Error("an Alert with no source gave evidence")
	}
}

// A source holds several streams that reach it by different ways: container logs through the node
// collectors, events through the deployment collector. When the node collectors stop and events
// still arrive, "any row" says data is there. evidenceWhere names the rows that prove collection of
// the alert's own stream; without it every row counts (the documented limit).
// MUTATION: ignoring evidenceWhere, or deriving the filter from the alert's own where, fails this.
func TestEvidenceWhereNamesTheStreamThatProvesCollection(t *testing.T) {
	end := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	start := end.Add(-time.Hour)
	const containerLogs = "ResourceAttributes['telemetry.source'] = ''"
	// the node collectors stopped at 11:00; events from the deployment collector keep arriving
	f := &fakeBuckets{byWhere: map[string][]hyperdx.Bucket{"": pieces(start, end, 15*time.Minute, 40)}}
	source := map[string]any{"id": "src-logs"}
	check := func(a *v1alpha1.Alert) error {
		return newEvidenceQuery(f, a, source, hyperdx.CountSelect(a.Spec.Where)).check(context.Background(), evidenceAt.Add(-time.Hour), evidenceAt)
	}
	a := logAlert()
	a.Spec.EvidenceWhere = containerLogs
	if err := check(a); err == nil {
		t.Error("with evidenceWhere, events arriving were taken for the container logs")
	}
	eq(t, "the question", f.sel.Where, containerLogs)
	// without the field: any row counts, the events vouch (the documented limit)
	a.Spec.EvidenceWhere = ""
	if err := check(a); err != nil {
		t.Errorf("without evidenceWhere every row counts: %v", err)
	}
	eq(t, "the question without it", f.sel.Where, "")
	// the container logs are back: the evidence holds, and it is never the alert's own where
	f.byWhere[containerLogs] = pieces(start, end, 15*time.Minute, 12)
	a.Spec.EvidenceWhere = containerLogs
	if err := check(a); err != nil {
		t.Errorf("container log rows in every piece: %v", err)
	}
	if f.sel.Where == a.Spec.Where {
		t.Error("the evidence read the alert's own where")
	}
}

// A metric alert has no rows to filter: evidenceWhere is refused, and the CRD refuses it too.
func TestAMetricAlertWithEvidenceWhereIsRefused(t *testing.T) {
	a := metricAlertCR(budget, "llm-cost-usd", "increase", nil)
	a.Spec.EvidenceWhere = "ResourceAttributes['telemetry.source'] = ''"
	h := newHarness(t, a)
	h.addMetric(metricCR("llm-cost-usd", costMetric))
	h.pass(2)
	st := h.status(budget)
	eq(t, "phase", st.Phase, "Invalid")
	if !strings.Contains(st.Error, "evidenceWhere") {
		t.Errorf("error %q", st.Error)
	}
	eq(t, "nothing pushed", len(h.api.All("alerts")), 0)
}

// A short recoveredAfter must not be judged only on pieces from before the recovery: the Alert turned
// OK at 12:06, the pass is at 12:08:30, the newest complete piece is 12:00-12:05 (it holds rows from
// before a collector stopped at 12:03). Nothing closes until a piece that begins at or after 12:06
// has data; with the platform's 1h the same moment reads differently, since the recovery began long ago.
func TestEvidenceNeedsAPieceAfterTheRecovery(t *testing.T) {
	a := logAlert()
	a.Spec.Interval = "5m"
	end := time.Date(2026, 12, 22, 12, 5, 0, 0, time.UTC)
	at := time.Date(2026, 12, 22, 12, 8, 30, 0, time.UTC)
	f := &fakeBuckets{buckets: pieces(end.Add(-time.Hour), end, 5*time.Minute, 3)}
	q := newEvidenceQuery(f, a, map[string]any{"id": "s"}, hyperdx.CountSelect(""))
	since := time.Date(2026, 12, 22, 12, 6, 0, 0, time.UTC)
	if err := q.checkSince(context.Background(), end.Add(-time.Hour), at, since); err == nil || !strings.Contains(err.Error(), "no complete") {
		t.Fatalf("recovered 2.5 minutes ago, pieces only from before it: %v", err)
	}
	// the same pieces, an Alert that has been OK since 11:00: the 12:00 piece begins after it
	if err := q.checkSince(context.Background(), end.Add(-time.Hour), at, time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("OK for over an hour: %v", err)
	}
	// and without a since (the older callers) nothing changes
	if err := q.check(context.Background(), end.Add(-time.Hour), at); err != nil {
		t.Fatal(err)
	}
}

// timeline simulates an alert OK since `since` (minutes from t0), recoveredAfter `after`, a collector
// that delivers data at the times dataAt says, a pass every minute: it returns the first minute at
// which the evidence lets the incident close, or -1.
func timeline(t *testing.T, since, after time.Duration, dataAt func(time.Duration) bool, until time.Duration) time.Duration {
	t.Helper()
	t0 := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	a := logAlert()
	a.Spec.Interval = "5m"
	var all []hyperdx.Bucket
	for m := -12 * time.Hour; m < until+time.Hour; m += 5 * time.Minute {
		has := false
		for x := m; x < m+5*time.Minute; x += time.Minute {
			has = has || dataAt(x)
		}
		all = append(all, hyperdx.Bucket{Start: t0.Add(m), Value: 3, Has: has})
	}
	q := newEvidenceQuery(&fakeBuckets{buckets: all}, a, map[string]any{"id": "s"}, hyperdx.CountSelect(""))
	for m := since + after; m <= until; m += time.Minute {
		at, sn := t0.Add(m), t0.Add(since)
		if err := q.checkSince(context.Background(), evidenceFrom(a, sn, at, after), at, sn); err == nil {
			return m
		}
	}
	return -1
}

// The recovery condition with the real recoveredAfter 1h, and the short one, with the test clock.
func TestEvidenceTimelines(t *testing.T) {
	const h, m = time.Hour, time.Minute
	// the collector stops at 0 and the alert reads OK from 10 min (an empty window); three hours of
	// passes: never closed
	if got := timeline(t, 10*m, h, func(x time.Duration) bool { return x < 0 }, 3*h); got != -1 {
		t.Errorf("1h, collection stopped: closed at minute %d", got/m)
	}
	// collection returns at 200 min and the alert stays OK
	back := timeline(t, 10*m, h, func(x time.Duration) bool { return x < 0 || x >= 200*m }, 6*h)
	t.Logf("1h: collection back at minute 200, closed at minute %d (%d after)", back/m, (back-200*m)/m)
	if back < 200*m+h || back > 200*m+h+30*m {
		t.Errorf("closes at minute %d", back/m)
	}
	// a real recovery at 0 (data throughout), then the collector stops 30 min later: not closed until it is back
	if got := timeline(t, 0, h, func(x time.Duration) bool { return x < 30*m }, 4*h); got != -1 {
		t.Errorf("1h, stopped 30 min after the recovery: closed at minute %d", got/m)
	}
	back = timeline(t, 0, h, func(x time.Duration) bool { return x < 30*m || x >= 200*m }, 6*h)
	t.Logf("1h: stopped at 30, back at 200, closed at minute %d", back/m)
	if back < 200*m+h {
		t.Errorf("closed at minute %d, before an hour of data after the return", back/m)
	}
	// tonight's timeline: collection stopped at 22:42, OK from 22:46, recoveredAfter 1m
	if got := timeline(t, 4*m, m, func(x time.Duration) bool { return x < 0 }, h); got != -1 {
		t.Errorf("1m, collection stopped: closed at minute %d", got/m)
	}
	// a real recovery with 1m: data throughout; closes once a complete piece has begun after the OK
	real := timeline(t, 4*m, m, func(time.Duration) bool { return true }, h)
	t.Logf("1m, real recovery at minute 4: closed at minute %d (%d after)", real/m, (real-4*m)/m)
	if real < 4*m+3*m || real > 4*m+12*m {
		t.Errorf("real recovery closes at minute %d", real/m)
	}
}
