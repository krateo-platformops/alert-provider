package alert

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// The series of a metric Alert that opens incidents and carries the marker are recorded, and the
// incidents of its groups close only when every one has data again.

func seriesGroup(n string) map[string]string { return map[string]string{"ns": "a", "pvc": n} }

func TestTrackSeriesKeepsEveryBreachingGroupOnce(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 30, 0, time.UTC)
	got, full := TrackSeries(nil, false, now, 5*time.Minute,
		[]v1alpha1.AlertGroup{{Group: seriesGroup("b")}, {Group: seriesGroup("a")}}, 0)
	eq(t, "full", full, false)
	eq(t, "series", len(got), 2)
	eq(t, "sorted", got[0].Group["pvc"], "a")
	eq(t, "time to the second", got[0].LastBreachAt.Time, now.Truncate(time.Second))

	// a steady breach does not move the time within one piece, and does after it
	later := now.Add(2 * time.Minute)
	got2, _ := TrackSeries(got, false, later, 5*time.Minute, []v1alpha1.AlertGroup{{Group: seriesGroup("a")}}, 0)
	eq(t, "kept", len(got2), 2)
	eq(t, "not rewritten", got2[0].LastBreachAt.Time, now.Truncate(time.Second))
	got3, _ := TrackSeries(got, false, now.Add(6*time.Minute), 5*time.Minute, []v1alpha1.AlertGroup{{Group: seriesGroup("a")}}, 0)
	eq(t, "moved", got3[0].LastBreachAt.Time, now.Add(6*time.Minute).Truncate(time.Second))
	eq(t, "the silent one is kept", got3[1].Group["pvc"], "b")
}

// MUTATION: dropping the cap, or not setting full, lets a 51st series be forgotten and the incidents
// close without it.
func TestTrackSeriesIsFullPastFiftyAndStaysFull(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var groups []v1alpha1.AlertGroup
	for i := 0; i < v1alpha1.MaxGroups+1; i++ {
		groups = append(groups, v1alpha1.AlertGroup{Group: map[string]string{"pvc": string(rune('A'+i/26)) + string(rune('a'+i%26))}})
	}
	got, full := TrackSeries(nil, false, now, 5*time.Minute, groups, 0)
	eq(t, "kept", len(got), v1alpha1.MaxGroups)
	eq(t, "full", full, true)
	// the next pass, with fewer breaching, stays full
	_, full = TrackSeries(got, full, now.Add(time.Minute), 5*time.Minute, nil, 0)
	eq(t, "stays full", full, true)
	// status.groups truncated is full too
	_, full = TrackSeries(nil, false, now, 5*time.Minute, groups[:2], 3)
	eq(t, "truncated groups", full, true)
}

func trackedAlert(state string) *v1alpha1.Alert {
	a := alertCR("vol", "", v1alpha1.AlertStatus{State: state})
	a.Spec.MetricRef = &v1alpha1.MetricRef{Name: "vol"}
	a.Spec.Interval = "5m"
	a.Spec.OpensIncident = true
	a.Spec.GroupBy = []string{"ns", "pvc"}
	a.Annotations = map[string]string{v1alpha1.AnnotationOKMeansRecovered: "true"}
	return a
}

// The record is made only for an Alert that has the marker, opens incidents and is a metric Alert;
// any other keeps no record and a taken-off marker clears it.
// MUTATION: tracking without the marker, or not clearing, fails the rows.
func TestOnlyAMarkedMetricAlertThatOpensIncidentsIsTracked(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	setClock(t, &now)
	for _, row := range []struct {
		name string
		mod  func(a *v1alpha1.Alert)
		want bool
	}{
		{"control", nil, true},
		{"no marker", func(a *v1alpha1.Alert) { a.Annotations = nil }, false},
		{"does not open incidents", func(a *v1alpha1.Alert) { a.Spec.OpensIncident = false }, false},
		{"not a metric alert", func(a *v1alpha1.Alert) { a.Spec.MetricRef = nil }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			a := trackedAlert("ALERT")
			a.Status.Groups = []v1alpha1.AlertGroup{{Group: seriesGroup("a"), Value: "93", Since: "x"}}
			if row.mod != nil {
				row.mod(a)
			}
			(&external{firings: &firings{}}).track(a)
			eq(t, "tracked", a.Status.SeriesTrackedSince != nil && len(a.Status.AlertedSeries) == 1, row.want)
		})
	}
	// the marker taken off clears what was kept
	a := trackedAlert("OK")
	ts := metaTime(now)
	a.Status.SeriesTrackedSince, a.Status.AlertedSeries = &ts, []v1alpha1.AlertedSeries{{Group: seriesGroup("a"), LastBreachAt: ts}}
	a.Annotations = nil
	(&external{firings: &firings{}}).track(a)
	eq(t, "cleared", a.Status.SeriesTrackedSince == nil && a.Status.AlertedSeries == nil, true)
}

func metaTime(t time.Time) metav1.Time { return metav1.NewTime(t) }

// An ungrouped Alert has one series, the Alert's own: recorded while the state is ALERT.
func TestAnUngroupedAlertHasOneSeriesRecordedWhileInAlert(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	setClock(t, &now)
	a := trackedAlert("ALERT")
	a.Spec.GroupBy = nil
	e := &external{firings: &firings{}}
	e.track(a)
	eq(t, "one series with an empty group", len(a.Status.AlertedSeries), 1)
	eq(t, "empty group", len(a.Status.AlertedSeries[0].Group), 0)
	a.Status.State = "OK"
	e.track(a)
	eq(t, "kept while OK with an incident possibly open", len(a.Status.AlertedSeries), 1)
}

// The record is dropped only after the writer says nothing is open AND the Alert reads OK; a breach
// in between keeps it. A restart keeps it too (it is in the status).
// MUTATION: dropping on OK alone, or not forgetting the mark at a breach, fails a step.
func TestTheRecordIsDroppedOnlyWhenNothingIsOpenAndTheAlertReadsOK(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	setClock(t, &now)
	f := &firings{}
	e := &external{firings: f}
	a := trackedAlert("ALERT")
	a.Status.Groups = []v1alpha1.AlertGroup{{Group: seriesGroup("a"), Value: "93", Since: "x"}}
	e.track(a)
	eq(t, "recorded", len(a.Status.AlertedSeries), 1)

	a.Status.State, a.Status.Groups = "OK", nil
	e.track(a)
	eq(t, "kept at OK with no word from the writer", len(a.Status.AlertedSeries), 1)

	f.markNoOpen(a.UID)
	a.Status.State, a.Status.Groups = "ALERT", []v1alpha1.AlertGroup{{Group: seriesGroup("b"), Value: "95", Since: "x"}}
	e.track(a) // a breach: the mark is void
	a.Status.State, a.Status.Groups = "OK", nil
	e.track(a)
	eq(t, "kept: the mark was voided by the breach", len(a.Status.AlertedSeries), 2)

	f.markNoOpen(a.UID)
	e.track(a)
	eq(t, "dropped", len(a.Status.AlertedSeries), 0)
	eq(t, "tracking goes on", a.Status.SeriesTrackedSince != nil, true)
}

// What the writer is handed.
func TestAMarkedMetricAlertHandsTheWriterItsSeriesProof(t *testing.T) {
	at := clockAt(12, 0, 0)
	since := at.Add(-61 * time.Minute)
	for _, row := range []struct {
		name   string
		mod    func(a *v1alpha1.Alert)
		want   string // Unproven
		since  bool
		digest string // this pass's digest; "d" is the one the record was made under
	}{
		{"proven", nil, "", true, "d"},
		{"old CRD: no tracked-since", func(a *v1alpha1.Alert) { a.Status.SeriesTrackedSince = nil }, "keeps no record", false, "d"},
		{"zero tracked-since", func(a *v1alpha1.Alert) { z := metaTime(time.Time{}); a.Status.SeriesTrackedSince = &z }, "keeps no record", false, "d"},
		{"full", func(a *v1alpha1.Alert) { a.Status.AlertedSeriesFull = true }, "more series breached", false, "d"},
		// The meaning changed and track has not run in this pass (a failed read or a failed status write
		// in the pass that pushed it): the proof itself refuses.
		{"the meaning changed and no pass tracked it yet", nil, "meaning changed", false, "another"},
		{"this pass has no select to compare (tileSource nil)", nil, "no select to compare", false, ""},
		{"the record carries no digest", func(a *v1alpha1.Alert) { a.Status.SeriesSpecDigest = "" }, "no digest", false, "d"},
	} {
		t.Run(row.name, func(t *testing.T) {
			var got []incident.Recovered
			f := recoveredFirings(time.Hour, &got)
			a := recoveredAlert(since, "OK")
			a.Spec.MetricRef = &v1alpha1.MetricRef{Name: "vol"}
			a.Spec.OpensIncident = true
			a.Spec.GroupBy = []string{"ns", "pvc"}
			ts := metaTime(at.Add(-3 * time.Hour))
			a.Status.SeriesTrackedSince = &ts
			a.Status.AlertedSeries = []v1alpha1.AlertedSeries{{Group: seriesGroup("a"), LastBreachAt: ts}}
			a.Status.SeriesSpecDigest = "d"
			if row.mod != nil {
				row.mod(a)
			}
			f.recover(ctx, a, "OK", maintenance{at: at}, nil, row.digest)
			eq(t, "handed over", len(got), 1)
			p := got[0].Series
			if p == nil || got[0].NoOpen == nil {
				t.Fatal("a marked metric alert hands no series proof")
			}
			if row.want == "" && p.Unproven != "" || row.want != "" && !strings.Contains(p.Unproven, row.want) {
				t.Errorf("unproven %q, want %q", p.Unproven, row.want)
			}
			eq(t, "tracked since", !p.TrackedSince.IsZero(), row.since)
			if row.since {
				eq(t, "recorded", p.Recorded, map[string]bool{incident.GroupKey(seriesGroup("a")): true})
			}
		})
	}
	// an Alert that is not a metric Alert hands none: its group incidents stay with a person
	var got []incident.Recovered
	f := recoveredFirings(time.Hour, &got)
	f.recover(ctx, recoveredAlert(since, "OK"), "OK", maintenance{at: at}, nil, "d")
	eq(t, "handed over", len(got), 1)
	if got[0].Series != nil {
		t.Error("a log alert hands a series proof")
	}
}

// ---- the evidence of each series ----

var seriesAt = time.Date(2026, 12, 22, 12, 7, 30, 0, time.UTC) // newest complete piece starts 12:00

func seriesQuery(f *fakeBuckets) *evidenceQuery {
	a := trackedAlert("OK")
	tile := hyperdx.Select{AggFn: "min", Where: "ResourceAttributes['k'] = 'v'", MetricName: "vol", MetricType: "gauge",
		GroupBy: []hyperdx.GroupKey{{}, {}}}
	return newEvidenceQuery(f, a, map[string]any{"id": "metrics"}, tile)
}

// groupPieces are the pieces of one series between start and end.
func groupPieces(group []string, from time.Time, n int, skip int) []hyperdx.Bucket {
	var out []hyperdx.Bucket
	for i := 0; i < n; i++ {
		if i == skip {
			continue
		}
		out = append(out, hyperdx.Bucket{Start: from.Add(time.Duration(i) * 5 * time.Minute), Group: group, Value: 50, Has: true})
	}
	return out
}

// MUTATION: reading one series' points as another's (or the label-blind question) fails the rows
// that have a silent series; dropping the "after its last breach" test fails the breached-again row.
func TestEverySeriesNeedsItsOwnPointsInEveryPiece(t *testing.T) {
	from := seriesAt.Add(-time.Hour)                        // 11:07:30
	start := time.Date(2026, 12, 22, 11, 5, 0, 0, time.UTC) // 12 pieces: 11:05 .. 12:00
	since := seriesAt.Add(-30 * time.Minute)
	tracked := func(b1, b2 time.Time) []trackedSeries {
		return []trackedSeries{{group: []string{"a", "x"}, lastBreach: b1}, {group: []string{"a", "y"}, lastBreach: b2}}
	}
	long := since.Add(-time.Hour)
	for _, row := range []struct {
		name    string
		buckets []hyperdx.Bucket
		tracked []trackedSeries
		wantErr string
	}{
		{"both report in every piece", append(groupPieces([]string{"a", "x"}, start, 12, -1), groupPieces([]string{"a", "y"}, start, 12, -1)...),
			tracked(long, long), ""},
		{"one series vanished", groupPieces([]string{"a", "x"}, start, 12, -1), tracked(long, long), "series 2 of 2 has no points"},
		{"one series missed a piece", append(groupPieces([]string{"a", "x"}, start, 12, -1), groupPieces([]string{"a", "y"}, start, 12, 4)...),
			tracked(long, long), "series 2 of 2 has no points"},
		{"a series breached again in the newest piece", append(groupPieces([]string{"a", "x"}, start, 12, -1), groupPieces([]string{"a", "y"}, start, 12, -1)...),
			tracked(long, seriesAt.Add(-3*time.Minute)), "series 2 of 2 has no complete 5m0s piece"},
		{"no series tracked", nil, nil, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := &fakeBuckets{buckets: row.buckets}
			err := seriesQuery(f).series.checkSeries(context.Background(), from, seriesAt, since, row.tracked)
			if row.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), row.wantErr) {
				t.Fatalf("error %v, want %q", err, row.wantErr)
			}
			// the error names the series by number, never by value
			if strings.Contains(err.Error(), "x") && strings.Contains(err.Error(), "a=") {
				t.Errorf("the error carries a group value: %v", err)
			}
		})
	}
}

// The series question keeps the Alert's labels and groupBy, unlike the label-blind one.
func TestTheSeriesQuestionKeepsTheAlertsLabelsAndGroups(t *testing.T) {
	f := &fakeBuckets{}
	q := seriesQuery(f)
	_ = q.series.checkSeries(context.Background(), seriesAt.Add(-time.Hour), seriesAt, seriesAt.Add(-time.Hour), []trackedSeries{{group: []string{"a", "x"}}})
	eq(t, "where", f.sel.Where, "ResourceAttributes['k'] = 'v'")
	eq(t, "groupBy", len(f.sel.GroupBy), 2)
	eq(t, "granularity", f.granularity, "5m")
	_ = q.check(context.Background(), seriesAt.Add(-time.Hour), seriesAt)
	eq(t, "the label-blind question", []any{f.sel.Where, len(f.sel.GroupBy)}, []any{"", 0})
}

func TestTheSentenceOfWhyHasTimesAndCountsOnly(t *testing.T) {
	a := trackedAlert("OK")
	f := &fakeBuckets{}
	q := seriesQuery(f)
	s := closedBecause(a, q, seriesAt.Add(-time.Hour), seriesAt, seriesAt.Add(-61*time.Minute), 2)
	eq(t, "sentence", s, "The alert read OK from 2026-12-22T11:06:30Z; every 5m0s piece of the last 60 minutes held data, for each of the 2 series that breached.")
	eq(t, "no evidence, no sentence", closedBecause(a, nil, seriesAt, seriesAt, seriesAt, 0), "")
}

// ---- the record is kept only under the spec it was made under ----

func digestExternal(where string, groupBy ...string) *external {
	var keys []hyperdx.GroupKey
	for range groupBy {
		keys = append(keys, hyperdx.GroupKey{})
	}
	return &external{firings: &firings{}, tileSource: map[string]any{"id": "metrics"},
		sel: hyperdx.Select{AggFn: "min", Where: where, MetricName: "vol", MetricType: "gauge", GroupBy: keys}}
}

// trackedAt makes the record of one breaching series under (a, e) at now.
func trackedAt(t *testing.T, a *v1alpha1.Alert, e *external, now time.Time) {
	t.Helper()
	setClock(t, &now)
	a.Status.State = "ALERT"
	a.Status.Groups = []v1alpha1.AlertGroup{{Group: map[string]string{"pvc": "a"}, Value: "93", Since: "x"}}
	e.track(a)
	eq(t, "recorded", len(a.Status.AlertedSeries), 1)
}

// MUTATION: leaving the digest out of track (or comparing nothing) keeps the record of pvc=a under a
// spec that has no groupBy, where one aggregate series would vouch for the deleted claim.
func TestAChangedMeaningDropsTheRecordAndStartsTheAgeAgain(t *testing.T) {
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	later := start.Add(3 * time.Hour)
	for _, row := range []struct {
		name string
		mod  func(a *v1alpha1.Alert, e *external)
		kept bool
	}{
		{"unchanged", nil, true},
		{"only an annotation and the text changed", func(a *v1alpha1.Alert, e *external) {
			a.Annotations["note"] = "x"
			a.Spec.Description = "another sentence"
			a.Spec.DisplayName = "another name"
		}, true},
		{"the threshold and the interval changed", func(a *v1alpha1.Alert, e *external) {
			a.Spec.Threshold = "50"
			a.Spec.Interval = "15m"
		}, true},
		{"groupBy [pvc] to []", func(a *v1alpha1.Alert, e *external) {
			a.Spec.GroupBy = nil
			e.sel.GroupBy = nil
		}, false},
		{"groupBy [ns, pvc] to [ns]", func(a *v1alpha1.Alert, e *external) {
			a.Spec.GroupBy = []string{"ns"}
			e.sel.GroupBy = e.sel.GroupBy[:1]
		}, false},
		{"the labels (where) changed", func(a *v1alpha1.Alert, e *external) { e.sel.Where = "ResourceAttributes['k'] = 'other'" }, false},
		{"the metricRef changed", func(a *v1alpha1.Alert, e *external) { a.Spec.MetricRef = &v1alpha1.MetricRef{Name: "other"} }, false},
		{"the metric the Metric names changed", func(a *v1alpha1.Alert, e *external) { e.sel.MetricName = "k8s.volume.other" }, false},
		{"the comparator flipped (above to below)", func(a *v1alpha1.Alert, e *external) { a.Spec.ThresholdType = "below" }, false},
		{"the aggregation changed", func(a *v1alpha1.Alert, e *external) { e.sel.AggFn = "max" }, false},
		{"the source changed", func(a *v1alpha1.Alert, e *external) { e.tileSource = map[string]any{"id": "another"} }, false},
		{"a status that has a record and no digest", func(a *v1alpha1.Alert, e *external) { a.Status.SeriesSpecDigest = "" }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			a := trackedAlert("ALERT")
			a.Annotations["note"] = "y"
			e := digestExternal("ResourceAttributes['k'] = 'v'", "ns", "pvc")
			trackedAt(t, a, e, start)
			since := a.Status.SeriesTrackedSince.Time
			a.Status.State, a.Status.Groups = "OK", nil
			setClock(t, &later)
			if row.mod != nil {
				row.mod(a, e)
			}
			e.track(a)
			if row.kept {
				eq(t, "record kept", len(a.Status.AlertedSeries), 1)
				eq(t, "age kept", a.Status.SeriesTrackedSince.Time, since)
				return
			}
			eq(t, "record dropped", len(a.Status.AlertedSeries), 0)
			eq(t, "full cleared", a.Status.AlertedSeriesFull, false)
			eq(t, "the age starts again, so older incidents stay for a person", a.Status.SeriesTrackedSince.Time, later.Truncate(time.Second))
			// the proof the writer gets carries the new age: an incident older than it is not closed
			p := seriesProof(a, e.specDigest(a))
			eq(t, "proof age", p.TrackedSince, later.Truncate(time.Second))
		})
	}
}

// A spec that changes while the series are not yet recorded just starts the record: nothing to drop.
func TestAZeroTrackedSinceIsAnUnprovenRecord(t *testing.T) {
	a := trackedAlert("OK")
	zero := metaTime(time.Time{})
	a.Status.SeriesTrackedSince = &zero
	p := seriesProof(a, "d")
	if p.Unproven == "" || !p.TrackedSince.IsZero() {
		t.Errorf("a zero seriesTrackedSince vouched for the record: %+v", p)
	}
}

// The same change, with the pass that pushed it not reaching track: the next pass sees no drift
// (the digest is already the new one in memory but the status still holds the old record), and the
// proof compares by itself. Here the status holds the old digest and the pass computes the new one.
func TestTheProofRefusesAnOldRecordUnderANewSpecWithoutTrack(t *testing.T) {
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	a := trackedAlert("ALERT")
	e := digestExternal("ResourceAttributes['k'] = 'v'", "ns", "pvc")
	trackedAt(t, a, e, start)
	a.Status.State, a.Status.Groups = "OK", nil
	// unchanged spec: proven
	p := seriesProof(a, e.specDigest(a))
	if p.Unproven != "" {
		t.Fatalf("control: an unchanged spec is unproven: %q", p.Unproven)
	}
	// groupBy dropped, track never runs
	a.Spec.GroupBy = nil
	e.sel.GroupBy = nil
	p = seriesProof(a, e.specDigest(a))
	if !strings.Contains(p.Unproven, "meaning changed") {
		t.Errorf("a changed groupBy was vouched for: %+v", p)
	}
	// no select in this pass
	e.tileSource = nil
	p = seriesProof(a, e.specDigest(a))
	if !strings.Contains(p.Unproven, "no select to compare") {
		t.Errorf("a pass with no select vouched for the record: %+v", p)
	}
}
