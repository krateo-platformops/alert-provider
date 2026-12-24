package alert

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// An Alert that has been back to normal for config.recoveredAfter is handed to the incident writer,
// which closes the incidents of it that have no analysis. The pass judges the Alert from what it
// already read: the live state, status.stateSince, pause, maintenance.

func recoveredFirings(after time.Duration, got *[]incident.Recovered) *firings {
	return &firings{home: ns, log: logging.NewNopLogger(), ctx: ctx, last: map[types.UID]time.Time{}, recoveredAfter: after,
		run:       func(f func()) { f() },
		recovered: func(_ context.Context, r incident.Recovered) { *got = append(*got, r) }}
}

func timeMeta(t time.Time) *metav1.Time { m := metav1.NewTime(t); return &m }

// recoveredAlert is an Alert that turned OK at since, with the state its status holds.
func recoveredAlert(since time.Time, state string) *v1alpha1.Alert {
	a := alertCR("rec", "w", v1alpha1.AlertStatus{State: state, StateSince: since.Format(time.RFC3339)})
	a.Spec.Interval = "5m"
	a.Spec.Severity = "Low"
	a.Annotations = map[string]string{v1alpha1.AnnotationOKMeansRecovered: "true"}
	// pushed long ago: the OK it reads is the result of an evaluation
	pushed := metav1.NewTime(since.Add(-24 * time.Hour))
	a.Status.LastPushedAt = &pushed
	return a
}

// MUTATION: reading an absent HyperDX state as OK (as the rest of the pass does), or ignoring an
// empty stateSince, fails the rows of the state and of stateSince.
func TestAnAlertOKForLongEnoughIsHandedToTheWriter(t *testing.T) {
	at := clockAt(12, 0, 0)
	since := at.Add(-61 * time.Minute)
	for _, c := range []struct {
		name  string
		live  string
		alert func(*v1alpha1.Alert)
		m     func(*maintenance)
		after time.Duration
		want  bool
	}{
		{"control: OK for 61 minutes", "OK", nil, nil, time.Hour, true},
		// the marker: only an Alert that declares OK means recovered is closed
		{"no marker", "OK", func(a *v1alpha1.Alert) { a.Annotations = nil }, nil, time.Hour, false},
		{"marker false", "OK", func(a *v1alpha1.Alert) { a.Annotations[v1alpha1.AnnotationOKMeansRecovered] = "false" }, nil, time.Hour, false},
		{"marker with another value", "OK", func(a *v1alpha1.Alert) { a.Annotations[v1alpha1.AnnotationOKMeansRecovered] = "yes" }, nil, time.Hour, false},
		{"marker with an empty value", "OK", func(a *v1alpha1.Alert) { a.Annotations[v1alpha1.AnnotationOKMeansRecovered] = "" }, nil, time.Hour, false},
		{"another annotation only", "OK", func(a *v1alpha1.Alert) { a.Annotations = map[string]string{"x/y": "true"} }, nil, time.Hour, false},
		{"exactly an hour", "OK", func(a *v1alpha1.Alert) { a.Status.StateSince = at.Add(-time.Hour).Format(time.RFC3339) }, nil, time.Hour, true},
		{"59 minutes", "OK", func(a *v1alpha1.Alert) { a.Status.StateSince = at.Add(-59 * time.Minute).Format(time.RFC3339) }, nil, time.Hour, false},
		{"switched off", "OK", nil, nil, 0, false},
		// the state: a read nobody made is never recovered
		{"HyperDX reported no state", "", nil, nil, time.Hour, false},
		{"PENDING", "PENDING", nil, nil, time.Hour, false},
		{"ALERT", "ALERT", nil, nil, time.Hour, false},
		{"the status holds another state", "OK", func(a *v1alpha1.Alert) { a.Status.State = "PENDING" }, nil, time.Hour, false},
		{"lower case ok is not OK", "ok", nil, nil, time.Hour, false},
		// stateSince: empty or unreadable is not recovered
		{"no stateSince", "OK", func(a *v1alpha1.Alert) { a.Status.StateSince = "" }, nil, time.Hour, false},
		{"an unreadable stateSince", "OK", func(a *v1alpha1.Alert) { a.Status.StateSince = "yesterday" }, nil, time.Hour, false},
		// paused, in maintenance, or windows that could not be read
		{"paused", "OK", func(a *v1alpha1.Alert) { a.Annotations[v1alpha1.AnnotationPaused] = "true" }, nil, time.Hour, false},
		{"paused is not 'false'", "OK", func(a *v1alpha1.Alert) { a.Annotations[v1alpha1.AnnotationPaused] = "false" }, nil, time.Hour, true},
		{"in a maintenance window", "OK", nil, func(m *maintenance) {
			m.windows = []v1alpha1.MaintenanceWindow{*declared(nightly, at.Add(-3*time.Hour), nil, 10*time.Minute)}
		}, time.Hour, false},
		{"the windows could not be read", "OK", nil, func(m *maintenance) { m.unread = "Unreadable" }, time.Hour, false},
		// a HyperDX alert made anew, or pushed to, starts OK without having been evaluated: nothing
		// closes before lastPushedAt plus one evaluation span, one more interval and the slack
		// (5m interval: 12 minutes)
		{"pushed 5 minutes ago", "OK", func(a *v1alpha1.Alert) { a.Status.LastPushedAt = timeMeta(at.Add(-5 * time.Minute)) }, nil, time.Hour, false},
		{"pushed 11 minutes ago", "OK", func(a *v1alpha1.Alert) { a.Status.LastPushedAt = timeMeta(at.Add(-11 * time.Minute)) }, nil, time.Hour, false},
		{"pushed 13 minutes ago", "OK", func(a *v1alpha1.Alert) { a.Status.LastPushedAt = timeMeta(at.Add(-13 * time.Minute)) }, nil, time.Hour, true},
		{"no push recorded", "OK", func(a *v1alpha1.Alert) { a.Status.LastPushedAt = nil }, nil, time.Hour, false},
		// the webhook was recreated and every alert pushed again 2 hours ago: a 1d alert has not been
		// evaluated since (HyperDX judges whole days), however long its state has read OK
		{"webhook recreated, 1d interval, 2 hours later", "OK", func(a *v1alpha1.Alert) {
			a.Spec.Interval = "1d"
			a.Status.LastPushedAt = timeMeta(at.Add(-2 * time.Hour))
		}, nil, time.Hour, false},
		{"1d interval, pushed three days ago", "OK", func(a *v1alpha1.Alert) {
			a.Spec.Interval = "1d"
			a.Status.LastPushedAt = timeMeta(at.Add(-72 * time.Hour))
		}, nil, time.Hour, true},
		{"a window that ended long ago", "OK", nil, func(m *maintenance) {
			m.windows = []v1alpha1.MaintenanceWindow{*declared(nightly, at.AddDate(0, 0, -30), timePtr(at.AddDate(0, 0, -30).Add(5*time.Hour)), 10*time.Minute)}
		}, time.Hour, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []incident.Recovered
			f := recoveredFirings(c.after, &got)
			a := recoveredAlert(since, "OK")
			if c.alert != nil {
				c.alert(a)
			}
			m := maintenance{at: at}
			if c.m != nil {
				c.m(&m)
			}
			f.recover(ctx, a, c.live, m, nil, "")
			if (len(got) == 1) != c.want || len(got) > 1 {
				t.Fatalf("handed over %d times, want %v", len(got), c.want)
			}
			if c.want {
				eq(t, "hand-over", []any{got[0].Namespace, got[0].Name, got[0].Severity, got[0].At.Equal(at)}, []any{ns, "rec", "Low", true})
				if want, _ := time.Parse(time.RFC3339, a.Status.StateSince); !got[0].Since.Equal(want) {
					t.Errorf("since %v, want %v", got[0].Since, want)
				}
			}
		})
	}
}

// The whole pass, with the real status bookkeeping: an Alert that is OK for an hour is handed over,
// and one that flaps is not. stateSince moves on every transition, so OK 59 minutes, ALERT, OK
// starts the hour again.
func TestFlappingStartsTheHourAgain(t *testing.T) {
	now := clockAt(12, 0, 0)
	a := alertCR("rec", "w", v1alpha1.AlertStatus{})
	a.Spec.Interval = "5m"
	a.Spec.Severity = "Low"
	a.Annotations = map[string]string{v1alpha1.AnnotationOKMeansRecovered: "true"}
	setClock(t, &now)
	h := newHarness(t, a)
	var got []incident.Recovered
	h.conn.firings.recoveredAfter = time.Hour
	h.conn.firings.recovered = func(_ context.Context, r incident.Recovered) { got = append(got, r) }
	h.conn.firings.interval = time.Minute
	h.pass(1) // creates the HyperDX alert
	id := h.get("rec").Status.HyperdxAlertID
	set := func(state string) { h.api.Set("alerts", id, map[string]any{"state": state}) }
	at := func(d time.Duration, state string) {
		now = clockAt(12, 0, 0).Add(d)
		set(state)
		h.pass(1)
	}
	at(0, "OK")
	if got, err := time.Parse(time.RFC3339, h.status("rec").StateSince); err != nil || !got.Equal(clockAt(12, 0, 0)) {
		t.Errorf("stateSince %q (%v), want %v", h.status("rec").StateSince, err, clockAt(12, 0, 0))
	}
	at(59*time.Minute, "OK")
	eq(t, "59 minutes", len(got), 0)
	at(59*time.Minute+30*time.Second, "ALERT")
	at(60*time.Minute, "OK")
	at(61*time.Minute, "OK") // 61 minutes since the first OK, one since the second
	eq(t, "flapped", len(got), 0)
	at(119*time.Minute, "OK")
	eq(t, "59 minutes after the second OK", len(got), 0)
	at(121*time.Minute, "OK")
	if len(got) == 0 {
		t.Fatal("an hour after the second OK it is not handed over")
	}
	eq(t, "since", got[0].Since.Equal(clockAt(12, 0, 0).Add(60*time.Minute)), true)
}

// A HyperDX alert that reports no state at all reads as OK in the pass, but is never recovered.
func TestAnAlertWithNoStateIsNeverRecovered(t *testing.T) {
	now := clockAt(12, 0, 0)
	a := alertCR("rec", "w", v1alpha1.AlertStatus{})
	a.Spec.Severity = "Low"
	a.Annotations = map[string]string{v1alpha1.AnnotationOKMeansRecovered: "true"}
	setClock(t, &now)
	h := newHarness(t, a)
	var got []incident.Recovered
	h.conn.firings.recoveredAfter = time.Hour
	h.conn.firings.recovered = func(_ context.Context, r incident.Recovered) { got = append(got, r) }
	h.pass(1)
	id := h.get("rec").Status.HyperdxAlertID
	h.api.Set("alerts", id, map[string]any{"state": nil})
	for i := 0; i < 5; i++ {
		now = now.Add(30 * time.Minute)
		h.pass(1)
	}
	eq(t, "handed over", len(got), 0)
}

// status.lastPushedAt is the time the HyperDX alert was made or last pushed to: the clock of
// "evaluated since". Created with the alert, moved by a push that changes something, left alone by
// a pass that changes nothing, and given to an Alert that had a HyperDX alert before the field.
// MUTATION: not writing it in create, in push, or in the backfill fails the matching step.
func TestLastPushedAtFollowsEveryMakingOfTheHyperDXAlert(t *testing.T) {
	now := clockAt(12, 0, 0)
	a := alertCR("rec", "w", v1alpha1.AlertStatus{})
	a.Spec.Interval = "5m"
	a.Spec.Severity = "Low"
	setClock(t, &now)
	h := newHarness(t, a)
	h.pass(1) // creates the HyperDX alert
	got := h.status("rec").LastPushedAt
	if got == nil || !got.Time.Equal(now) {
		t.Fatalf("after the create: lastPushedAt %v, want %v", got, now)
	}
	now = now.Add(3 * time.Hour)
	h.pass(1) // nothing changed: nothing is pushed
	if got := h.status("rec").LastPushedAt; got == nil || got.Time.Equal(now) {
		t.Errorf("a pass that pushed nothing moved lastPushedAt to %v", got)
	}
	h.edit("rec", func(a *v1alpha1.Alert) { a.Spec.Threshold = "5" })
	h.pass(1) // the threshold differs: pushed
	if got := h.status("rec").LastPushedAt; got == nil || !got.Time.Equal(now) {
		t.Errorf("after a push: lastPushedAt %v, want %v", got, now)
	}
	// the Alert from before the field: it had a HyperDX alert and no lastPushedAt
	h.editStatus("rec", func(s *v1alpha1.AlertStatus) { s.LastPushedAt = nil })
	now = now.Add(time.Hour)
	h.pass(1)
	if got := h.status("rec").LastPushedAt; got == nil || !got.Time.Equal(now) {
		t.Errorf("an Alert with a HyperDX alert and no lastPushedAt: %v, want the pass's time %v", got, now)
	}
}
