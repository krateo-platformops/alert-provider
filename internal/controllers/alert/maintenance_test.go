package alert

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	prevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
)

// The Alerts of these tests have a 5m interval, and the window the tests declare starts at 02:00
// and ends at 07:00 with the 10m settle, so it is in effect to 07:10 and an Alert is suppressed
// until 07:15.
const (
	quiet   = "maintenance-quiet"
	nightly = "nightly"
)

func clockAt(h, m, sec int) time.Time { return time.Date(2026, 12, 18, h, m, sec, 0, time.UTC) }

// setClock makes the controller's clock read *now, and restores it after the test.
func setClock(t *testing.T, now *time.Time) {
	t.Helper()
	saved := clock
	clock = func() time.Time { return *now }
	t.Cleanup(func() { clock = saved })
}

// recorded is an Event the controller recorded.
type recorded struct{ Object, Type, Reason, Message string }

// eventLog is a recorder that keeps what it is given.
type eventLog struct{ got []recorded }

func (l *eventLog) Event(obj runtime.Object, e prevent.Event) {
	o := obj.(client.Object)
	l.got = append(l.got, recorded{o.GetNamespace() + "/" + o.GetName(), string(e.Type), string(e.Reason), e.Message})
}

func declared(name string, start time.Time, end *time.Time, settle time.Duration) *v1alpha1.MaintenanceWindow {
	w := &v1alpha1.MaintenanceWindow{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name)},
		Spec: v1alpha1.MaintenanceWindowSpec{Start: metav1.NewTime(start), Reason: "nightly scale-down",
			Settle: &metav1.Duration{Duration: settle}}}
	if end != nil {
		e := metav1.NewTime(*end)
		w.Spec.End = &e
	}
	return w
}

func timePtr(t time.Time) *time.Time { return &t }

// declare is the window of the tests, 02:00 to 07:00, settle 10m.
func (h *harness) declare(ws ...*v1alpha1.MaintenanceWindow) {
	h.t.Helper()
	for _, w := range ws {
		if err := h.kube.Create(ctx, w); err != nil {
			h.t.Fatal(err)
		}
	}
}

// maintained is a harness with an Alert the tests make fire, the clock at now, a firing every
// pass, and the events recorded. The Alert is created and ALERT.
func maintained(t *testing.T, now *time.Time, alerts ...*v1alpha1.Alert) (*harness, *eventLog) {
	t.Helper()
	setClock(t, now)
	if len(alerts) == 0 {
		a := alertCR(quiet, "w", v1alpha1.AlertStatus{})
		a.Spec.Interval = "5m"
		alerts = append(alerts, a)
	}
	h := newHarness(t, alerts...)
	h.conn.firings.interval = time.Minute
	events := &eventLog{}
	h.conn.firings.events = events
	return h, events
}

// raise creates the HyperDX alerts, then sets every one of them to ALERT.
func (h *harness) raise() {
	h.t.Helper()
	h.pass(1)
	var l v1alpha1.AlertList
	if err := h.kube.List(ctx, &l); err != nil {
		h.t.Fatal(err)
	}
	for _, a := range l.Items {
		h.api.Set("alerts", a.Status.HyperdxAlertID, map[string]any{"state": "ALERT"})
	}
}

func reasonOf(t *testing.T, a *v1alpha1.Alert) (string, string) {
	t.Helper()
	c := incidentsOf(t, a)
	return string(c.Reason), c.Message
}

// TestAFiringOpensItsIncidentUnlessAWindowReachesIt is the rule at its edges, one fresh Alert per
// row. The first rows are the controls: an Alert firing with no window anywhere, with a window that
// has not started, and with one that ended long ago, opens its incident. Without them the
// suppressed rows would prove nothing.
func TestAFiringOpensItsIncidentUnlessAWindowReachesIt(t *testing.T) {
	window := func() *v1alpha1.MaintenanceWindow {
		return declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute)
	}
	for _, c := range []struct {
		name     string
		windows  []*v1alpha1.MaintenanceWindow
		at       time.Time
		suppress bool
	}{
		{"control: no window", nil, clockAt(4, 0, 0), false},
		{"control: a window that starts in the future", []*v1alpha1.MaintenanceWindow{window()}, clockAt(1, 59, 59), false},
		{"control: a window that ended long ago", []*v1alpha1.MaintenanceWindow{
			declared("old", clockAt(2, 0, 0).AddDate(0, 0, -30), timePtr(clockAt(7, 0, 0).AddDate(0, 0, -30)), 10*time.Minute)}, clockAt(4, 0, 0), false},
		{"at the start", []*v1alpha1.MaintenanceWindow{window()}, clockAt(2, 0, 0), true},
		{"inside the window", []*v1alpha1.MaintenanceWindow{window()}, clockAt(4, 0, 0), true},
		{"at the end", []*v1alpha1.MaintenanceWindow{window()}, clockAt(7, 0, 0), true},
		{"inside the settle period", []*v1alpha1.MaintenanceWindow{window()}, clockAt(7, 9, 59), true},
		{"just after the settle period, within one interval", []*v1alpha1.MaintenanceWindow{window()}, clockAt(7, 10, 1), true},
		{"a second before the settle period plus the interval", []*v1alpha1.MaintenanceWindow{window()}, clockAt(7, 14, 59), true},
		{"at the settle period plus the interval", []*v1alpha1.MaintenanceWindow{window()}, clockAt(7, 15, 0), false},
		{"after it", []*v1alpha1.MaintenanceWindow{window()}, clockAt(7, 15, 1), false},
		{"hours after it", []*v1alpha1.MaintenanceWindow{window()}, clockAt(12, 0, 0), false},
		{"an open window", []*v1alpha1.MaintenanceWindow{declared(nightly, clockAt(2, 0, 0), nil, 10*time.Minute)}, clockAt(23, 0, 0), true},
		{"an open window that has not started", []*v1alpha1.MaintenanceWindow{declared(nightly, clockAt(2, 0, 0), nil, 10*time.Minute)}, clockAt(1, 0, 0), false},
		{"no settle: the end plus the interval", []*v1alpha1.MaintenanceWindow{declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 0)}, clockAt(7, 4, 59), true},
		{"no settle: after the end plus the interval", []*v1alpha1.MaintenanceWindow{declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 0)}, clockAt(7, 5, 0), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := c.at
			h, events := maintained(t, &now)
			h.declare(c.windows...)
			got := h.recordFirings()
			h.raise()
			h.pass(1)
			a := h.get(quiet)
			reason, message := reasonOf(t, a)
			if c.suppress {
				eq(t, "fired", len(*got), 0)
				eq(t, "reason", []string{reason, message}, []string{"MaintenanceWindow", "suppressed for maintenance: nightly"})
				eq(t, "opens", incidentsOf(t, a).Status, metav1.ConditionFalse)
				eq(t, "events", len(events.got), 1)
				if a.Status.LastSuppressed == nil || a.Status.LastSuppressed.Window != nightly {
					t.Fatalf("lastSuppressed %+v", a.Status.LastSuppressed)
				}
				return
			}
			eq(t, "fired", *got, []firing{{ns, quiet}})
			eq(t, "reason", reason, "CountsRecords")
			eq(t, "events", len(events.got), 0)
			if a.Status.LastSuppressed != nil {
				t.Fatalf("lastSuppressed %+v on an Alert nothing suppressed", a.Status.LastSuppressed)
			}
		})
	}
}

// A window explains a firing for as long as it reaches the Alert; the next pass after it opens the
// incident again, and the condition says so, the Alert having been the same one throughout.
func TestAnAlertOpensIncidentsAgainOnceTheWindowHasPassed(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	got := h.recordFirings()
	h.raise()
	for _, step := range []struct {
		at    time.Time
		fired int
	}{{clockAt(4, 0, 0), 0}, {clockAt(7, 14, 0), 0}, {clockAt(7, 14, 59), 0}, {clockAt(7, 15, 0), 1}, {clockAt(7, 16, 0), 2}} {
		now = step.at
		h.pass(1)
		eq(t, step.at.Format("15:04:05")+" fired", len(*got), step.fired)
	}
	eq(t, "reason", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonCountsRecords)
}

// An Alert that opted out never reads a window: with the window in effect it is as it is without.
// The control is the same Alert without the opt-out, suppressed.
func TestAnIgnoreAlertOpensItsIncidentInsideAWindow(t *testing.T) {
	now := clockAt(4, 0, 0)
	budget, follower := alertCR("maintenance-ignore", "w", v1alpha1.AlertStatus{}), alertCR("maintenance-suppress", "w", v1alpha1.AlertStatus{})
	budget.Spec.Interval, follower.Spec.Interval = "5m", "5m"
	budget.Spec.MaintenancePolicy = v1alpha1.MaintenanceIgnore
	follower.Spec.MaintenancePolicy = v1alpha1.MaintenanceSuppress
	h, events := maintained(t, &now, budget, follower)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	got := h.recordFirings()
	h.raise()
	h.pass(1)
	eq(t, "fired", *got, []firing{{ns, "maintenance-ignore"}})
	eq(t, "ignore reason", incidentsOf(t, h.get("maintenance-ignore")).Reason, v1alpha1.ReasonCountsRecords)
	eq(t, "suppress reason", incidentsOf(t, h.get("maintenance-suppress")).Reason, v1alpha1.ReasonMaintenanceWindow)
	if h.get("maintenance-ignore").Status.LastSuppressed != nil {
		t.Fatal("an Ignore Alert records a suppression")
	}
	eq(t, "events", len(events.got), 1)
	eq(t, "event on", events.got[0].Object, ns+"/maintenance-suppress")
}

// AggregatedValue, then Paused, then MaintenanceWindow.
func TestMaintenanceComesAfterPausedAndAggregatedValue(t *testing.T) {
	now := clockAt(4, 0, 0)
	paused := alertCR("maintenance-paused", "w", v1alpha1.AlertStatus{})
	paused.Spec.Interval = "5m"
	paused.Annotations = map[string]string{v1alpha1.AnnotationPaused: "true"}
	value := alertCR("maintenance-value", "w", v1alpha1.AlertStatus{})
	value.Spec.Interval, value.Spec.Value, value.Spec.Aggregation = "5m", "toFloat64OrZero(Body)", v1alpha1.AggregationSum
	both := alertCR("maintenance-both", "w", v1alpha1.AlertStatus{})
	both.Spec.Interval, both.Spec.Value, both.Spec.Aggregation = "5m", "toFloat64OrZero(Body)", v1alpha1.AggregationSum
	both.Annotations = map[string]string{v1alpha1.AnnotationPaused: "true"}
	plain := alertCR("maintenance-plain", "w", v1alpha1.AlertStatus{})
	plain.Spec.Interval = "5m"
	h, events := maintained(t, &now, paused, value, both, plain)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	got := h.recordFirings()
	h.raise()
	h.pass(1)
	want := map[string]string{"maintenance-paused": "Paused", "maintenance-value": "AggregatedValue",
		"maintenance-both": "AggregatedValue", "maintenance-plain": "MaintenanceWindow"}
	for name, reason := range want {
		r, _ := reasonOf(t, h.get(name))
		eq(t, name, r, reason)
	}
	eq(t, "fired", len(*got), 0)
	// only the Alert the window explains is recorded: the others are not suppressed by a window
	eq(t, "events", len(events.got), 1)
	eq(t, "event on", events.got[0].Object, ns+"/maintenance-plain")
	for _, name := range []string{"maintenance-paused", "maintenance-value", "maintenance-both"} {
		if h.get(name).Status.LastSuppressed != nil {
			t.Errorf("%s records a suppression", name)
		}
	}
}

// Two windows reach the Alert: the one that ends (settle included) last is named; an open window
// is the latest; equal ends go by name.
func TestTheLatestWindowIsTheOneNamed(t *testing.T) {
	end := func(h int) *time.Time { return timePtr(clockAt(h, 0, 0)) }
	for _, c := range []struct {
		name    string
		windows []*v1alpha1.MaintenanceWindow
		want    string
	}{
		{"the later end", []*v1alpha1.MaintenanceWindow{
			declared("early", clockAt(1, 0, 0), end(6), 10*time.Minute), declared("late", clockAt(2, 0, 0), end(8), 10*time.Minute)}, "late"},
		{"the same, created the other way round", []*v1alpha1.MaintenanceWindow{
			declared("late", clockAt(2, 0, 0), end(8), 10*time.Minute), declared("early", clockAt(1, 0, 0), end(6), 10*time.Minute)}, "late"},
		{"the settle counts", []*v1alpha1.MaintenanceWindow{
			declared("short-end-long-settle", clockAt(1, 0, 0), end(6), 3*time.Hour), declared("long-end-short-settle", clockAt(1, 0, 0), end(7), 10*time.Minute)}, "short-end-long-settle"},
		{"an open window", []*v1alpha1.MaintenanceWindow{
			declared("closed", clockAt(1, 0, 0), end(9), 10*time.Minute), declared("open", clockAt(3, 0, 0), nil, 10*time.Minute)}, "open"},
		{"equal ends go by name", []*v1alpha1.MaintenanceWindow{
			declared("b", clockAt(1, 0, 0), end(8), 10*time.Minute), declared("a", clockAt(2, 0, 0), end(8), 10*time.Minute)}, "a"},
		{"one window", []*v1alpha1.MaintenanceWindow{declared("only", clockAt(1, 0, 0), end(8), 10*time.Minute)}, "only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := clockAt(4, 0, 0)
			h, _ := maintained(t, &now)
			h.declare(c.windows...)
			h.raise()
			h.pass(1)
			_, message := reasonOf(t, h.get(quiet))
			eq(t, "message", message, "suppressed for maintenance: "+c.want)
		})
	}
}

// A firing a window suppressed is an Event on the Alert and status.lastSuppressed, once per
// interval: the passes in between add neither, the pass an interval later adds one of each.
func TestASuppressedFiringIsRecordedOncePerInterval(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, events := maintained(t, &now)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	got := h.recordFirings()
	h.raise()
	for i := range 6 { // 04:00 to 04:05, one pass a minute
		now = clockAt(4, i, 0)
		h.pass(1)
		if i == 3 {
			eq(t, "events within the first interval", len(events.got), 1)
		}
	}
	// the pass at 04:00 records; 04:05 is one full interval later and records again
	eq(t, "events", events.got, []recorded{
		{ns + "/" + quiet, "Normal", "SuppressedForMaintenance", "fired; suppressed for maintenance: nightly"},
		{ns + "/" + quiet, "Normal", "SuppressedForMaintenance", "fired; suppressed for maintenance: nightly"},
	})
	st := h.status(quiet).LastSuppressed
	if st == nil || st.Window != nightly || !st.At.Time.Equal(clockAt(4, 5, 0)) {
		t.Fatalf("lastSuppressed %+v, want the 04:05 firing", st)
	}
	eq(t, "no incident", len(*got), 0)
}

// A different window than the one last recorded is recorded at once, inside the interval.
func TestAnotherWindowRecordsAgainAtOnce(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, events := maintained(t, &now)
	h.declare(declared("first", clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	h.raise()
	h.pass(1)
	eq(t, "one", len(events.got), 1)
	now = clockAt(4, 1, 0)
	h.declare(declared("second", clockAt(3, 0, 0), timePtr(clockAt(9, 0, 0)), 10*time.Minute))
	h.pass(1)
	eq(t, "named", h.status(quiet).LastSuppressed.Window, "second")
	eq(t, "two", len(events.got), 2)
}

// A quiet pass writes no status, and a window changes nothing about that: the condition holds one
// message while the window reaches the Alert, and its lastTransitionTime moves only at the edges.
// The control: the same comparison does see the condition flip at an edge.
func TestAQuietPassWithAWindowActiveLeavesTheStatusUnchanged(t *testing.T) {
	for _, state := range []string{"OK", "ALERT"} {
		t.Run(state, func(t *testing.T) {
			now := clockAt(4, 0, 0)
			h, _ := maintained(t, &now)
			h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
			h.pass(1)
			id := h.status(quiet).HyperdxAlertID
			h.api.Set("alerts", id, map[string]any{"state": state})
			h.pass(2) // the state is read, the firing is recorded
			before := h.status(quiet)
			eq(t, "suppressed", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonMaintenanceWindow)
			for i := 1; i <= 3; i++ { // within one interval of the recorded firing
				now = clockAt(4, i, 0)
				time.Sleep(5 * time.Millisecond)
				h.pass(1)
				if got := h.status(quiet); !reflect.DeepEqual(got, before) {
					t.Fatalf("a quiet pass changed the status:\n before %+v\n after  %+v", before, got)
				}
			}
			now = clockAt(7, 15, 0) // the edge: the condition flips
			h.pass(1)
			if reflect.DeepEqual(h.status(quiet), before) {
				t.Fatal("control: crossing the window's edge left the status unchanged, so the comparison proves nothing")
			}
			c := incidentsOf(t, h.get(quiet))
			eq(t, "after the edge", []any{c.Status, c.Reason}, []any{metav1.ConditionTrue, v1alpha1.ReasonCountsRecords})
		})
	}
}

// A window declared, or deleted, changes every Alert on the next pass, and the watch reconciles
// them now: allAlerts names every Alert of every namespace.
func TestAWindowEventReconcilesEveryAlert(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now, alertCR("maintenance-a", "w", v1alpha1.AlertStatus{}), tenantCR(teamA, "maintenance-b", "w"))
	got := allAlerts(h.kube)(ctx, declared(nightly, clockAt(2, 0, 0), nil, 0))
	eq(t, "requests", len(got), 2)
	names := map[reconcile.Request]bool{}
	for _, r := range got {
		names[r] = true
	}
	for _, want := range []types.NamespacedName{{Namespace: ns, Name: "maintenance-a"}, {Namespace: teamA, Name: "maintenance-b"}} {
		if !names[reconcile.Request{NamespacedName: want}] {
			t.Errorf("%v not reconciled", want)
		}
	}
	// a deleted window is gone from the next read
	w := declared(nightly, clockAt(2, 0, 0), nil, 10*time.Minute)
	h.declare(w)
	h.pass(1)
	eq(t, "inside", incidentsOf(t, h.get("maintenance-a")).Reason, v1alpha1.ReasonMaintenanceWindow)
	if err := h.kube.Delete(ctx, w); err != nil {
		t.Fatal(err)
	}
	h.pass(1)
	eq(t, "after the delete", incidentsOf(t, h.get("maintenance-a")).Reason, v1alpha1.ReasonCountsRecords)
}

// A cluster without the kind (served false) reads no window: the pass neither lists a kind the
// apiserver lacks nor fails.
func TestWithoutTheKindNoWindowIsRead(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	h.declare(declared(nightly, clockAt(2, 0, 0), nil, 10*time.Minute))
	h.conn.windows.served = false
	h.pass(1)
	eq(t, "reason", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonCountsRecords)
	h.conn.windows.served = true
	h.pass(1)
	eq(t, "control: served", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonMaintenanceWindow)
}

// failingList is a reader whose List fails: the cache read that cannot be made.
type failingList struct{ client.Reader }

func (failingList) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("the cache is not available")
}

func readCondition(a *v1alpha1.Alert) (prv1.Condition, bool) {
	for _, c := range a.Status.Conditions {
		if c.Type == v1alpha1.TypeMaintenanceWindowsRead {
			return c, true
		}
	}
	return prv1.Condition{}, false
}

// Windows that cannot be read suppress nothing: the firing opens its incident, as with no window
// declared, and the Alert says that it read none, for each reason. The failure never silences.
// Controls: with the windows readable the same window suppresses, and the Alert carries no such
// condition; an Ignore Alert, which reads none anyway, carries none either.
func TestWindowsThatCannotBeReadSuppressNothingAndTheAlertSaysSo(t *testing.T) {
	for _, c := range []struct {
		name   string
		break_ func(h *harness)
		reason prv1.ConditionReason
	}{
		{"the kind is not served", func(h *harness) { h.conn.windows.served = false }, v1alpha1.ReasonWindowKindNotServed},
		{"the read fails", func(h *harness) { h.conn.windows.kube = failingList{h.kube} }, v1alpha1.ReasonWindowReadFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := clockAt(4, 0, 0)
			ignore := alertCR("maintenance-ignore", "w", v1alpha1.AlertStatus{})
			ignore.Spec.Interval, ignore.Spec.MaintenancePolicy = "5m", v1alpha1.MaintenanceIgnore
			a := alertCR(quiet, "w", v1alpha1.AlertStatus{})
			a.Spec.Interval = "5m"
			h, events := maintained(t, &now, a, ignore)
			h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
			got := h.recordFirings()

			// readable: suppressed, no condition (the control)
			h.raise()
			h.pass(1)
			if _, ok := readCondition(h.get(quiet)); ok {
				t.Fatal("control: an Alert that reads the windows carries the read condition")
			}
			eq(t, "control: suppressed", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonMaintenanceWindow)
			eq(t, "control: fired", *got, []firing{{ns, "maintenance-ignore"}})
			events.got = nil

			// not readable: the incident opens, the Alert says why, once
			c.break_(h)
			now = clockAt(4, 10, 0)
			h.pass(1)
			cond, ok := readCondition(h.get(quiet))
			if !ok || cond.Status != metav1.ConditionFalse || cond.Reason != c.reason {
				t.Fatalf("read condition %+v %v, want False %s", cond, ok, c.reason)
			}
			eq(t, "reason", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonCountsRecords)
			eq(t, "fired", *got, []firing{{ns, "maintenance-ignore"}, {ns, quiet}, {ns, "maintenance-ignore"}})
			eq(t, "no suppression recorded", len(events.got), 0)
			if _, ok := readCondition(h.get("maintenance-ignore")); ok {
				t.Error("an Ignore Alert carries the read condition")
			}

			// quiet passes write nothing more: the condition keeps its time
			for i := 1; i <= 2; i++ {
				now = clockAt(4, 10+i, 0)
				time.Sleep(1100 * time.Millisecond) // the second moves between passes
				h.pass(1)
			}
			again, _ := readCondition(h.get(quiet))
			eq(t, "the condition keeps its time", again.LastTransitionTime, cond.LastTransitionTime)
		})
	}
}

// A suppressed firing takes no slot of the once-per-poll gate: a window deleted mid-firing lets
// the next reconcile, 20 seconds later, open the incident. The control is an Alert with no window,
// which a second reconcile 20 seconds after its firing does not fire again.
func TestASuppressedFiringLeavesTheSlotToTheFirstRealOne(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	w := declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute)
	h.declare(w)
	got := h.recordFirings()
	h.raise()
	h.pass(1)
	eq(t, "suppressed", len(*got), 0)
	if err := h.kube.Delete(ctx, w); err != nil {
		t.Fatal(err)
	}
	now = clockAt(4, 0, 20)
	h.pass(1)
	eq(t, "the incident opens on the next reconcile", *got, []firing{{ns, quiet}})
	now = clockAt(4, 0, 40)
	h.pass(1)
	eq(t, "control: the slot a real firing takes still holds", len(*got), 1)
	now = clockAt(4, 1, 20)
	h.pass(1)
	eq(t, "the next poll fires again", len(*got), 2)
}

// While the windows cannot be read the Alert's status is written once, when the condition first
// appears, and not again: the passes a second or more apart leave the whole status as it was (a
// condition rebuilt with the time of the pass would change it every second). The control is the
// same Alert's status changing when the reason changes, and the condition going when the windows
// can be read again.
func TestTheUnreadConditionIsWrittenOnceNotPerPass(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	h.conn.windows.served = false
	h.pass(2)
	first := h.status(quiet)
	cond, ok := readCondition(h.get(quiet))
	if !ok {
		t.Fatal("no read condition while the kind is not served")
	}
	for i := 0; i < 3; i++ {
		time.Sleep(1100 * time.Millisecond) // the second moves between passes
		h.pass(1)
		if got := h.status(quiet); !reflect.DeepEqual(got, first) {
			t.Fatalf("pass %d changed the status:\n before %+v\n after  %+v", i+1, first, got)
		}
	}
	again, _ := readCondition(h.get(quiet))
	eq(t, "lastTransitionTime", again.LastTransitionTime, cond.LastTransitionTime)

	// control: another reason is a change, and readable windows remove the condition
	h.conn.windows = windowSource{kube: failingList{h.kube}, served: true}
	h.pass(1)
	changed, _ := readCondition(h.get(quiet))
	eq(t, "the reason changed", changed.Reason, v1alpha1.ReasonWindowReadFailed)
	h.conn.windows = windowSource{kube: h.kube, served: true}
	h.pass(1)
	if _, ok := readCondition(h.get(quiet)); ok {
		t.Fatal("the condition stays after the windows can be read again")
	}
}

// A failing read is logged when it starts or changes, once for all the Alerts of a pass.
func TestAFailingWindowReadIsLoggedOnce(t *testing.T) {
	var lines []string
	c := &connector{log: recordingLog{&lines}}
	err := errors.New("boom")
	for i := 0; i < 5; i++ {
		c.noteWindowRead(err)
	}
	eq(t, "five failing reads", len(lines), 1)
	c.noteWindowRead(errors.New("other"))
	eq(t, "a changed error", len(lines), 2)
	c.noteWindowRead(nil)
	eq(t, "readable again", len(lines), 3)
	c.noteWindowRead(nil)
	eq(t, "control: quiet while readable", len(lines), 3)
}

// recordingLog keeps the Info lines.
type recordingLog struct{ lines *[]string }

func (r recordingLog) Info(msg string, _ ...any)        { *r.lines = append(*r.lines, msg) }
func (r recordingLog) Debug(string, ...any)             {}
func (r recordingLog) Error(error, string, ...any)      {}
func (r recordingLog) Warn(string, ...any)              {}
func (r recordingLog) WithValues(...any) logging.Logger { return r }
func (r recordingLog) WithName(string) logging.Logger   { return r }

// --- status.suppressedBy ---

func (h *harness) editWindow(name string, fn func(*v1alpha1.MaintenanceWindow)) {
	h.t.Helper()
	var w v1alpha1.MaintenanceWindow
	if err := h.kube.Get(ctx, types.NamespacedName{Name: name}, &w); err != nil {
		h.t.Fatal(err)
	}
	fn(&w)
	if err := h.kube.Update(ctx, &w); err != nil {
		h.t.Fatal(err)
	}
}

// suppressedBy is status.suppressedBy as (window, until), until empty when absent, "-" when the
// field is absent altogether.
func suppressedBy(a *v1alpha1.Alert) [2]string {
	s := a.Status.SuppressedBy
	if s == nil {
		return [2]string{"-", ""}
	}
	if s.Until == nil {
		return [2]string{s.Window, ""}
	}
	return [2]string{s.Window, s.Until.UTC().Format("15:04:05")}
}

// agrees checks the field against the condition: present exactly while the condition is False with
// reason MaintenanceWindow, and naming the window its message names.
func agrees(t *testing.T, a *v1alpha1.Alert) {
	t.Helper()
	c := incidentsOf(t, a)
	s := a.Status.SuppressedBy
	if c.Reason != v1alpha1.ReasonMaintenanceWindow {
		if s != nil {
			t.Fatalf("suppressedBy %+v while the condition reads %s", s, c.Reason)
		}
		return
	}
	if s == nil || c.Message != v1alpha1.MaintenanceMessagePrefix+s.Window {
		t.Fatalf("suppressedBy %+v disagrees with the condition message %q", s, c.Message)
	}
}

// status.suppressedBy follows the condition: the window it names, until = end + settle + the
// Alert's interval, absent until while the window is open, appearing when the end is set, moving
// when the end moves earlier, switching with the message when a later-ending window appears, and
// gone in the pass the condition returns to True.
func TestSuppressedByFollowsTheCondition(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	h.declare(declared(nightly, clockAt(2, 0, 0), nil, 10*time.Minute))
	h.raise()
	check := func(what string, want [2]string) {
		t.Helper()
		h.pass(1)
		a := h.get(quiet)
		agrees(t, a)
		eq(t, what, suppressedBy(a), want)
	}
	check("an open window: no until", [2]string{nightly, ""})
	h.editWindow(nightly, func(w *v1alpha1.MaintenanceWindow) {
		e := metav1.NewTime(clockAt(7, 0, 0))
		w.Spec.End = &e
	})
	check("the end is set: until appears (end + settle + interval)", [2]string{nightly, "07:15:00"})
	h.editWindow(nightly, func(w *v1alpha1.MaintenanceWindow) {
		e := metav1.NewTime(clockAt(5, 0, 0))
		w.Spec.End = &e
	})
	check("the end moves earlier: until moves earlier", [2]string{nightly, "05:15:00"})
	h.declare(declared("later", clockAt(3, 0, 0), timePtr(clockAt(9, 0, 0)), 30*time.Minute))
	check("a later-ending window becomes the one named", [2]string{"later", "09:35:00"})
	h.declare(declared("openwin", clockAt(3, 30, 0), nil, 10*time.Minute))
	check("an open window is the latest", [2]string{"openwin", ""})
	h.editWindow("openwin", func(w *v1alpha1.MaintenanceWindow) {
		e := metav1.NewTime(clockAt(4, 30, 0))
		w.Spec.End = &e
	})
	check("closed: the other window is the latest again", [2]string{"later", "09:35:00"})
	now = clockAt(9, 35, 0)
	check("the condition returns: the field is gone", [2]string{"-", ""})
	eq(t, "condition", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonCountsRecords)
}

// Never on an Ignore Alert, on one that cannot read the windows, or on one a higher reason holds.
// The control is the same window giving a plain Alert its field.
func TestSuppressedByIsAbsentWhereTheConditionIsNotMaintenance(t *testing.T) {
	now := clockAt(4, 0, 0)
	ignore, paused, value, plain := alertCR("sb-ignore", "w", v1alpha1.AlertStatus{}), alertCR("sb-paused", "w", v1alpha1.AlertStatus{}),
		alertCR("sb-value", "w", v1alpha1.AlertStatus{}), alertCR("sb-plain", "w", v1alpha1.AlertStatus{})
	for _, a := range []*v1alpha1.Alert{ignore, paused, value, plain} {
		a.Spec.Interval = "5m"
	}
	ignore.Spec.MaintenancePolicy = v1alpha1.MaintenanceIgnore
	paused.Annotations = map[string]string{v1alpha1.AnnotationPaused: "true"}
	value.Spec.Value, value.Spec.Aggregation = "toFloat64OrZero(Body)", v1alpha1.AggregationSum
	h, _ := maintained(t, &now, ignore, paused, value, plain)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	h.raise()
	h.pass(1)
	for _, n := range []string{"sb-ignore", "sb-paused", "sb-value"} {
		agrees(t, h.get(n))
		eq(t, n, suppressedBy(h.get(n)), [2]string{"-", ""})
	}
	eq(t, "control", suppressedBy(h.get("sb-plain")), [2]string{nightly, "07:15:00"})

	h.conn.windows.served = false
	h.pass(1)
	eq(t, "windows unreadable", suppressedBy(h.get("sb-plain")), [2]string{"-", ""})
}

// With the field in the status a quiet pass still leaves the whole status as it was: it is a
// function of the windows and the Alert, never of the pass's clock inside the reach. The control
// is the end moving, which changes it.
func TestSuppressedByWritesNothingOnAQuietPass(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 10*time.Minute))
	h.raise()
	h.pass(2)
	before := h.status(quiet)
	if before.SuppressedBy == nil {
		t.Fatal("no suppressedBy while suppressed")
	}
	for i := 1; i <= 3; i++ {
		now = clockAt(4, i, 0)
		time.Sleep(1100 * time.Millisecond)
		h.pass(1)
		if got := h.status(quiet); !reflect.DeepEqual(got, before) {
			t.Fatalf("a quiet pass changed the status:\n before %+v\n after  %+v", before, got)
		}
	}
	h.editWindow(nightly, func(w *v1alpha1.MaintenanceWindow) {
		e := metav1.NewTime(clockAt(6, 0, 0))
		w.Spec.End = &e
	})
	h.pass(1)
	if reflect.DeepEqual(h.status(quiet), before) {
		t.Fatal("control: moving the end changed nothing")
	}
}

// until is rounded UP to the second, so it is never earlier than the moment the suppression really
// ends: a settle of 1.5 s puts the true end 1.5 s after the end, and until the next whole second.
// A second-aligned end stays exact (the control, and every other test of the field).
func TestSuppressedByUntilIsRoundedUpToTheSecond(t *testing.T) {
	now := clockAt(4, 0, 0)
	h, _ := maintained(t, &now)
	h.declare(declared(nightly, clockAt(2, 0, 0), timePtr(clockAt(7, 0, 0)), 1500*time.Millisecond))
	h.raise()
	h.pass(1)
	// end 07:00:00 + 1.5 s + 5 m = 07:05:01.5: suppressed until then, so until is 07:05:02
	eq(t, "until", suppressedBy(h.get(quiet)), [2]string{nightly, "07:05:02"})
	now = clockAt(7, 5, 1).Add(200 * time.Millisecond)
	h.pass(1)
	eq(t, "still suppressed just before the true end", incidentsOf(t, h.get(quiet)).Reason, v1alpha1.ReasonMaintenanceWindow)
	if u := h.get(quiet).Status.SuppressedBy.Until.Time; u.Before(now) {
		t.Fatalf("until %s is earlier than a moment the Alert is still suppressed (%s)", u, now)
	}
	// control: a whole-second settle is exact
	h.editWindow(nightly, func(w *v1alpha1.MaintenanceWindow) {})
	w2 := declared("exact", clockAt(2, 0, 0), timePtr(clockAt(8, 0, 0)), 2*time.Second)
	h.declare(w2)
	h.pass(1)
	eq(t, "exact", suppressedBy(h.get(quiet)), [2]string{"exact", "08:05:02"})
}
