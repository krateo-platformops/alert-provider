package alert

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
)

// The Alerts of these tests are absence alerts: below 100 over 15m, the shape of the default
// sre-telemetry-pipeline-stalled. The first sync is at 10:00:00 on the test clock, so the warm-up of
// one 15m window ends at 10:32:00: the span (10:15), one more interval (10:30), and the 2m slack.
const absent = "warmup-absent"

func clockOn(h, m, s int) time.Time { return time.Date(2026, 12, 19, h, m, s, 0, time.UTC) }

func absenceCR(name string, mod ...func(*v1alpha1.Alert)) *v1alpha1.Alert {
	a := alertCR(name, "w", v1alpha1.AlertStatus{})
	a.Spec.Interval, a.Spec.Threshold, a.Spec.ThresholdType = "15m", "100", "below"
	for _, f := range mod {
		f(a)
	}
	return a
}

// warm is a harness whose Alert is created (first synced) at 10:00:00 and is then ALERT, as an
// absence alert on a fresh install is.
func warm(t *testing.T, now *time.Time, alerts ...*v1alpha1.Alert) *harness {
	t.Helper()
	setClock(t, now)
	h := newHarness(t, alerts...)
	h.conn.firings.interval = time.Minute
	h.raise()
	return h
}

func opens(t *testing.T, a *v1alpha1.Alert) (string, string) {
	t.Helper()
	return reasonOf(t, a)
}

// The comparison decides whether an Alert is an absence alert: every thresholdType of the CRD, at
// thresholds each side of 0. The controller's Exceeds evaluated at 0 is the control: Absence must
// agree with it on every row, so the two cannot drift.
func TestWhichThresholdTypesAreAbsenceAlerts(t *testing.T) {
	for _, c := range []struct {
		kind, thr, max string
		want           bool
	}{
		{"below", "100", "", true},
		{"below", "1", "", true},
		{"below", "0", "", false}, // refused as a tautology, and 0 < 0 is false anyway
		{"below_or_equal", "0", "", true},
		{"below_or_equal", "5", "", true},
		{"equal", "0", "", true},
		{"equal", "3", "", false},
		{"not_equal", "3", "", true},
		{"not_equal", "0", "", false},
		{"not_between", "5", "10", true}, // the lower side: a count under 5 fires
		{"not_between", "0", "10", false},
		{"between", "5", "10", false}, // fires on rows that are there; an empty window is outside
		{"between", "0", "10", true},
		{"above", "1", "", false},
		{"above", "5", "", false},
		{"above_exclusive", "0", "", false},
		{"", "5", "", false}, // thresholdType defaults to above
	} {
		a := absenceCR("t", func(a *v1alpha1.Alert) {
			a.Spec.ThresholdType, a.Spec.Threshold, a.Spec.ThresholdMax = c.kind, json.Number(c.thr), json.Number(c.max)
		})
		if got := a.Absence(); got != c.want {
			t.Errorf("%s %s %s: Absence() = %v, want %v", c.kind, c.thr, c.max, got, c.want)
		}
		kind := c.kind
		if kind == "" {
			kind = "above"
		}
		if fires, ok := Exceeds(0, kind, json.Number(c.thr), json.Number(c.max)); ok && fires != a.Absence() {
			t.Errorf("%s %s %s: Absence() = %v but the comparison at 0 is %v", c.kind, c.thr, c.max, a.Absence(), fires)
		}
	}
	// the default threshold, as the controller reads it
	d := absenceCR("t", func(a *v1alpha1.Alert) { a.Spec.Threshold = "" })
	eq(t, "below with no threshold (1)", d.Absence(), true)
}

// The warm-up ends at first sync + span + one interval + the slack, to the second: a second before
// it nothing opens, at it the next pass opens the incident. The controls: an `above` alert opens at once, and so does the
// absence alert once the span has passed, so a component that never comes up still pages.
func TestAnAbsenceAlertOpensNoIncidentUntilOneSpanHasPassed(t *testing.T) {
	now := clockOn(10, 0, 0)
	h := warm(t, &now, absenceCR(absent), alertCR("warmup-above", "w", v1alpha1.AlertStatus{}))
	got := h.recordFirings()
	for _, c := range []struct {
		when   time.Time
		opened bool
	}{
		{clockOn(10, 0, 1), false}, {clockOn(10, 15, 0), false}, {clockOn(10, 31, 59), false}, {clockOn(10, 32, 0), true},
	} {
		now = c.when
		*got = nil
		h.conn.firings.last = map[types.UID]time.Time{} // the once-per-poll gate is not under test here
		h.pass(1)
		a := h.get(absent)
		eq(t, "state still mirrors HyperDX at "+c.when.Format("15:04:05"), a.Status.State, "ALERT")
		reason, msg := opens(t, a)
		wantFired := []firing{{ns, "warmup-above"}}
		if c.opened {
			wantFired = []firing{{ns, absent}, {ns, "warmup-above"}}
			eq(t, "reason", reason, "CountsRecords")
		} else {
			eq(t, "reason", reason, "WarmingUp")
			if !strings.Contains(msg, "until 2026-12-19T10:32:00Z") {
				t.Errorf("message does not name until when: %q", msg)
			}
		}
		sortFirings(*got)
		eq(t, "fired at "+c.when.Format("15:04:05"), *got, wantFired)
	}
	eq(t, "the above alert is never warming", h.get("warmup-above").Status.FirstSyncedAt != nil, true)
	r, _ := opens(t, h.get("warmup-above"))
	eq(t, "above", r, "CountsRecords")
}

// The span is interval x consecutiveWindows: 3 windows of 5m are 15m, not 5m, and the warm-up ends
// 22m after the first sync (15m, one more 5m interval, 2m slack).
func TestTheWarmupSpanIncludesConsecutiveWindows(t *testing.T) {
	now := clockOn(10, 0, 0)
	h := warm(t, &now, absenceCR(absent, func(a *v1alpha1.Alert) { a.Spec.Interval, a.Spec.ConsecutiveWindows = "5m", 3 }))
	got := h.recordFirings()
	for _, c := range []struct {
		when   time.Time
		reason string
	}{
		{clockOn(10, 5, 0), "WarmingUp"}, {clockOn(10, 15, 0), "WarmingUp"}, {clockOn(10, 21, 59), "WarmingUp"}, {clockOn(10, 22, 0), "CountsRecords"},
	} {
		now = c.when
		h.pass(1)
		r, _ := opens(t, h.get(absent))
		eq(t, "reason at "+c.when.Format("15:04:05"), r, c.reason)
	}
	eq(t, "fired once the span passed", len(*got) > 0, true)
	// the control: one window, the span is the interval
	one := absenceCR("warmup-one", func(a *v1alpha1.Alert) { a.Spec.Interval = "5m" })
	eq(t, "span", one.WarmupSpan(), 5*time.Minute)
	eq(t, "span of 3", absenceCR("x", func(a *v1alpha1.Alert) { a.Spec.Interval, a.Spec.ConsecutiveWindows = "5m", 3 }).WarmupSpan(), 15*time.Minute)
}

// The anchor is set in the status write that obtains the id, and never moves, a recreate of the
// HyperDX alert included.
func TestTheAnchorIsSetOnceAndNeverMoves(t *testing.T) {
	now := clockOn(10, 0, 0)
	h := warm(t, &now, absenceCR(absent))
	first := h.status(absent)
	if first.FirstSyncedAt == nil || !first.FirstSyncedAt.Time.Equal(clockOn(10, 0, 0)) {
		t.Fatalf("firstSyncedAt = %v, want 10:00:00 with the id obtained", first.FirstSyncedAt)
	}
	now = clockOn(10, 5, 0)
	h.pass(2)
	eq(t, "unmoved by passes", h.status(absent).FirstSyncedAt.UTC(), clockOn(10, 0, 0))

	// the HyperDX alert disappears: the next pass creates another, with another id
	oldID := first.HyperdxAlertID
	if err := hyperdx.New(h.api.URL, "k").DeleteAlert(context.Background(), oldID); err != nil {
		t.Fatal(err)
	}
	now = clockOn(10, 7, 0)
	h.pass(1)
	after := h.status(absent)
	if after.HyperdxAlertID == "" || after.HyperdxAlertID == oldID {
		t.Fatalf("control: the alert was not recreated (id %q, was %q)", after.HyperdxAlertID, oldID)
	}
	eq(t, "unmoved by a recreate", after.FirstSyncedAt.UTC(), clockOn(10, 0, 0))
	r, _ := opens(t, h.get(absent))
	eq(t, "still inside the original span", r, "WarmingUp")
	now = clockOn(10, 32, 0)
	h.pass(1)
	r, _ = opens(t, h.get(absent))
	eq(t, "the original span ends it, the recreate did not restart it", r, "CountsRecords")
}

// An Alert that already had an id before the field existed is not warmed up by the upgrade: its
// creationTimestamp is the anchor, written once.
func TestAnUpgradedAlertIsNotWarmedUp(t *testing.T) {
	now := clockOn(10, 0, 0)
	created := clockOn(6, 0, 0)
	h := warm(t, &now, absenceCR(absent, func(a *v1alpha1.Alert) { a.CreationTimestamp = metav1.NewTime(created) }))
	// the status as the previous version left it: an id, no firstSyncedAt
	h.editStatus(absent, func(s *v1alpha1.AlertStatus) { s.FirstSyncedAt = nil })
	if h.status(absent).HyperdxAlertID == "" {
		t.Fatal("control: no id")
	}
	got := h.recordFirings()
	now = clockOn(10, 1, 0)
	h.pass(1)
	a := h.get(absent)
	r, _ := opens(t, a)
	eq(t, "reason", r, "CountsRecords")
	eq(t, "fired", len(*got), 1)
	if a.Status.FirstSyncedAt == nil || !a.Status.FirstSyncedAt.Time.Equal(created) {
		t.Fatalf("firstSyncedAt = %v, want the creationTimestamp %v", a.Status.FirstSyncedAt, created)
	}
	// the control: the same Alert, not yet synced, is not an upgrade; it warms up from its first sync
	fresh := absenceCR("warmup-fresh", func(a *v1alpha1.Alert) { a.CreationTimestamp = metav1.NewTime(created) })
	_, ok := fresh.WarmupAnchor()
	eq(t, "an unsynced Alert has no anchor", ok, false)
}

// Paused and an aggregated value come before the warm-up, a declared window too: with the window
// over, the warm-up is what remains, so there is no gap between the reasons.
func TestWarmupPrecedence(t *testing.T) {
	now := clockOn(10, 0, 0)
	paused := absenceCR("warmup-paused", func(a *v1alpha1.Alert) { a.Annotations = map[string]string{v1alpha1.AnnotationPaused: "true"} })
	value := absenceCR("warmup-value", func(a *v1alpha1.Alert) {
		a.Spec.Value, a.Spec.Aggregation = "toFloat64OrZero(Body)", v1alpha1.AggregationSum
	})
	h := warm(t, &now, absenceCR(absent), paused, value)
	// a window over the first 5 minutes, no settle: it reaches an Alert until 10:05 + 15m = 10:20.
	h.declare(declared(nightly, clockOn(9, 0, 0), timePtr(clockOn(10, 2, 0)), 0))
	for _, c := range []struct {
		when time.Time
		want map[string]string
	}{
		{clockOn(10, 1, 0), map[string]string{absent: "MaintenanceWindow", "warmup-paused": "Paused", "warmup-value": "AggregatedValue"}},
	} {
		now = c.when
		h.pass(1)
		for n, w := range c.want {
			r, _ := opens(t, h.get(n))
			eq(t, n, r, w)
		}
	}
	// A window whose reach outlasts the span (30m interval): the window is what the Alert reads until it lets go.
	h2now := clockOn(10, 0, 0)
	h2 := warm(t, &h2now, absenceCR(absent, func(a *v1alpha1.Alert) { a.Spec.Interval = "30m" }))
	h2.declare(declared(nightly, clockOn(9, 0, 0), timePtr(clockOn(10, 1, 0)), 0))
	h2now = clockOn(10, 20, 0) // window reach ended at 10:31 (end + 30m interval): still inside
	h2.pass(1)
	r, _ := opens(t, h2.get(absent))
	eq(t, "inside the window's reach", r, "MaintenanceWindow")
	h2now = clockOn(10, 31, 0)
	h2.pass(1)
	r, _ = opens(t, h2.get(absent))
	eq(t, "window over at 10:31, the warm-up (30m span, 30m interval, 2m slack) ends at 11:02", r, "WarmingUp")
	h2now = clockOn(11, 2, 0)
	h2.pass(1)
	r, _ = opens(t, h2.get(absent))
	eq(t, "warm-up over", r, "CountsRecords")

	h3now := clockOn(10, 0, 0)
	h3 := warm(t, &h3now, absenceCR(absent, func(a *v1alpha1.Alert) { a.Spec.Interval, a.Spec.ConsecutiveWindows = "5m", 6 }))
	h3.declare(declared(nightly, clockOn(9, 0, 0), timePtr(clockOn(10, 1, 0)), 0))
	h3now = clockOn(10, 2, 0)
	h3.pass(1)
	r, _ = opens(t, h3.get(absent))
	eq(t, "window reach to 10:06", r, "MaintenanceWindow")
	h3now = clockOn(10, 7, 0)
	h3.pass(1)
	r, msg := opens(t, h3.get(absent))
	eq(t, "the window is over, the warm-up (30m span, 5m interval, 2m slack) is not", r, "WarmingUp")
	if !strings.Contains(msg, "10:37:00") {
		t.Errorf("message %q", msg)
	}
	h3now = clockOn(10, 30, 0)
	h3.pass(1)
	r, _ = opens(t, h3.get(absent))
	eq(t, "span over, warm-up not", r, "WarmingUp")
	h3now = clockOn(10, 37, 0)
	h3.pass(1)
	r, _ = opens(t, h3.get(absent))
	eq(t, "warm-up over", r, "CountsRecords")
}

// The warm-up changes the status at its edges only: quiet passes inside it write nothing, and the
// condition keeps its transition time until the warm-up ends. The control is the warm-up ending.
func TestAQuietPassWhileWarmingWritesNothing(t *testing.T) {
	now := clockOn(10, 0, 0)
	h := warm(t, &now, absenceCR(absent))
	now = clockOn(10, 1, 0)
	h.pass(1)
	before := h.status(absent)
	for i := 2; i <= 5; i++ {
		now = clockOn(10, i, 0)
		h.pass(1)
		if got := h.status(absent); !reflect.DeepEqual(got, before) {
			t.Fatalf("a quiet pass changed the status:\n before %+v\n after  %+v", before, got)
		}
	}
	now = clockOn(10, 32, 0)
	h.pass(1)
	if reflect.DeepEqual(h.status(absent).Conditions, before.Conditions) {
		t.Fatal("control: the end of the span changed nothing")
	}
}

// The reconcile is requeued for the end of the warm-up when that comes before the next poll, and
// is left alone otherwise.
func TestTheWarmupEndRequeuesTheAlert(t *testing.T) {
	now := clockOn(10, 0, 0)
	h := warm(t, &now, absenceCR(absent), alertCR("warmup-above", "w", v1alpha1.AlertStatus{}))
	h.pass(1)
	inner := reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
		return reconcile.Result{RequeueAfter: time.Minute}, nil
	})
	w := &warmupEdge{inner: inner, kube: h.kube}
	req := func(n string) reconcile.Request {
		return reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: n}}
	}
	for _, c := range []struct {
		name string
		when time.Time
		want time.Duration
	}{
		{absent, clockOn(10, 31, 30), 30*time.Second + warmupSlack},
		{absent, clockOn(10, 5, 0), time.Minute},           // the poll comes first
		{absent, clockOn(10, 32, 0), time.Minute},          // over: nothing to wait for
		{"warmup-above", clockOn(10, 31, 30), time.Minute}, // not an absence alert
	} {
		now = c.when
		res, err := w.Reconcile(context.Background(), req(c.name))
		if err != nil {
			t.Fatal(err)
		}
		eq(t, c.name+" at "+c.when.Format("15:04:05"), res.RequeueAfter, c.want)
	}
}

// A pass that asks to come back at once is not put off to the end of the warm-up. The first pass of
// a deletion and a write that met a conflict both ask for it; controller-runtime reads RequeueAfter
// before Requeue, so any RequeueAfter here would win.
func TestTheWarmupEndNeverDelaysAnImmediateRequeue(t *testing.T) {
	now := clockOn(10, 0, 0)
	h := warm(t, &now, absenceCR(absent))
	h.pass(1)
	now = clockOn(10, 5, 0)
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: absent}}
	run := func(inner reconcile.Result) reconcile.Result {
		t.Helper()
		w := &warmupEdge{kube: h.kube, inner: reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
			return inner, nil
		})}
		res, err := w.Reconcile(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if got := run(reconcile.Result{}); got.RequeueAfter <= 0 {
		t.Fatal("control: the Alert is not warming up, so this test proves nothing")
	}
	atOnce := reconcile.Result{Requeue: true} //nolint:staticcheck // SA1019: what provider-runtime returns.
	eq(t, "a live Alert, at once", run(atOnce), atOnce)

	// Being deleted, its finalizer still on it: nothing is added, whatever the inner pass returned.
	a := h.get(absent)
	if len(a.Finalizers) == 0 {
		t.Fatal("control: the Alert has no finalizer, so the delete below would remove it at once")
	}
	if err := h.kube.Delete(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if h.get(absent).DeletionTimestamp == nil {
		t.Fatal("control: the Alert is not being deleted")
	}
	eq(t, "a deleted Alert, at once", run(atOnce), atOnce)
	eq(t, "a deleted Alert, done", run(reconcile.Result{}), reconcile.Result{})
}
