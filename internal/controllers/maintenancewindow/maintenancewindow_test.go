package maintenancewindow

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
)

func at(h, m int) time.Time { return time.Date(2026, 12, 18, h, m, 0, 0, time.UTC) }

// rig is a reconciler over a fake apiserver that counts the status writes.
type rig struct {
	t      *testing.T
	kube   client.Client
	r      *Reconciler
	now    time.Time
	writes int
}

func newRig(t *testing.T, w *v1alpha1.MaintenanceWindow) *rig {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := apis.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	g := &rig{t: t}
	g.kube = fake.NewClientBuilder().WithScheme(scheme).WithObjects(w).
		WithStatusSubresource(&v1alpha1.MaintenanceWindow{}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, opts ...client.SubResourceUpdateOption) error {
			g.writes++
			return c.SubResource(sub).Update(ctx, o, opts...)
		}}).Build()
	g.r = &Reconciler{Client: g.kube, Now: func() time.Time { return g.now }}
	return g
}

func (g *rig) reconcile(name string) ctrl.Result {
	g.t.Helper()
	res, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
	if err != nil {
		g.t.Fatal(err)
	}
	return res
}

func (g *rig) get(name string) *v1alpha1.MaintenanceWindow {
	g.t.Helper()
	var w v1alpha1.MaintenanceWindow
	if err := g.kube.Get(context.Background(), types.NamespacedName{Name: name}, &w); err != nil {
		g.t.Fatal(err)
	}
	return &w
}

func win(created time.Time, end *time.Time) *v1alpha1.MaintenanceWindow {
	w := &v1alpha1.MaintenanceWindow{ObjectMeta: metav1.ObjectMeta{Name: "nightly", CreationTimestamp: metav1.NewTime(created)},
		Spec: v1alpha1.MaintenanceWindowSpec{Start: metav1.NewTime(at(2, 0)), Reason: "r", Settle: &metav1.Duration{Duration: 10 * time.Minute}}}
	if end != nil {
		e := metav1.NewTime(*end)
		w.Spec.End = &e
	}
	return w
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

// The phase follows the clock through the window's edges, one status write per edge, and each
// reconcile asks to be woken at the next edge (just after it). A pass that finds the status as it
// should be writes nothing: the control is the write the edge makes.
func TestThePhaseIsWrittenAtTheEdgesOnly(t *testing.T) {
	g := newRig(t, win(at(1, 0), timePtr(at(7, 0))))
	steps := []struct {
		now    time.Time
		phase  string
		writes int // total after this reconcile
		wake   time.Duration
		inEff  metav1.ConditionStatus
	}{
		{at(1, 30), v1alpha1.WindowScheduled, 1, 30*time.Minute + Slack, metav1.ConditionFalse},
		{at(1, 45), v1alpha1.WindowScheduled, 1, 15*time.Minute + Slack, metav1.ConditionFalse}, // a pass between: no write
		{at(2, 0), v1alpha1.WindowActive, 2, 5*time.Hour + Slack, metav1.ConditionTrue},
		{at(4, 0), v1alpha1.WindowActive, 2, 3*time.Hour + Slack, metav1.ConditionTrue},
		{at(4, 0), v1alpha1.WindowActive, 2, 3*time.Hour + Slack, metav1.ConditionTrue},
		{at(7, 0), v1alpha1.WindowSettling, 3, 10*time.Minute + Slack, metav1.ConditionTrue},
		{at(7, 5), v1alpha1.WindowSettling, 3, 5*time.Minute + Slack, metav1.ConditionTrue},
		{at(7, 10), v1alpha1.WindowEnded, 4, 0, metav1.ConditionFalse},
		{at(9, 0), v1alpha1.WindowEnded, 4, 0, metav1.ConditionFalse},
	}
	for _, s := range steps {
		g.now = s.now
		res := g.reconcile("nightly")
		w := g.get("nightly")
		equal(t, s.now.Format("15:04")+" phase", w.Status.Phase, s.phase)
		equal(t, s.now.Format("15:04")+" writes", g.writes, s.writes)
		equal(t, s.now.Format("15:04")+" wake", res.RequeueAfter, s.wake)
		c := meta.FindStatusCondition(w.Status.Conditions, v1alpha1.ConditionInEffect)
		if c == nil || c.Status != s.inEff || c.Reason != s.phase {
			t.Errorf("%s InEffect %+v, want %s %s", s.now.Format("15:04"), c, s.inEff, s.phase)
		}
	}
}

// An open window is Active with no edge to wake at; closing it (a spec edit, which the watch
// reconciles) moves it to Settling.
func TestAnOpenWindowWakesNoOneUntilItIsClosed(t *testing.T) {
	g := newRig(t, win(at(1, 0), nil))
	g.now = at(3, 0)
	equal(t, "wake", g.reconcile("nightly").RequeueAfter, time.Duration(0))
	equal(t, "phase", g.get("nightly").Status.Phase, v1alpha1.WindowActive)
	g.now = at(20, 0)
	g.reconcile("nightly")
	equal(t, "writes while open", g.writes, 1)
	w := g.get("nightly")
	end := metav1.NewTime(at(20, 0))
	w.Spec.End = &end
	if err := g.kube.Update(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	g.now = at(20, 1)
	res := g.reconcile("nightly")
	equal(t, "phase", g.get("nightly").Status.Phase, v1alpha1.WindowSettling)
	equal(t, "wake", res.RequeueAfter, 9*time.Minute+Slack)
}

// declaredLate says the object was created after its start: the backfill of a past window, the
// control being the window declared ahead.
func TestAWindowDeclaredAfterItsStartSaysSo(t *testing.T) {
	for _, c := range []struct {
		name    string
		created time.Time
		late    bool
	}{
		{"declared ahead", at(1, 0), false},
		{"declared at the start", at(2, 0), false},
		{"declared during", at(3, 0), true},
		{"backfilled long after", at(2, 0).AddDate(0, 1, 0), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newRig(t, win(c.created, timePtr(at(7, 0))))
			g.now = at(23, 0)
			g.reconcile("nightly")
			w := g.get("nightly")
			equal(t, "declaredLate", w.Status.DeclaredLate, c.late)
			equal(t, "phase", w.Status.Phase, v1alpha1.WindowEnded)
		})
	}
}

func TestAWindowThatIsGoneNeedsNothing(t *testing.T) {
	g := newRig(t, win(at(1, 0), nil))
	g.now = at(3, 0)
	res, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "other"}})
	if err != nil || res.RequeueAfter != 0 {
		t.Fatalf("%v %v", res, err)
	}
}

func timePtr(t time.Time) *time.Time { return &t }

// Moving an end earlier into the past takes the window to Settling or Ended at once, with one
// status write and no wait for the old edge; the old end, in the future, had it Active. The
// control is the window left alone, which stays Active.
func TestAnEndMovedEarlierIntoThePastEndsTheWindowAtOnce(t *testing.T) {
	for _, c := range []struct {
		name  string
		to    time.Time
		phase string
		wake  time.Duration
	}{
		{"into the settle period", at(11, 55), v1alpha1.WindowSettling, 5*time.Minute + Slack},
		{"before the settle period", at(9, 0), v1alpha1.WindowEnded, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newRig(t, win(at(1, 0), timePtr(at(23, 0))))
			g.now = at(12, 0)
			g.reconcile("nightly")
			equal(t, "before", g.get("nightly").Status.Phase, v1alpha1.WindowActive)
			g.reconcile("nightly") // control: nothing moved, nothing written
			equal(t, "control writes", g.writes, 1)
			w := g.get("nightly")
			end := metav1.NewTime(c.to)
			w.Spec.End = &end
			if err := g.kube.Update(context.Background(), w); err != nil {
				t.Fatal(err)
			}
			res := g.reconcile("nightly")
			equal(t, "phase", g.get("nightly").Status.Phase, c.phase)
			equal(t, "writes", g.writes, 2)
			equal(t, "wake", res.RequeueAfter, c.wake)
		})
	}
}
