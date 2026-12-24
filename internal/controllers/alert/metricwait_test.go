package alert

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
)

// A chart that brings an Alert and its Metric together creates the Alert first. The Alert must wait
// for the Metric (Ready False, Unavailable, phase Pending, no refusal line) and sync when it comes;
// a Metric that never comes is refused once, after MetricWait, as it always was.

func waitHarness(t *testing.T, now *time.Time, alerts ...*v1alpha1.Alert) (*harness, func() []string) {
	t.Helper()
	setClock(t, now)
	h := newHarness(t, alerts...)
	logs := h.captureLogs()
	return h, func() []string {
		var out []string
		for _, l := range logs.Lines() {
			out = append(out, l.Msg)
		}
		return out
	}
}

func refused(lines []string) []string {
	var out []string
	for _, l := range lines {
		if strings.Contains(l, "refused: ") {
			out = append(out, l)
		}
	}
	return out
}

func readyOf(h *harness, name string) prv1.Condition { return h.get(name).GetCondition(prv1.TypeReady) }

func TestAnAlertWaitsForItsMetricAndSyncsWhenItArrives(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, lines := waitHarness(t, &now, metricAlertCR(budget, "llm-cost-usd", "increase", nil))

	h.reconcileRuntime(budget)
	st := h.status(budget)
	eq(t, "phase", st.Phase, v1alpha1.PhasePending)
	eq(t, "error", st.Error, "")
	c := readyOf(h, budget)
	eq(t, "ready", string(c.Status), "False")
	eq(t, "reason", string(c.Reason), string(prv1.ReasonUnavailable))
	eq(t, "message", c.Message, "waiting for Metric "+ns+"/llm-cost-usd")
	eq(t, "nothing pushed", len(h.api.All("alerts")), 0)

	// The Metric comes three seconds later.
	now = now.Add(3 * time.Second)
	h.addMetric(metricCR("llm-cost-usd", costMetric))
	h.reconcileRuntime(budget)
	if h.byName()[budget] == nil {
		t.Fatal("the pass created no HyperDX alert")
	}
	a := h.get(budget)
	eq(t, "phase", a.Status.Phase, v1alpha1.PhaseSynced)
	eq(t, "ready", string(a.GetCondition(prv1.TypeReady).Status), "True")
	eq(t, "no refusal line at any time", len(refused(lines())), 0)
	for _, l := range lines() {
		if strings.Contains(l, "refused") && strings.Contains(l, "reconciler") {
			t.Errorf("a line the refusal alert could count: %q", l)
		}
	}
}

func TestAMetricThatNeverComesIsRefusedOnceAfterTheLimit(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, lines := waitHarness(t, &now, metricAlertCR(budget, "nope", "increase", nil))

	h.reconcileRuntime(budget)
	start := readyOf(h, budget).LastTransitionTime
	// Every pass inside the limit leaves the start where it was, and writes no refusal.
	for _, d := range []time.Duration{time.Minute, 2 * time.Minute, MetricWait - time.Second} {
		now = clockOn(10, 0, 0).Add(d)
		h.reconcileRuntime(budget)
		eq(t, "phase", h.status(budget).Phase, v1alpha1.PhasePending)
		eq(t, "the start does not move", readyOf(h, budget).LastTransitionTime.Unix(), start.Unix())
		eq(t, "no refusal yet", len(refused(lines())), 0)
	}
	now = clockOn(10, 0, 0).Add(MetricWait)
	h.reconcileRuntime(budget)
	st := h.status(budget)
	eq(t, "phase", st.Phase, v1alpha1.PhaseInvalid)
	if !strings.Contains(st.Error, "no such Metric") {
		t.Errorf("error %q", st.Error)
	}
	eq(t, "reason", string(readyOf(h, budget).Reason), "BlockedUntilSpecChange")
	eq(t, "refused once", len(refused(lines())), 1)
	// And it stays refused, with no second wait and no second line.
	for i := 1; i <= 3; i++ {
		now = now.Add(time.Minute)
		h.reconcileRuntime(budget)
	}
	eq(t, "still invalid", h.status(budget).Phase, v1alpha1.PhaseInvalid)
	eq(t, "still one refusal line", len(refused(lines())), 1)
	eq(t, "nothing pushed", len(h.api.All("alerts")), 0)
}

// The start of the wait is in the status, so a restarted pod (nothing in memory) reads it and does not
// start again.
func TestARestartInTheMiddleOfTheWaitKeepsItsStart(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, lines := waitHarness(t, &now, metricAlertCR(budget, "nope", "increase", nil))
	h.reconcileRuntime(budget)
	now = clockOn(10, 4, 0)

	h.conn.alerts = newAlertsList(0) // what a new process has: no list, no cache
	h.reconcileRuntime(budget)
	eq(t, "still waiting at 4 minutes", h.status(budget).Phase, v1alpha1.PhasePending)
	now = clockOn(10, 5, 1)
	h.conn.alerts = newAlertsList(0)
	h.reconcileRuntime(budget)
	eq(t, "refused at 5 minutes from the first pass, not from the restart", h.status(budget).Phase, v1alpha1.PhaseInvalid)
	eq(t, "one refusal line", len(refused(lines())), 1)
}

func TestAChangedMetricRefStartsTheWaitAgain(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, _ := waitHarness(t, &now, metricAlertCR(budget, "nope", "increase", nil))
	h.reconcileRuntime(budget)
	now = clockOn(10, 4, 30)
	h.edit(budget, func(a *v1alpha1.Alert) { a.Spec.MetricRef.Name = "other" })
	h.reconcileRuntime(budget)
	eq(t, "waiting for the other", readyOf(h, budget).Message, "waiting for Metric "+ns+"/other")
	eq(t, "phase", h.status(budget).Phase, v1alpha1.PhasePending)
	now = clockOn(10, 6, 0) // five minutes since the FIRST name, 90 seconds since the second
	h.reconcileRuntime(budget)
	eq(t, "still waiting", h.status(budget).Phase, v1alpha1.PhasePending)
	now = clockOn(10, 9, 31)
	h.reconcileRuntime(budget)
	eq(t, "refused five minutes after the change", h.status(budget).Phase, v1alpha1.PhaseInvalid)

	// A refused Alert whose metricRef changes to another missing name waits again too.
	h.edit(budget, func(a *v1alpha1.Alert) { a.Spec.MetricRef.Name = "third" })
	h.reconcileRuntime(budget)
	eq(t, "waits again", h.status(budget).Phase, v1alpha1.PhasePending)
}

// An Alert already pushed whose Metric disappears waits as well, and nothing is deleted or changed
// in HyperDX meanwhile.
func TestAPushedAlertWhoseMetricDisappearsWaitsAndKeepsItsHyperDXAlert(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, lines := waitHarness(t, &now, metricAlertCR(budget, "llm-cost-usd", "increase", nil))
	h.addMetric(metricCR("llm-cost-usd", costMetric))
	h.reconcileRuntime(budget)
	id := h.status(budget).HyperdxAlertID
	if id == "" || h.byName()[budget] == nil {
		t.Fatal("control: the Alert was not pushed")
	}
	before := len(h.api.All("alerts"))
	dashboards := len(h.api.All("dashboards"))

	if err := h.kube.Delete(ctx, metricCR("llm-cost-usd", costMetric)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	h.reconcileRuntime(budget)
	a := h.get(budget)
	eq(t, "phase", a.Status.Phase, v1alpha1.PhasePending)
	eq(t, "the HyperDX alert id is kept", a.Status.HyperdxAlertID, id)
	eq(t, "no alert deleted", len(h.api.All("alerts")), before)
	eq(t, "no dashboard deleted", len(h.api.All("dashboards")), dashboards)
	eq(t, "no refusal line", len(refused(lines())), 0)

	// It comes back: Synced again, on the same HyperDX alert.
	h.addMetric(metricCR("llm-cost-usd", costMetric))
	now = now.Add(time.Minute)
	h.reconcileRuntime(budget)
	a = h.get(budget)
	eq(t, "phase", a.Status.Phase, v1alpha1.PhaseSynced)
	eq(t, "same HyperDX alert", a.Status.HyperdxAlertID, id)
}

// Deleting an Alert that waits is not held back: the first pass of the deletion finds nothing to
// remove in HyperDX and the second removes the finalizer, with no requeue delay added by the wait.
func TestAnAlertThatWaitsIsDeletedAtOnce(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, _ := waitHarness(t, &now, metricAlertCR(budget, "nope", "increase", nil))
	h.reconcileRuntime(budget)
	a := h.get(budget)
	if len(a.Finalizers) == 0 {
		t.Fatal("control: no finalizer, so the delete below would remove it at once")
	}
	if err := h.kube.Delete(ctx, a); err != nil {
		t.Fatal(err)
	}
	inner := h.runtime()
	w := &warmupEdge{inner: inner, kube: h.kube}
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: budget}}
	for i := 0; i < 3; i++ {
		res, err := w.Reconcile(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if res.RequeueAfter > 0 && h.getOrNil(budget) != nil {
			t.Fatalf("pass %d of the deletion asked to wait %s", i+1, res.RequeueAfter)
		}
	}
	if h.getOrNil(budget) != nil {
		t.Fatal("the Alert was not deleted within three passes")
	}
}

func (h *harness) getOrNil(name string) *v1alpha1.Alert {
	a := &v1alpha1.Alert{}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, a); err != nil {
		return nil
	}
	return a
}

// The wait is requeued for its end, and a Metric event enqueues the Alerts that name it.
func TestTheEndOfTheWaitRequeuesTheAlertAndAMetricEnqueuesItsAlerts(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, _ := waitHarness(t, &now, metricAlertCR(budget, "nope", "increase", nil),
		metricAlertCR("other-alert", "other", "increase", nil))
	h.reconcileRuntime(budget)
	now = clockOn(10, 4, 0)
	w := &warmupEdge{kube: h.kube, inner: reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
		return reconcile.Result{RequeueAfter: 10 * time.Minute}, nil
	})}
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: budget}}
	res, err := w.Reconcile(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "requeued for the end of the wait", res.RequeueAfter, time.Minute+warmupSlack)
	// The poll first: left alone.
	w.inner = reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
		return reconcile.Result{RequeueAfter: 10 * time.Second}, nil
	})
	res, _ = w.Reconcile(ctx, req)
	eq(t, "the poll comes first", res.RequeueAfter, 10*time.Second)

	got := alertsOfMetric(h.kube)(ctx, metricCR("nope", costMetric))
	eq(t, "the Alerts that name the Metric", got, []reconcile.Request{req})
	eq(t, "no Alert names it", len(alertsOfMetric(h.kube)(ctx, metricCR("unnamed", costMetric))), 0)
}
