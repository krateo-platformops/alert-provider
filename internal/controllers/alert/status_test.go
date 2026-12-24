package alert

import (
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	plconditions "github.com/krateo-platformops/plumbing/conditions"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
)

// reconcileRuntime is one reconcile of the home-namespace Alert name by provider-runtime's own
// Reconciler, wired as Setup wires it, so the status that reaches the fake apiserver is the one
// provider-runtime persists.
func (h *harness) reconcileRuntime(name string) {
	h.t.Helper()
	if _, err := h.runtime().Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}); err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
}

// An Alert whose Metric never came in time is refused; the pass that
// then creates its HyperDX alert must clear the refusal in the same status write, not leave a
// healthy Alert carrying the old error until the next poll.
func TestThePassThatCreatesTheAlertClearsTheRefusal(t *testing.T) {
	now := clockOn(10, 0, 0)
	setClock(t, &now)
	h := newHarness(t, metricAlertCR(budget, "llm-cost-usd", "increase", nil))

	h.reconcileRuntime(budget)
	now = now.Add(MetricWait)
	h.reconcileRuntime(budget)
	st := h.status(budget)
	eq(t, "refused phase", st.Phase, v1alpha1.PhaseInvalid)
	if !strings.Contains(st.Error, "no such Metric") {
		t.Fatalf("refusal not persisted: error %q", st.Error)
	}
	eq(t, "nothing pushed", len(h.api.All("alerts")), 0)

	h.addMetric(metricCR("llm-cost-usd", costMetric))
	h.reconcileRuntime(budget)

	if h.byName()[budget] == nil {
		t.Fatal("the pass created no HyperDX alert")
	}
	a := h.get(budget)
	eq(t, "phase", a.Status.Phase, v1alpha1.PhaseSynced)
	eq(t, "error", a.Status.Error, "")
	ready := a.GetCondition(prv1.TypeReady)
	eq(t, "ready", ready.Status, "True")
	eq(t, "ready reason", ready.Reason, prv1.ReasonAvailable)
}

// status.observedGeneration (provider-runtime v1.30.0): the runtime stamps the generation a pass
// read, for a kind implementing resource.GenerationObserver, so a parent's rollup can tell a
// current verdict from a stale one.

// generationAlert is an Alert at metadata.generation 3 whose last recorded generation is 1.
func generationAlert(name string, edit func(*v1alpha1.Alert)) *v1alpha1.Alert {
	a := alertCR(name, "SeverityText = 'error'", v1alpha1.AlertStatus{ObservedGeneration: 1})
	a.Generation = 3
	if edit != nil {
		edit(a)
	}
	return a
}

// A refused Alert reads as not stale: refuse() returns ResourceUpToDate false with Ready False, and
// the runtime still records the generation, so a rollup comparing it with metadata.generation sees
// the refusal as current.
func TestARefusedAlertRecordsItsObservedGeneration(t *testing.T) {
	h := newHarness(t, generationAlert("refused-gen", func(a *v1alpha1.Alert) {
		a.Spec.Threshold, a.Spec.ThresholdType = "0", "above"
	}))
	eq(t, "refuse() is not up to date", h.observe("refused-gen").ResourceUpToDate, false)
	h.reconcileRuntime("refused-gen")
	h.reconcileRuntime("refused-gen")
	a := h.get("refused-gen")
	ready := a.GetCondition(prv1.TypeReady)
	eq(t, "ready", ready.Status, metav1.ConditionFalse)
	eq(t, "ready reason", ready.Reason, plconditions.ReasonBlockedUntilSpecChange)
	eq(t, "observedGeneration", a.Status.ObservedGeneration, a.Generation)
	eq(t, "observedGeneration is 3", a.Status.ObservedGeneration, int64(3))
}

// A Ready=True Alert that is up to date records its generation.
func TestAnUpToDateReadyAlertRecordsItsObservedGeneration(t *testing.T) {
	h := newHarness(t, generationAlert("ready-gen", nil))
	h.reconcileRuntime("ready-gen")
	h.reconcileRuntime("ready-gen")
	a := h.get("ready-gen")
	eq(t, "ready", a.GetCondition(prv1.TypeReady).Status, metav1.ConditionTrue)
	eq(t, "observedGeneration", a.Status.ObservedGeneration, a.Generation)
}

// A pass HyperDX rate-limits is deferred: it observed nothing, so it records no generation.
func TestADeferredPassDoesNotRecordTheObservedGeneration(t *testing.T) {
	h := newHarness(t, generationAlert("deferred-gen", nil))
	h.api.Fail = func(method, kind, id string) int {
		if method == http.MethodGet && kind == "alerts" {
			return http.StatusTooManyRequests
		}
		return 0
	}
	if _, err := h.reconcileGoverned(governor(t), "deferred-gen"); err != nil {
		t.Fatalf("a 429 failed the reconcile: %v", err)
	}
	a := h.get("deferred-gen")
	eq(t, "deferred", a.GetCondition(prv1.TypeSynced).Reason, prv1.ReasonReconcileDeferred)
	eq(t, "observedGeneration", a.Status.ObservedGeneration, int64(1))
}

// status.observedAnnotationsDigest (provider-runtime v1.31.0): for a kind implementing
// resource.AnnotationsDigestObserver the runtime stamps the digest of the judged annotations its
// Ready was decided with, so a rollup can tell an edit it has not yet seen judged.

// An Alert's reconcile stamps the digest of its judged annotations, and a changed annotation
// changes the stamp. The control: the Alert implements the opt-in interface and the stamp is
// absent before the first pass, so the assertion cannot pass on a zero value (the digest of a
// non-empty judged set is never empty), and removing the opt-in (the setter) makes it fail.
func TestAnAlertRecordsTheDigestOfItsJudgedAnnotations(t *testing.T) {
	var _ resource.AnnotationsDigestObserver = &v1alpha1.Alert{}
	a := alertCR("digest", "SeverityText = 'error'", v1alpha1.AlertStatus{})
	a.Annotations = map[string]string{"krateo.io/deletion-policy": "orphan"}
	want := plconditions.JudgedAnnotationsDigest(a.Annotations)
	empty := plconditions.JudgedAnnotationsDigest(nil)
	if want == empty {
		t.Fatalf("control: the judged annotation does not change the digest (%q)", want)
	}
	eq(t, "digest before any pass", a.Status.ObservedAnnotationsDigest, "")

	h := newHarness(t, a)
	h.reconcileRuntime("digest")
	h.reconcileRuntime("digest")
	got := h.get("digest")
	eq(t, "ready "+string(got.GetCondition(prv1.TypeReady).Reason), got.GetCondition(prv1.TypeReady).Status, metav1.ConditionTrue)
	eq(t, "observedAnnotationsDigest", got.Status.ObservedAnnotationsDigest, want)
}
