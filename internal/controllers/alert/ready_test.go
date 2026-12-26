package alert

import (
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	plconditions "github.com/krateo-platformops/plumbing/conditions"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler/reconcilertest"
)

// provider-runtime v1.8.0's Ready contract: every Observe that succeeds sets Ready, and an error it
// returns after setting Ready is wrapped with reconciler.ReadyAssessed. One check per path.

// observeReady runs Observe once on the Alert through the contract's own helper and returns the
// Ready condition it left.
func (h *harness) observeReady(name string) (prv1.Condition, error) {
	h.t.Helper()
	a := &v1alpha1.Alert{}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, a); err != nil {
		h.t.Fatal(err)
	}
	ext, err := h.conn.Connect(ctx, a)
	if err != nil {
		h.t.Fatal(err)
	}
	_, oerr := reconcilertest.AssertObserveSetsReady(h.t, ctx, ext, a)
	return a.GetCondition(prv1.TypeReady), oerr
}

func TestReadyWhenTheHyperDXAlertIsYetToBeCreated(t *testing.T) {
	h := newHarness(t, alertCR("fresh", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	c, _ := h.observeReady("fresh")
	eq(t, "reason", c.Reason, prv1.ReasonCreating)
}

func TestReadyWhenUpToDate(t *testing.T) {
	h := newHarness(t, alertCR("synced", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.pass(2)
	c, _ := h.observeReady("synced")
	eq(t, "reason", c.Reason, prv1.ReasonAvailable)
}

func TestReadyWhenTheSpecDrifted(t *testing.T) {
	h := newHarness(t, alertCR("drifted", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.pass(2)
	h.edit("drifted", func(a *v1alpha1.Alert) { a.Spec.Threshold = "9" })
	c, _ := h.observeReady("drifted")
	eq(t, "reason", c.Reason, prv1.ReasonAvailable)
}

func TestReadyWhenATautologyIsRefused(t *testing.T) {
	a := alertCR("taut", "SeverityText = 'error'", v1alpha1.AlertStatus{})
	a.Spec.Threshold, a.Spec.ThresholdType = "0", "above"
	h := newHarness(t, a)
	c, _ := h.observeReady("taut")
	eq(t, "reason", c.Reason, plconditions.ReasonBlockedUntilSpecChange)
	eq(t, "status", c.Status, metav1.ConditionFalse)
	eq(t, "says why", c.Message != "", true)
}

// A refused Alert is terminal until its spec changes, so it must never read as converging.
func TestARefusedAlertNeverCarriesUnavailable(t *testing.T) {
	a := alertCR("taut-never", "SeverityText = 'error'", v1alpha1.AlertStatus{})
	a.Spec.Threshold, a.Spec.ThresholdType = "0", "above"
	h := newHarness(t, a)
	c, _ := h.observeReady("taut-never")
	if c.Reason == prv1.ReasonUnavailable {
		t.Fatalf("refused Alert carries Unavailable: %+v", c)
	}
	eq(t, "reason", c.Reason, plconditions.ReasonBlockedUntilSpecChange)
}

func TestReadyWhenTheTileIsRefused(t *testing.T) {
	// A Metric that is missing is refused only once the wait for it has passed (see waitForMetric).
	now := clockOn(10, 0, 0)
	setClock(t, &now)
	h := newHarness(t, metricAlertCR(budget, "no-such-metric", "increase", nil))
	h.reconcileRuntime(budget)
	now = now.Add(MetricWait)
	// observeReady resets Ready to the NotObserved marker first (reconcilertest.AssertObserveSetsReady),
	// which erases the wait's start; the refusal is made by a runtime pass, and observed after it.
	h.reconcileRuntime(budget)
	c, _ := h.observeReady(budget)
	eq(t, "reason", c.Reason, plconditions.ReasonBlockedUntilSpecChange)
	eq(t, "status", c.Status, metav1.ConditionFalse)
	eq(t, "says why", c.Message != "", true)
	eq(t, "says why", c.Message != "", true)
}

func TestReadyWhenBeingDeleted(t *testing.T) {
	h := newHarness(t, alertCR("gone", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.pass(2) // adds the finalizer, so the delete below leaves a deletionTimestamp
	a := h.get("gone")
	if err := h.kube.Delete(ctx, a); err != nil {
		t.Fatal(err)
	}
	c, _ := h.observeReady("gone")
	eq(t, "reason", c.Reason, prv1.ReasonDeleting)
}

// The tile read fails after Ready=Available mirrored HyperDX's live state: the error is
// ReadyAssessed, so the runtime keeps that Ready instead of replacing it with NotObserved.
func TestReadyStandsWhenTheTileReadFailsAfterIt(t *testing.T) {
	h := newHarness(t, alertCR("tileerr", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.pass(2)
	h.api.Fail = func(method, kind, _ string) int {
		if method == http.MethodGet && kind == "dashboards" {
			return http.StatusBadGateway
		}
		return 0
	}
	c, err := h.observeReady("tileerr")
	if err == nil || !reconciler.IsReadyAssessed(err) {
		t.Fatalf("want a ReadyAssessed error from the failed tile read, got %v", err)
	}
	eq(t, "reason", c.Reason, prv1.ReasonAvailable)
}

// An Alert that has never been Ready says Ready=False, Creating from its first reconcile on, whatever the pass then does:
// HyperDX rate-limits it (about 70 Alerts are created at once on a fresh install), or fails before the alert is created.
// An Alert that already is Ready is not flipped by a deferral or a 429.

// firstPass loads the Alert as the runtime hands it to a first pass (no Ready condition) and runs Connect and Observe on it.
func (h *harness) firstPass(name string) (*v1alpha1.Alert, passErrors) {
	h.t.Helper()
	a := &v1alpha1.Alert{}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, a); err != nil {
		h.t.Fatal(err)
	}
	ext, cerr := h.conn.Connect(ctx, a)
	if cerr != nil {
		return a, passErrors{connect: cerr}
	}
	_, oerr := ext.Observe(ctx, a)
	return a, passErrors{observe: oerr}
}

// passErrors are what Connect and Observe returned.
type passErrors struct{ connect, observe error }

func TestANeverReadyAlertSaysCreatingWhenHyperDXRateLimitsTheFirstPass(t *testing.T) {
	h := newHarness(t, alertCR("first", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.api.Fail = func(method, kind, _ string) int { return http.StatusTooManyRequests }
	a, errs := h.firstPass("first")
	if errs.connect != nil || errs.observe != nil {
		t.Fatalf("a deferral is no error: %+v", errs)
	}
	c := a.GetCondition(prv1.TypeReady)
	eq(t, "status", c.Status, metav1.ConditionFalse)
	eq(t, "reason", c.Reason, prv1.ReasonCreating)
}

func TestANeverReadyAlertSaysCreatingWhenConnectFails(t *testing.T) {
	h := newHarness(t, alertCR("firstc", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.api.Fail = func(method, kind, _ string) int { return http.StatusBadGateway }
	a, errs := h.firstPass("firstc")
	if errs.connect == nil || !reconciler.IsReadyAssessed(errs.connect) {
		t.Fatalf("want a ReadyAssessed error from Connect, got %v", errs.connect)
	}
	eq(t, "reason", a.GetCondition(prv1.TypeReady).Reason, prv1.ReasonCreating)
}

// Observe of an Alert that was never created reads the alerts list first (alert.go, observe: e.alerts.get, which calls
// hdx.ListAlerts at listcache.go:74), and Update creates it only after that. Connect lists alerts too, but only when it creates the
// webhook (webhook.go:80, reset), so the webhook is made by a first Connect (a later Connect finds it: webhook.go:47, created=false, no list); the failure is set
// after that, so the list failure is Observe's own, and the test counts that the hook was hit and not by Connect.
func TestANeverReadyAlertSaysCreatingWhenObserveFailsBeforeTheAlertIsCreated(t *testing.T) {
	h := newHarness(t, alertCR("firsto", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	a := &v1alpha1.Alert{}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: "firsto"}, a); err != nil {
		t.Fatal(err)
	}
	if _, err := h.conn.Connect(ctx, a); err != nil { // makes the webhook (and lists alerts once, before the failure is set)
		t.Fatalf("warm-up connect: %v", err)
	}
	hits := 0
	h.api.Fail = func(method, kind, _ string) int {
		if method == http.MethodGet && kind == "alerts" {
			hits++
			return http.StatusBadGateway
		}
		return 0
	}
	ext, err := h.conn.Connect(ctx, a)
	if err != nil {
		t.Fatalf("connect must not fail here: %v", err)
	}
	if hits != 0 {
		t.Fatalf("connect listed alerts %d times: the hook would hit Connect, not Observe", hits)
	}
	_, oerr := ext.Observe(ctx, a)
	if hits == 0 {
		t.Fatal("the failing hook was never hit: this test proves nothing")
	}
	if oerr == nil || !reconciler.IsReadyAssessed(oerr) {
		t.Fatalf("want a ReadyAssessed error from Observe, got %v", oerr)
	}
	eq(t, "reason", a.GetCondition(prv1.TypeReady).Reason, prv1.ReasonCreating)
}

// MUTATION: setting Creating whatever Ready is flips this Alert to False.
func TestAnAlertThatIsReadyIsNotFlippedByARateLimit(t *testing.T) {
	h := newHarness(t, alertCR("ready", "SeverityText = 'error'", v1alpha1.AlertStatus{}))
	h.pass(2)
	h.api.Fail = func(method, kind, _ string) int { return http.StatusTooManyRequests }
	a := &v1alpha1.Alert{}
	if err := h.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: "ready"}, a); err != nil {
		t.Fatal(err)
	}
	a.SetConditions(prv1.Available())
	if neverSynced(a) {
		t.Fatal("the Alert was never synced")
	}
	ext, err := h.conn.Connect(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ext.Observe(ctx, a); err != nil {
		t.Fatal(err)
	}
	eq(t, "status", a.GetCondition(prv1.TypeReady).Status, metav1.ConditionTrue)
	eq(t, "reason", a.GetCondition(prv1.TypeReady).Reason, prv1.ReasonAvailable)
	// the same for an error that is not a rate limit: no Creating is written over a synced Alert's Ready
	h.api.Fail = func(method, kind, _ string) int { return http.StatusBadGateway }
	a.SetConditions(prv1.Available())
	if ext, err = h.conn.Connect(ctx, a); err == nil {
		_, err = ext.Observe(ctx, a)
	}
	if reconciler.IsReadyAssessed(err) {
		t.Errorf("an error on a synced Alert was marked ReadyAssessed: %v", err)
	}
	eq(t, "reason", a.GetCondition(prv1.TypeReady).Reason, prv1.ReasonAvailable)
}

// A synced Alert that reads NotObserved after an earlier error is not called Creating: it was Ready once.
func TestASyncedAlertThatReadsNotObservedIsNotCalledCreating(t *testing.T) {
	a := alertCR("synced-unknown", "SeverityText = 'error'", v1alpha1.AlertStatus{HyperdxAlertID: "id-1"})
	markCreating(a)
	eq(t, "condition", a.GetCondition(prv1.TypeReady).Reason == prv1.ReasonCreating, false)
}

// Deletion is not touched: an Alert being deleted says Deleting, never Creating.
func TestDeletionIsNotMarkedCreating(t *testing.T) {
	a := alertCR("going", "SeverityText = 'error'", v1alpha1.AlertStatus{})
	now := metav1.Now()
	a.DeletionTimestamp = &now
	markCreating(a)
	eq(t, "no condition", a.GetCondition(prv1.TypeReady).Reason == prv1.ReasonCreating, false)
	e := &external{home: ns}
	if _, err := e.observe(ctx, a); err != nil {
		t.Fatal(err)
	}
	eq(t, "reason", a.GetCondition(prv1.TypeReady).Reason, prv1.ReasonDeleting)
}
