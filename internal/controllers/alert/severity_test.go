package alert

import (
	"context"
	"testing"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// status.severity mirrors spec.severity on every pass, and is absent when the spec has none.
func TestStatusSeverityMirrorsTheSpecAndFollowsItsRemoval(t *testing.T) {
	a := alertCR("sev", "w", v1alpha1.AlertStatus{})
	a.Spec.Severity = v1alpha1.SeverityHigh
	h := newHarness(t, a, alertCR("plain", "w", v1alpha1.AlertStatus{}))

	h.reconcileRuntime("sev")
	h.reconcileRuntime("plain")
	eq(t, "mirror", h.status("sev").Severity, "High")
	eq(t, "no severity", h.status("plain").Severity, "")

	h.edit("sev", func(a *v1alpha1.Alert) { a.Spec.Severity = v1alpha1.SeverityLow })
	h.reconcileRuntime("sev")
	eq(t, "changed", h.status("sev").Severity, "Low")

	h.edit("sev", func(a *v1alpha1.Alert) { a.Spec.Severity = "" })
	h.reconcileRuntime("sev")
	eq(t, "removed", h.status("sev").Severity, "")
}

// The firing carries the Alert's current spec.severity to the incident writer.
func TestAFiringCarriesTheAlertsSeverity(t *testing.T) {
	a := alertCR("sev", "w", v1alpha1.AlertStatus{})
	a.Spec.Severity = v1alpha1.SeverityCritical
	h := newHarness(t, a, alertCR("plain", "w", v1alpha1.AlertStatus{}))
	got := map[string]string{}
	h.conn.firings.fire = func(_ context.Context, al incident.Alert, _ incident.Records) { got[al.Name] = al.Severity }
	h.pass(1)
	for _, n := range []string{"sev", "plain"} {
		h.api.Set("alerts", h.get(n).Status.HyperdxAlertID, map[string]any{"state": "ALERT"})
	}
	h.pass(1)
	eq(t, "severities", got, map[string]string{"sev": "Critical", "plain": ""})
}
