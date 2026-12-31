package alert

import (
	"context"
	"testing"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// scoped is a harness whose provider holds the Alerts outside ns to their own namespace, as Setup does.
func scoped(t *testing.T, a *v1alpha1.Alert) *harness {
	t.Helper()
	h := newHarness(t, a)
	h.conn.scope = newScope(ns, nil)
	h.conn.firings.scope = h.conn.scope
	return h
}

func TestAMetricAlertOutsideThePlatformReadsItsOwnPoints(t *testing.T) {
	a := metricAlertCR("m", "cost", "increase", map[string]string{"env": "x"})
	a.Namespace, a.UID = teamA, "uid-team-a-m"
	m := metricCR("cost", costMetric)
	m.Namespace = teamA
	h := scoped(t, a)
	h.addMetric(m)
	h.pass(2)
	live := h.byName()[teamA+"/m"]
	if live == nil {
		t.Fatalf("no HyperDX alert: %+v", h.getIn(teamA, "m").Status)
	}
	eq(t, "where", h.api.WhereOf(live), scopedCond+" AND ((Attributes['env'] = 'x' OR ResourceAttributes['env'] = 'x'))")
	h.api.ClearWrites()
	h.pass(2)
	eq(t, "writes of a further pass", len(nonWebhookWrites(h.api)), 0)
}

func TestTheComparisonReadsTheRowsTheAlertCounts(t *testing.T) {
	const where = "ServiceName = 'x'"
	h := scoped(t, tenantCR(teamA, "l", where))
	var read incident.Records
	h.conn.firings.fire = func(_ context.Context, _ incident.Alert, r incident.Records) { read = r }
	h.pass(1)
	h.api.Set("alerts", h.getIn(teamA, "l").Status.HyperdxAlertID, map[string]any{"state": "ALERT"})
	h.pass(1)
	if read == nil {
		t.Fatal("the Alert did not fire")
	}
	before := len(h.api.SeriesRequests())
	_, _ = read(ctx, where, 300)
	reqs := h.api.SeriesRequests()
	if len(reqs) != before+1 {
		t.Fatalf("%d reads, want 1", len(reqs)-before)
	}
	got := reqs[len(reqs)-1]["series"].([]any)[0].(map[string]any)["where"]
	eq(t, "read", got, scopedCond+" AND ("+where+")")
	eq(t, "tile", h.api.WhereOf(h.byName()[teamA+"/l"]), scopedCond+" AND ("+where+")")
}

func TestTheEvidenceIsOfTheAlertsOwnNamespace(t *testing.T) {
	e := &external{home: ns, scope: newScope(ns, nil), sel: hyperdx.Select{AggFn: "sum", Where: scopedCond, MetricName: "m", MetricType: "gauge"}}
	a := tenantCR(teamA, "l", "ServiceName = 'x'")
	eq(t, "every row", e.evidence(a).sel.Where, scopedCond)
	a.Spec.EvidenceWhere = "ServiceName = 'y'"
	eq(t, "evidenceWhere", e.evidence(a).sel.Where, scopedCond+" AND (ServiceName = 'y')")
	a.Spec.EvidenceWhere, a.Spec.MetricRef = "", &v1alpha1.MetricRef{Name: "m"}
	eq(t, "points", e.evidence(a).sel.Where, scopedCond)
	eq(t, "home", e.evidence(alertCR("l", "ServiceName = 'x'", v1alpha1.AlertStatus{})).sel.Where, "")
}
