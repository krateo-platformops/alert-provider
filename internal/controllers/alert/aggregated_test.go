package alert

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

func volumeAlert(opens bool, groups ...v1alpha1.AlertGroup) *v1alpha1.Alert {
	a := alertCR("vol", "", v1alpha1.AlertStatus{Groups: groups})
	a.Spec.MetricRef = &v1alpha1.MetricRef{Name: "volume-used"}
	a.Spec.Aggregation, a.Spec.Interval, a.Spec.Threshold = v1alpha1.AggregationMin, "15m", "90"
	a.Spec.GroupBy = []string{"k8s.namespace.name", "k8s.persistentvolumeclaim.name"}
	a.Spec.Severity, a.Spec.OpensIncident = "Critical", opens
	return a
}

func claimGroup(ns, name, v string) v1alpha1.AlertGroup {
	return v1alpha1.AlertGroup{Group: map[string]string{"k8s.namespace.name": ns, "k8s.persistentvolumeclaim.name": name}, Value: json.Number(v), Since: "2026-12-23T10:00:00Z"}
}

// An Alert already in ALERT when it gets opensIncident (or the provider that reads it is installed)
// opens its incidents on its very next pass, from the groups status already lists: not at its next
// change.
func TestAnAlertAlreadyFiringOpensItsIncidentsAtOnce(t *testing.T) {
	var aggregated []incident.Alert
	var rows int
	f := &firings{home: ns, log: logging.NewNopLogger(), ctx: ctx, last: map[types.UID]time.Time{}, interval: time.Minute,
		run:            func(f func()) { f() },
		fire:           func(context.Context, incident.Alert, incident.Records) { rows++ },
		fireAggregated: func(_ context.Context, a incident.Alert) { aggregated = append(aggregated, a) }}
	a := volumeAlert(true, claimGroup("a", "data-0", "93.5"), claimGroup("b", "data-1", "95"))
	f.start(ctx, a, nil, "ALERT", maintenance{at: time.Now()})
	if rows != 0 || len(aggregated) != 1 {
		t.Fatalf("rows firings %d, aggregated firings %d", rows, len(aggregated))
	}
	ag := aggregated[0].Aggregated
	eq(t, "groups", len(ag.Groups), 2)
	eq(t, "metric", ag.Metric, "volume-used")
	eq(t, "aggregation", ag.Aggregation, v1alpha1.AggregationMin)
	eq(t, "severity", aggregated[0].Severity, "Critical")
	eq(t, "group value", ag.Groups[1].Value, "95")
}

func TestWithoutOpensIncidentAnAggregatedFiringStaysSilent(t *testing.T) {
	calls := 0
	f := &firings{home: ns, log: logging.NewNopLogger(), ctx: ctx, last: map[types.UID]time.Time{}, interval: time.Minute,
		run:            func(f func()) { f() },
		fire:           func(context.Context, incident.Alert, incident.Records) { calls++ },
		fireAggregated: func(context.Context, incident.Alert) { calls++ }}
	f.start(ctx, volumeAlert(false, claimGroup("a", "data-0", "93.5")), nil, "ALERT", maintenance{at: time.Now()})
	eq(t, "calls", calls, 0)
}
