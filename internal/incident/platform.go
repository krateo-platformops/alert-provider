package incident

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// The platform incident says that the Alerts are not being evaluated: HyperDX cannot run its queries, so nothing is
// watched while it lasts. It is written from Kubernetes alone (no ClickHouse, no HyperDX call) and no model analyses
// it: the analysis agent would need ClickHouse as well. There is one at a time: it is found by its label, so a restart
// of the provider adopts the open one instead of opening a second.
//
// spec.alertRef is required, and incident-provider closes an Open incident whose Alert is NotFound after its alert-gone
// grace (resolution.by alert-gone), so the reference names a real Alert: one of those that read as not evaluated. The
// incident carries no observability.krateo.io/alert label: the writer lists an Alert's incidents by it and would count this
// one as that Alert's own, covering its firings.
const (
	// LabelPlatform marks the platform incident; its value is PlatformNotEvaluating.
	LabelPlatform = "observability.krateo.io/platform"
	// PlatformNotEvaluating is LabelPlatform's value and the name of the first Incident.
	PlatformNotEvaluating = "hyperdx-not-evaluating"

	platformPrompt = "HyperDX is not evaluating the Alerts: most of them report that their last evaluation failed on a database query, " +
		"so nothing is watched while this lasts. Check the telemetry database and HyperDX. This incident closes by itself once the " +
		"Alerts have been evaluated again on two passes. No analysis runs for it."
)

// Platform opens and closes the platform incident in one namespace.
type Platform struct {
	Namespace string
	Kube      Kube
	Log       logging.Logger
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (p *Platform) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

// Find returns the platform incident that is not over, or nil.
func (p *Platform) Find(ctx context.Context) (map[string]any, error) {
	items, err := p.Kube.List(ctx, p.Namespace, LabelPlatform+"="+PlatformNotEvaluating)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if !ended(it) {
			return it, nil
		}
	}
	return nil, nil
}

// Adopt finds the open platform incident, and writes the status of one that has none (an Open that created the incident and
// then failed to write its status, or was cut short): left so, it would stay without a state for good. It reports whether
// there is one.
func (p *Platform) Adopt(ctx context.Context) (bool, error) {
	open, err := p.Find(ctx)
	if err != nil || open == nil {
		return false, err
	}
	if _, ok := state(open); !ok {
		if err := p.setOpen(ctx, str(metadata(open), "name")); err != nil {
			return true, err
		}
	}
	return true, nil
}

func (p *Platform) setOpen(ctx context.Context, name string) error {
	now := pyfmt.Isoformat(p.now())
	return p.Kube.PatchStatus(ctx, p.Namespace, name, map[string]any{"status": map[string]any{
		"state": "Open", "error": HumanOnly, "completedAt": now, "severity": "Critical"}})
}

// Open opens the incident unless one is open, pointing at the Alert alertName in alertNS (the namespace of the incident when
// empty). It reports whether it opened one. The first is named PlatformNotEvaluating; when that name is taken by an incident
// that is over, the new one carries the time as well. An open one without a state gets it (see Adopt).
func (p *Platform) Open(ctx context.Context, alertName, alertNS string) (bool, error) {
	if open, err := p.Adopt(ctx); err != nil || open {
		return false, err
	}
	if alertName == "" {
		return false, errors.New("no Alert to point the incident at")
	}
	if alertNS == "" {
		alertNS = p.Namespace
	}
	at := p.now()
	name := PlatformNotEvaluating
	if _, err := p.Kube.Get(ctx, p.Namespace, name); err == nil {
		name = PlatformNotEvaluating + "-" + at.Format("20060102-150405")
	} else if code(err) != 404 {
		return false, err
	}
	now := pyfmt.Isoformat(at)
	_, err := p.Kube.Create(ctx, map[string]any{
		"apiVersion": IncidentGVK.GroupVersion().String(), "kind": IncidentGVK.Kind,
		"metadata": map[string]any{"name": name, "namespace": p.Namespace, "labels": map[string]any{
			LabelPlatform: PlatformNotEvaluating, LabelAnalysis: AnalysisHuman, LabelSeverity: "Critical"}},
		"spec": map[string]any{"alertRef": map[string]any{"name": alertName, "namespace": alertNS}, "trigger": "alert",
			"prompt": platformPrompt, "triggeredAt": now}})
	if code(err) == 409 {
		return false, nil // created at the same moment by another pass
	}
	if err != nil {
		return false, err
	}
	if err := p.setOpen(ctx, name); err != nil {
		return true, err // the next pass finds the incident by its label and writes the status again (Adopt)
	}
	p.Log.Info(fmt.Sprintf("[platform] %s/%s: opened, most Alerts are not being evaluated", p.Namespace, name))
	return true, nil
}

// Close closes the open platform incident, in one patch with the reason, as the writer closes a recovered one. It reports
// whether it closed one.
func (p *Platform) Close(ctx context.Context) (bool, error) {
	open, err := p.Find(ctx)
	if err != nil || open == nil {
		return false, err
	}
	name := str(metadata(open), "name")
	if err := p.Kube.Patch(ctx, p.Namespace, name, map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{AnnotationClosedReason: ClosedAlertRecovered}},
		"spec":     map[string]any{"closed": true}}); err != nil {
		return false, err
	}
	p.Log.Info(fmt.Sprintf("[platform] %s/%s: closed, the Alerts are being evaluated again", p.Namespace, name))
	return true, nil
}
