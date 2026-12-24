package incident

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

func newPlatform(k Kube, at time.Time) *Platform {
	return &Platform{Namespace: "krateo-system", Kube: k, Log: logging.NewNopLogger(), Now: func() time.Time { return at }}
}

// One incident at a time: opening twice, and from a provider that restarted (a new Platform over the same cluster), opens
// nothing more, and the incident has no analysis and a fixed name.
func TestPlatformOpensOnceAndAdopts(t *testing.T) {
	k := newFakeKube()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	p := newPlatform(k, at)
	ctx := context.Background()
	opened, err := p.Open(ctx, "alert-a", "krateo-system")
	if err != nil || !opened {
		t.Fatalf("first open: %v %v", opened, err)
	}
	for _, q := range []*Platform{p, newPlatform(k, at.Add(time.Hour))} {
		if opened, err := q.Open(ctx, "alert-a", "krateo-system"); err != nil || opened {
			t.Fatalf("a second open: %v %v", opened, err)
		}
	}
	if k.count() != 1 {
		t.Fatalf("%d incidents, want 1", k.count())
	}
	inc := k.get("krateo-system", PlatformNotEvaluating)
	labels := metadata(inc)["labels"].(map[string]any)
	if _, has := labels[LabelAlert]; has {
		t.Errorf("labels = %v: the writer counts an incident with this label as its Alert's own", labels)
	}
	ref, _ := spec(inc)["alertRef"].(map[string]any)
	if ref["name"] != "alert-a" || ref["namespace"] != "krateo-system" {
		t.Errorf("alertRef = %v, want a real Alert (incident-provider closes an incident whose Alert is gone)", ref)
	}
	if labels[LabelAnalysis] != AnalysisHuman || labels[LabelPlatform] != PlatformNotEvaluating || labels[LabelSeverity] != "Critical" {
		t.Errorf("labels = %v", labels)
	}
	if s, _ := state(inc); s != "Open" || status(inc)["error"] != HumanOnly {
		t.Errorf("status = %v: it must be Open with no analysis", status(inc))
	}
}

// Closing closes only an open one, and the next outage gets a new incident whose name carries the time.
func TestPlatformCloseAndReopen(t *testing.T) {
	k := newFakeKube()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	p := newPlatform(k, at)
	ctx := context.Background()
	if closed, err := p.Close(ctx); err != nil || closed {
		t.Fatalf("close with none open: %v %v", closed, err)
	}
	if _, err := p.Open(ctx, "alert-a", "krateo-system"); err != nil {
		t.Fatal(err)
	}
	closed, err := p.Close(ctx)
	if err != nil || !closed {
		t.Fatalf("close: %v %v", closed, err)
	}
	inc := k.get("krateo-system", PlatformNotEvaluating)
	if !closedInSpec(inc) || annotations(inc)[AnnotationClosedReason] != ClosedAlertRecovered {
		t.Errorf("closed in one patch with its reason: spec %v annotations %v", spec(inc), annotations(inc))
	}
	if closed, _ := p.Close(ctx); closed {
		t.Error("closed an incident that was over")
	}
	p2 := newPlatform(k, at.Add(2*time.Hour))
	if opened, err := p2.Open(ctx, "alert-a", "krateo-system"); err != nil || !opened {
		t.Fatalf("reopen: %v %v", opened, err)
	}
	if k.count() != 2 || k.get("krateo-system", PlatformNotEvaluating+"-20261224-120000") == nil {
		t.Errorf("%d incidents; the second must be named with the time", k.count())
	}
}

// A refused apiserver is an error for the caller to retry on its next pass, and writes nothing.
func TestPlatformErrors(t *testing.T) {
	k := newFakeKube()
	k.fail = errors.New("apiserver down")
	p := newPlatform(k, time.Now())
	if _, err := p.Open(context.Background(), "alert-a", "krateo-system"); err == nil {
		t.Error("open on a failing apiserver returned no error")
	}
	if _, err := p.Close(context.Background()); err == nil {
		t.Error("close on a failing apiserver returned no error")
	}
}

// An incident whose creation succeeded and whose status write failed has no state; the next pass (and a restart, which adopts
// it) writes the status, and opens no second incident.
// MUTATION: returning at the found incident without looking at its state leaves it without one.
func TestPlatformWritesTheStatusOfAnIncidentThatHasNone(t *testing.T) {
	k := newFakeKube()
	p := newPlatform(k, time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	ctx := context.Background()
	k.failStatus = errors.New("apiserver refused the status")
	if opened, err := p.Open(ctx, "alert-a", "krateo-system"); err == nil || !opened {
		t.Fatalf("a refused status: %v %v, want an error", opened, err)
	}
	if _, ok := state(k.get("krateo-system", PlatformNotEvaluating)); ok {
		t.Fatal("the control has a state already")
	}
	k.failStatus = nil
	if opened, err := p.Open(ctx, "alert-a", "krateo-system"); err != nil || opened {
		t.Fatalf("the next pass: %v %v, want the same incident adopted", opened, err)
	}
	if s, ok := state(k.get("krateo-system", PlatformNotEvaluating)); !ok || s != "Open" || status(k.get("krateo-system", PlatformNotEvaluating))["error"] != HumanOnly {
		t.Errorf("status = %v: it must be Open with no analysis", status(k.get("krateo-system", PlatformNotEvaluating)))
	}
	if k.count() != 1 {
		t.Errorf("%d incidents, want 1", k.count())
	}
	// a restart adopts it the same way
	k2 := newFakeKube()
	k2.failStatus = errors.New("apiserver refused the status")
	_, _ = newPlatform(k2, time.Now()).Open(ctx, "alert-a", "krateo-system")
	k2.failStatus = nil
	if open, err := newPlatform(k2, time.Now()).Adopt(ctx); err != nil || !open {
		t.Fatalf("adopt: %v %v", open, err)
	}
	if s, _ := state(k2.get("krateo-system", PlatformNotEvaluating)); s != "Open" {
		t.Errorf("adopt left state %q", s)
	}
}

// Without an Alert to point at nothing is created: alertRef is required and a reference to nothing is closed as gone.
func TestPlatformNeedsAnAlertToPointAt(t *testing.T) {
	k := newFakeKube()
	p := newPlatform(k, time.Now())
	if _, err := p.Open(context.Background(), "", ""); err == nil || k.count() != 0 {
		t.Errorf("err %v, %d incidents: want an error and none", err, k.count())
	}
}
