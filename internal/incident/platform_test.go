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
	opened, err := p.Open(ctx)
	if err != nil || !opened {
		t.Fatalf("first open: %v %v", opened, err)
	}
	for _, q := range []*Platform{p, newPlatform(k, at.Add(time.Hour))} {
		if opened, err := q.Open(ctx); err != nil || opened {
			t.Fatalf("a second open: %v %v", opened, err)
		}
	}
	if k.count() != 1 {
		t.Fatalf("%d incidents, want 1", k.count())
	}
	inc := k.get("krateo-system", PlatformNotEvaluating)
	labels := metadata(inc)["labels"].(map[string]any)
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
	if _, err := p.Open(ctx); err != nil {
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
	if opened, err := p2.Open(ctx); err != nil || !opened {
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
	if _, err := p.Open(context.Background()); err == nil {
		t.Error("open on a failing apiserver returned no error")
	}
	if _, err := p.Close(context.Background()); err == nil {
		t.Error("close on a failing apiserver returned no error")
	}
}
