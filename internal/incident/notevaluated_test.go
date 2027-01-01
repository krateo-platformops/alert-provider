package incident

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

func newNotEvaluated(k Kube, at time.Time) *NotEvaluated {
	return &NotEvaluated{Kube: k, Log: logging.NewNopLogger(), Now: func() time.Time { return at }}
}

func oneAlert(name string) Unevaluated {
	return Unevaluated{Namespace: "team-a", Alert: name, Severity: "High", Kinds: []string{"QUERY_ERROR"}, For: 30 * time.Minute}
}

// The incident is in the Alert's namespace, names the Alert, its severity and the failure type, is analysed by nobody and is
// not one of the Alert's firings; a second one for the same Alert is not opened, not by a provider that restarted either.
// MUTATION: dropping the human label, or adding observability.krateo.io/alert, fails this.
func TestTheIncidentOfAnAlertThatIsNotEvaluated(t *testing.T) {
	k := newFakeKube()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	o, err := newNotEvaluated(k, at).Open(ctx, oneAlert("cart"))
	if err != nil || o != (OpenNotEvaluated{"team-a", "cart", "cart-not-evaluated"}) {
		t.Fatalf("open: %+v %v", o, err)
	}
	if again, err := newNotEvaluated(k, at.Add(time.Hour)).Open(ctx, oneAlert("cart")); err != nil || again != o || k.count() != 1 {
		t.Fatalf("a second open: %+v %v, %d incidents", again, err, k.count())
	}
	inc := k.get("team-a", "cart-not-evaluated")
	labels := labelsOf(inc)
	if _, has := labels[LabelAlert]; has {
		t.Errorf("labels = %v: the writer counts an incident with this label as a firing's", labels)
	}
	if labels[LabelAnalysis] != AnalysisHuman || labels[LabelNotEvaluated] != NotEvaluatedOne || labels[LabelNotEvaluatedAlert] != "cart" || labels[LabelSeverity] != "High" {
		t.Errorf("labels = %v", labels)
	}
	if s, _ := state(inc); s != "Open" || status(inc)["error"] != HumanOnly || status(inc)["severity"] != "High" {
		t.Errorf("status = %v: it must be Open with no analysis", status(inc))
	}
	if answers(inc) {
		t.Error("a request for an analysis of it would be answered")
	}
	ref, _ := spec(inc)["alertRef"].(map[string]any)
	if ref["name"] != "cart" || ref["namespace"] != "team-a" {
		t.Errorf("alertRef = %v", ref)
	}
	for _, want := range []string{"team-a/cart", "severity: High", "QUERY_ERROR", "30m0s"} {
		if !strings.Contains(str(spec(inc), "prompt"), want) {
			t.Errorf("the text lacks %q: %s", want, str(spec(inc), "prompt"))
		}
	}
	// another Alert of the namespace has its own
	if _, err := newNotEvaluated(k, at).Open(ctx, oneAlert("pay")); err != nil || k.count() != 2 {
		t.Errorf("another Alert: %v, %d incidents", err, k.count())
	}
}

// The incident for several is one per namespace, beside those of single Alerts, and names at most maxNamed.
func TestTheIncidentOfSeveralAlertsThatAreNotEvaluated(t *testing.T) {
	k := newFakeKube()
	ctx := context.Background()
	n := newNotEvaluated(k, time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	if _, err := n.Open(ctx, oneAlert("cart")); err != nil {
		t.Fatal(err)
	}
	u := oneAlert("a01")
	u.Several = []string{"a01", "a02", "a03", "a04", "a05", "a06", "a07", "a08", "a09", "a10", "a11", "a12"}
	for range 2 {
		if o, err := n.Open(ctx, u); err != nil || o != (OpenNotEvaluated{"team-a", "", severalName}) {
			t.Fatalf("open: %+v %v", o, err)
		}
	}
	if k.count() != 2 {
		t.Fatalf("%d incidents, want 2", k.count())
	}
	inc := k.get("team-a", severalName)
	if labelsOf(inc)[LabelNotEvaluated] != NotEvaluatedSeveral || labelsOf(inc)[LabelNotEvaluatedAlert] != nil {
		t.Errorf("labels = %v", labelsOf(inc))
	}
	text := str(spec(inc), "prompt")
	if !strings.Contains(text, "a10 and 2 more") || strings.Contains(text, "a11") {
		t.Errorf("text = %s", text)
	}
}

// Closing is one patch with the reason; the next failure gets a name with the time; a name too long for a label is left out.
func TestANotEvaluatedIncidentClosesAndOpensAgain(t *testing.T) {
	k := newFakeKube()
	ctx := context.Background()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	n := newNotEvaluated(k, at)
	o, err := n.Open(ctx, oneAlert("cart"))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // closing one that is over is nothing
		if err := n.Close(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	inc := k.get("team-a", o.Name)
	if !closedInSpec(inc) || annotations(inc)[AnnotationClosedReason] != ClosedAlertRecovered {
		t.Errorf("spec %v annotations %v", spec(inc), annotations(inc))
	}
	if err := n.Close(ctx, OpenNotEvaluated{"team-a", "x", "no-such"}); err != nil {
		t.Errorf("closing one that is gone: %v", err)
	}
	o, err = newNotEvaluated(k, at.Add(time.Hour)).Open(ctx, oneAlert("cart"))
	if err != nil || o.Name != "cart-not-evaluated-20261224-110000" {
		t.Errorf("the next one: %+v %v", o, err)
	}
	long := strings.Repeat("a", 250)
	o, err = newNotEvaluated(k, at).Open(ctx, oneAlert(long))
	if err != nil || len(o.Name) > 253 || o.Alert != long {
		t.Fatalf("a long name: %d characters, %v", len(o.Name), err)
	}
	if v, has := labelsOf(k.get("team-a", o.Name))[LabelNotEvaluatedAlert]; has {
		t.Errorf("a label of %d characters", len(v.(string)))
	}
}

// A status write that failed is made up for by the next read; a failing API server is the caller's error.
// MUTATION: not looking at the state in List leaves the incident without one.
func TestANotEvaluatedIncidentWithoutAStatusGetsIt(t *testing.T) {
	k := newFakeKube()
	ctx := context.Background()
	n := newNotEvaluated(k, time.Now())
	k.failStatus = errors.New("refused")
	if _, err := n.Open(ctx, oneAlert("cart")); err == nil {
		t.Fatal("a refused status is no error")
	}
	k.failStatus = nil
	if open, err := n.List(ctx, ""); err != nil || len(open) != 1 {
		t.Fatalf("list: %v %v", open, err)
	}
	if st := status(k.get("team-a", "cart-not-evaluated")); st["state"] != "Open" || st["severity"] != "High" {
		t.Errorf("status = %v", st)
	}
	k.fail = errors.New("down")
	if _, err := n.Open(ctx, oneAlert("pay")); err == nil {
		t.Error("open on a failing API server returned no error")
	}
	if err := n.Close(ctx, OpenNotEvaluated{"team-a", "cart", "cart-not-evaluated"}); err == nil {
		t.Error("close on a failing API server returned no error")
	}
}
