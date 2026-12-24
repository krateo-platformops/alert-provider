package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// When HyperDX cannot run an Alert's query it keeps the alert's state and records executionErrors on it. The Alert says so
// (condition Evaluating, from the error's type and time, never its message), a recovery needs it not False, and when most
// Alerts say so for long enough the one platform incident opens, from Kubernetes alone.

func execError(typ string, at time.Time) map[string]any {
	return map[string]any{"type": typ, "timestamp": at.UTC().Format(time.RFC3339Nano), "message": "SECRET-TEXT from the database"}
}

// MUTATION: reading any error type, or ignoring the age, fails the rows of the type and of the time.
func TestQueryFailureReadsTheTypeAndTheTimeOnly(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	recent := 10 * time.Minute
	for _, c := range []struct {
		name string
		live map[string]any
		kind string
	}{
		{"no field", map[string]any{}, ""},
		{"null", map[string]any{"executionErrors": nil}, ""},
		{"empty list", map[string]any{"executionErrors": []any{}}, ""},
		{"a query error a minute ago", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-time.Minute))}}, "QUERY_ERROR"},
		{"a timeout", map[string]any{"executionErrors": []any{execError("QUERY_TIMEOUT", now.Add(-time.Minute))}}, "QUERY_TIMEOUT"},
		{"a failed webhook is not a failed query", map[string]any{"executionErrors": []any{execError("WEBHOOK_ERROR", now)}}, ""},
		{"an unknown error is not one", map[string]any{"executionErrors": []any{execError("UNKNOWN", now)}}, ""},
		{"too old", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-11*time.Minute))}}, ""},
		{"exactly the window", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-recent))}}, "QUERY_ERROR"},
		{"a time that cannot be read", map[string]any{"executionErrors": []any{map[string]any{"type": "QUERY_ERROR", "timestamp": "yesterday"}}}, ""},
		{"a time in the future", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(time.Hour))}}, ""},
		{"the newest failure names the type", map[string]any{"executionErrors": []any{
			execError("QUERY_ERROR", now.Add(-5*time.Minute)), execError("QUERY_TIMEOUT", now.Add(-time.Minute))}}, "QUERY_TIMEOUT"},
		{"not a list", map[string]any{"executionErrors": "QUERY_ERROR"}, ""},
	} {
		kind, failing := queryFailure(c.live, now, recent)
		if kind != c.kind || failing != (c.kind != "") {
			t.Errorf("%s: %q %v, want %q", c.name, kind, failing, c.kind)
		}
	}
}

func condition(a *v1alpha1.Alert) (metav1.Condition, bool) {
	for _, c := range a.Status.Conditions {
		if c.Type == v1alpha1.TypeEvaluating {
			return metav1.Condition{Status: metav1.ConditionStatus(c.Status), Reason: string(c.Reason), Message: c.Message, LastTransitionTime: c.LastTransitionTime}, true
		}
	}
	return metav1.Condition{}, false
}

// The condition follows the live alert's executionErrors, says the type and nothing HyperDX wrote, and a pass that reads the
// same thing writes nothing more (the transition time stays).
func TestEvaluatingConditionFollowsTheExecutionErrors(t *testing.T) {
	now := clockAt(12, 0, 0)
	setClock(t, &now)
	h := newHarness(t, alertCR(k, "w", v1alpha1.AlertStatus{}))
	h.pass(2)
	c, ok := condition(h.get(k))
	if !ok || c.Status != metav1.ConditionTrue || c.Reason != string(v1alpha1.ReasonEvaluated) {
		t.Fatalf("a clean Alert: %+v %v", c, ok)
	}
	id := h.status(k).HyperdxAlertID
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{execError("QUERY_TIMEOUT", now.Add(-2*time.Minute))}})
	now = now.Add(time.Minute)
	h.pass(1)
	c, _ = condition(h.get(k))
	if c.Status != metav1.ConditionFalse || c.Reason != string(v1alpha1.ReasonQueryFailing) || !strings.Contains(c.Message, "QUERY_TIMEOUT") {
		t.Fatalf("a failing Alert: %+v", c)
	}
	if strings.Contains(c.Message, "SECRET-TEXT") {
		t.Errorf("the condition repeats HyperDX's message: %q", c.Message)
	}
	first := c.LastTransitionTime
	now = now.Add(time.Minute)
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{execError("QUERY_TIMEOUT", now.Add(-time.Minute))}})
	h.pass(1)
	if c, _ = condition(h.get(k)); !c.LastTransitionTime.Equal(&first) {
		t.Errorf("the same condition moved its transition time: %v -> %v", first, c.LastTransitionTime)
	}
	// the database answers again: HyperDX clears the errors on its next good evaluation
	now = now.Add(time.Minute)
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{}})
	h.pass(1)
	if c, _ = condition(h.get(k)); c.Status != metav1.ConditionTrue {
		t.Errorf("after the errors cleared: %+v", c)
	}
}

// A recovery needs the Alert evaluated: an OK that HyperDX could not refresh closes nothing.
// MUTATION: dropping the notEvaluating check in recover fails the first row.
func TestRecoveryNeedsTheAlertEvaluated(t *testing.T) {
	at := clockAt(12, 0, 0)
	since := at.Add(-61 * time.Minute)
	for _, c := range []struct {
		name string
		kind string
		want bool
	}{{"evaluated", "", true}, {"its query is failing", "QUERY_ERROR", false}} {
		var got []incident.Recovered
		f := recoveredFirings(time.Hour, &got)
		a := recoveredAlert(since, "OK")
		a.SetConditions(evaluatingCondition(c.kind))
		f.recover(ctx, a, "OK", maintenance{at: at}, nil, "")
		if (len(got) == 1) != c.want {
			t.Errorf("%s: handed over %d, want %v", c.name, len(got), c.want)
		}
	}
}

// --- the platform incident ---

// memKube is the least apiserver the platform incident needs.
type memKube struct {
	mu    sync.Mutex
	objs  map[string]map[string]any
	order []string
}

var gr = schema.GroupResource{Group: "observability.krateo.io", Resource: "incidents"}

func newMemKube() *memKube { return &memKube{objs: map[string]map[string]any{}} }

func jsonCopy(v map[string]any) map[string]any {
	b, _ := json.Marshal(v)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func (m *memKube) Get(_ context.Context, ns, name string) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objs[ns+"/"+name]
	if !ok {
		return nil, apierrors.NewNotFound(gr, name)
	}
	return jsonCopy(o), nil
}

func (m *memKube) List(_ context.Context, ns, selector string) ([]map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, value, _ := strings.Cut(selector, "=")
	var out []map[string]any
	for _, k := range m.order {
		o := m.objs[k]
		meta := o["metadata"].(map[string]any)
		labels, _ := meta["labels"].(map[string]any)
		if meta["namespace"] == ns && labels[key] == value {
			out = append(out, jsonCopy(o))
		}
	}
	return out, nil
}

func (m *memKube) Create(_ context.Context, obj map[string]any) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	meta := obj["metadata"].(map[string]any)
	key := fmt.Sprint(meta["namespace"], "/", meta["name"])
	if _, ok := m.objs[key]; ok {
		return nil, apierrors.NewAlreadyExists(gr, fmt.Sprint(meta["name"]))
	}
	o := jsonCopy(obj)
	m.objs[key] = o
	m.order = append(m.order, key)
	return jsonCopy(o), nil
}

func (m *memKube) PatchStatus(_ context.Context, ns, name string, patch map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o := m.objs[ns+"/"+name]
	st, _ := o["status"].(map[string]any)
	if st == nil {
		st = map[string]any{}
		o["status"] = st
	}
	for k, v := range patch["status"].(map[string]any) {
		st[k] = v
	}
	return nil
}

func (m *memKube) Patch(_ context.Context, ns, name string, patch map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o := m.objs[ns+"/"+name]
	if sp, ok := patch["spec"].(map[string]any); ok {
		o["spec"].(map[string]any)["closed"] = sp["closed"]
		// the incident controller turns spec.closed into Closed
		st, _ := o["status"].(map[string]any)
		if st == nil {
			st = map[string]any{}
			o["status"] = st
		}
		st["state"] = "Closed"
	}
	return nil
}

func (m *memKube) states() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, k := range m.order {
		st, _ := m.objs[k]["status"].(map[string]any)
		out = append(out, fmt.Sprint(m.objs[k]["metadata"].(map[string]any)["name"], ":", st["state"]))
	}
	return out
}

func newTracker(k incident.Kube, after time.Duration) *evaluating {
	p := &incident.Platform{Namespace: ns, Kube: k, Log: logging.NewNopLogger()}
	return newEvaluating(EvaluatingOptions{After: after, MinAlerts: 3, Platform: p}, time.Minute, logging.NewNopLogger())
}

// round is one pass over every Alert: failing[i] is whether Alert i is unevaluated.
func round(e *evaluating, at time.Time, failing ...bool) {
	for i, f := range failing {
		e.note(ctx, types.UID(fmt.Sprint("uid-", i)), f, at)
	}
}

func TestThePlatformIncidentOpensForAMajorityAfterTheDelay(t *testing.T) {
	k := newMemKube()
	e := newTracker(k, 15*time.Minute)
	t0 := clockAt(12, 0, 0)
	// 3 of 4 are unevaluated: a majority. Nothing opens before the delay, however many passes.
	for m := 0; m < 15; m++ {
		round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true, false)
		if len(k.states()) != 0 {
			t.Fatalf("opened after %d minutes: %v", m, k.states())
		}
	}
	round(e, t0.Add(15*time.Minute), true, true, true, false)
	eq(t, "opened", k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	for m := 16; m < 30; m++ {
		round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true, false)
	}
	eq(t, "still one", k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	// evaluated again: one good pass keeps it open, a second, a gap later, closes it
	round(e, t0.Add(30*time.Minute), false, false, false, false)
	if k.states()[0] != incident.PlatformNotEvaluating+":Open" {
		t.Fatalf("closed after one good pass: %v", k.states())
	}
	round(e, t0.Add(30*time.Minute+time.Second), false, false, false, false) // the same pass again: not a second one
	if k.states()[0] != incident.PlatformNotEvaluating+":Open" {
		t.Fatalf("closed on the same pass: %v", k.states())
	}
	round(e, t0.Add(31*time.Minute), false, false, false, false)
	eq(t, "closed", k.states(), []string{incident.PlatformNotEvaluating + ":Closed"})
}

// MUTATION: counting a minority, a total under MinAlerts, or not resetting on a good pass fails a row.
func TestThePlatformIncidentOpensOnlyForAMajorityThatLasts(t *testing.T) {
	t0 := clockAt(12, 0, 0)
	for _, c := range []struct {
		name  string
		after time.Duration
		pass  func(e *evaluating)
		open  bool
	}{
		{"control: a majority for 20 minutes", 15 * time.Minute, func(e *evaluating) {
			for m := 0; m <= 20; m++ {
				round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true, false)
			}
		}, true},
		{"a minority (2 of 5)", 15 * time.Minute, func(e *evaluating) {
			for m := 0; m <= 40; m++ {
				round(e, t0.Add(time.Duration(m)*time.Minute), true, true, false, false, false)
			}
		}, false},
		{"half is not most (2 of 4)", 15 * time.Minute, func(e *evaluating) {
			for m := 0; m <= 40; m++ {
				round(e, t0.Add(time.Duration(m)*time.Minute), true, true, false, false)
			}
		}, false},
		{"too few Alerts to be a majority (2 of 2)", 15 * time.Minute, func(e *evaluating) {
			for m := 0; m <= 40; m++ {
				round(e, t0.Add(time.Duration(m)*time.Minute), true, true)
			}
		}, false},
		{"a good pass in the middle starts the wait again", 15 * time.Minute, func(e *evaluating) {
			for m := 0; m <= 20; m++ {
				f := m != 10
				round(e, t0.Add(time.Duration(m)*time.Minute), f, f, f, false)
			}
		}, false},
		{"a restart of the database that takes 10 minutes", 15 * time.Minute, func(e *evaluating) {
			for m := 0; m <= 30; m++ {
				f := m >= 5 && m < 15
				round(e, t0.Add(time.Duration(m)*time.Minute), f, f, f, f)
			}
		}, false},
		{"the delay is never under 5 minutes", time.Minute, func(e *evaluating) {
			for m := 0; m <= 4; m++ {
				round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true)
			}
		}, false},
		{"off with a zero delay", 0, func(e *evaluating) {
			for m := 0; m <= 60; m++ {
				round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true)
			}
		}, false},
	} {
		k := newMemKube()
		c.pass(newTracker(k, c.after))
		if got := len(k.states()) == 1; got != c.open {
			t.Errorf("%s: opened %v (%v), want %v", c.name, got, k.states(), c.open)
		}
	}
}

// A provider that restarts in the middle of an outage adopts the open incident (it opens no second), and one that restarts
// into an open incident with everything evaluated closes it after two good passes.
func TestThePlatformIncidentSurvivesARestart(t *testing.T) {
	k := newMemKube()
	t0 := clockAt(12, 0, 0)
	e := newTracker(k, 15*time.Minute)
	for m := 0; m <= 15; m++ {
		round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true)
	}
	eq(t, "opened", len(k.states()), 1)
	e2 := newTracker(k, 15*time.Minute) // restarted
	for m := 16; m <= 40; m++ {
		round(e2, t0.Add(time.Duration(m)*time.Minute), true, true, true)
	}
	eq(t, "no second one", len(k.states()), 1)
	e3 := newTracker(k, 15*time.Minute) // restarted again, the database is back
	round(e3, t0.Add(41*time.Minute), false, false, false)
	round(e3, t0.Add(42*time.Minute), false, false, false)
	eq(t, "closed", k.states(), []string{incident.PlatformNotEvaluating + ":Closed"})
}

// A deleted Alert is no longer counted.
func TestADeletedAlertIsForgotten(t *testing.T) {
	e := newTracker(newMemKube(), 15*time.Minute)
	round(e, clockAt(12, 0, 0), true, true, true)
	e.forget("uid-0")
	if _, ok := e.seen["uid-0"]; ok || len(e.seen) != 2 {
		t.Errorf("seen = %v", e.seen)
	}
	var none *evaluating
	none.forget("x") // no tracker: nothing to do
	none.note(ctx, "x", true, clockAt(12, 0, 0))
}
