package alert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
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
		// standing: no evaluation has finished since
		standing string
	}{
		{"null", map[string]any{"executionErrors": nil}, "", ""},
		{"empty list", map[string]any{"executionErrors": []any{}}, "", ""},
		{"a query error a minute ago", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-time.Minute))}}, "QUERY_ERROR", ""},
		{"a timeout", map[string]any{"executionErrors": []any{execError("QUERY_TIMEOUT", now.Add(-time.Minute))}}, "QUERY_TIMEOUT", ""},
		{"a failed webhook is not a failed query", map[string]any{"executionErrors": []any{execError("WEBHOOK_ERROR", now)}}, "", ""},
		{"an unknown error is not one", map[string]any{"executionErrors": []any{execError("UNKNOWN", now)}}, "", "UNKNOWN"},
		{"too old", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-11*time.Minute))}}, "", "QUERY_ERROR"},
		{"exactly the window", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-recent))}}, "QUERY_ERROR", ""},
		{"a time that cannot be read", map[string]any{"executionErrors": []any{map[string]any{"type": "QUERY_ERROR", "timestamp": "yesterday"}}}, "", "QUERY_ERROR"},
		{"a time in the future", map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(time.Hour))}}, "", "QUERY_ERROR"},
		{"the newest failure names the type", map[string]any{"executionErrors": []any{
			execError("QUERY_ERROR", now.Add(-5*time.Minute)), execError("QUERY_TIMEOUT", now.Add(-time.Minute))}}, "QUERY_TIMEOUT", ""},
		{"not a list", map[string]any{"executionErrors": "QUERY_ERROR"}, "", ""},
		{"an alert HyperDX calls invalid", map[string]any{"executionErrors": []any{execError("INVALID_ALERT", now)}}, "", "INVALID_ALERT"},
		{"a new failure beside an old one", map[string]any{"executionErrors": []any{
			execError("QUERY_ERROR", now.Add(-time.Hour)), execError("QUERY_TIMEOUT", now.Add(-time.Minute))}}, "QUERY_TIMEOUT", ""},
		{"an old failure goes before one that broke off", map[string]any{"executionErrors": []any{
			execError("QUERY_TIMEOUT", now.Add(-time.Hour)), execError("UNKNOWN", now)}}, "", "QUERY_TIMEOUT"},
	} {
		kind, last, reported, standing := queryFailure(c.live, now, recent)
		if kind != c.kind || last.IsZero() != (c.kind == "") || !reported || standing != c.standing {
			t.Errorf("%s: %q %v %v %q, want %q %q", c.name, kind, last, reported, standing, c.kind, c.standing)
		}
	}
	// a response without the field says nothing; an empty list says "no failure"
	if kind, last, reported, _ := queryFailure(map[string]any{}, now, recent); kind != "" || !last.IsZero() || reported {
		t.Errorf("no field: %q %v %v, want reported false", kind, last, reported)
	}
	if _, _, reported, _ := queryFailure(map[string]any{"executionErrors": []any{}}, now, recent); !reported {
		t.Error("an empty list is a report of no failure")
	}
}

// MUTATION: reading a missing field as True fails the first check; counting a refusal or the rate limit as unreachable fails
// the rows of the refusals.
func TestHyperDXUnreachableIsTheNetworkAndServerErrorsOnly(t *testing.T) {
	status := func(code int, throttled bool) error {
		return fmt.Errorf("pass: %w", &httpx.StatusError{Code: code, URL: "http://hdx/api", Throttled: throttled, RetryAfter: time.Minute})
	}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"a connection refused", fmt.Errorf("GET: %w", &url.Error{Op: "Get", URL: "http://hdx", Err: syscall.ECONNREFUSED}), true},
		{"a timeout", fmt.Errorf("GET: %w", context.DeadlineExceeded), true},
		{"a dropped connection", fmt.Errorf("GET: %w", io.ErrUnexpectedEOF), true},
		{"a 500", status(500, false), true},
		{"a 503", status(503, false), true},
		{"a 504", status(504, false), true},
		{"the rate limit keeps the last reading", status(429, true), false},
		{"a refused access key", status(401, false), false},
		{"a forbidden", status(403, false), false},
		{"a refused payload", status(422, false), false},
		{"a pass that was cancelled", context.Canceled, false},
		{"another error of ours", errors.New("tile has no metric"), false},
	} {
		if got := hyperdxUnreachable(c.err); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// An Alert whose pass could not reach HyperDX says Unknown / HyperDXUnreachable and counts as unevaluated for the platform
// incident, so the incident opens when HyperDX itself is down (no pass reaches the executionErrors then).
func TestAnUnreachableHyperDXCountsAsUnevaluated(t *testing.T) {
	k := newMemKube()
	e := newTracker(k, 15*time.Minute)
	ex := &external{home: ns, eval: e}
	t0 := clockAt(12, 0, 0)
	down := fmt.Errorf("GET: %w", &url.Error{Op: "Get", URL: "http://hdx", Err: syscall.ECONNREFUSED})
	for m := 0; m <= 15; m++ {
		ex.maint = maintenance{at: t0.Add(time.Duration(m) * time.Minute)}
		for i := range 4 {
			a := alertN(i)
			ex.unreachable(ctx, a, down)
			c, ok := condition(a)
			if !ok || c.Status != metav1.ConditionUnknown || c.Reason != string(v1alpha1.ReasonHyperDXUnreachable) {
				t.Fatalf("condition = %+v %v", c, ok)
			}
		}
	}
	eq(t, "opened", k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	// control: a rate-limit refusal and a refused key are not counted, however long they last
	k2 := newMemKube()
	ex2 := &external{home: ns, eval: newTracker(k2, 15*time.Minute)}
	for m := 0; m <= 40; m++ {
		ex2.maint = maintenance{at: t0.Add(time.Duration(m) * time.Minute)}
		for i := range 4 {
			a := alertN(i)
			ex2.unreachable(ctx, a, &httpx.StatusError{Code: 429, Throttled: true})
			ex2.unreachable(ctx, a, &httpx.StatusError{Code: 401})
			if _, ok := condition(a); ok {
				t.Fatal("a refusal set the Evaluating condition")
			}
		}
	}
	eq(t, "nothing opened", len(k2.states()), 0)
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
	id := h.status(k).HyperdxAlertID
	// a response without executionErrors says nothing: Unknown, never True
	if c, ok := condition(h.get(k)); !ok || c.Status != metav1.ConditionUnknown || c.Reason != string(v1alpha1.ReasonNotReported) {
		t.Fatalf("no executionErrors in the response: %+v %v", c, ok)
	}
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{}})
	h.pass(1)
	c, ok := condition(h.get(k))
	if !ok || c.Status != metav1.ConditionTrue || c.Reason != string(v1alpha1.ReasonEvaluated) {
		t.Fatalf("a clean Alert: %+v %v", c, ok)
	}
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
		rep  bool
	}{{"evaluated", "", true, true}, {"its query is failing", "QUERY_ERROR", false, true},
		{"an older HyperDX that reports nothing does not block it", "", true, false}} {
		var got []incident.Recovered
		f := recoveredFirings(time.Hour, &got)
		a := recoveredAlert(since, "OK")
		a.SetConditions(evaluatingCondition(c.kind, c.rep))
		f.recover(ctx, a, "OK", maintenance{at: at}, nil, "")
		if (len(got) == 1) != c.want {
			t.Errorf("%s: handed over %d, want %v", c.name, len(got), c.want)
		}
	}
}

// A failed query that only gets older says that no evaluation has finished since: the condition stays False with its start, and the
// Alert stays counted, until HyperDX empties the list.
// MUTATION: counting the Alert as evaluated in observe fails the second check, writing the condition anew the first.
func TestAnOldFailureKeepsTheCondition(t *testing.T) {
	now := clockAt(12, 0, 0)
	setClock(t, &now)
	h := newHarness(t, alertCR(k, "w", v1alpha1.AlertStatus{}))
	h.conn.eval = newTracker(newMemKube(), 15*time.Minute)
	h.pass(2)
	id := h.status(k).HyperdxAlertID
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-10*time.Second))}})
	h.pass(1)
	first, _ := condition(h.get(k))
	if first.Status != metav1.ConditionFalse {
		t.Fatalf("a failing Alert: %+v", first)
	}
	now = now.Add(2 * time.Hour)
	h.pass(1)
	if c, _ := condition(h.get(k)); c.Status != metav1.ConditionFalse || !c.LastTransitionTime.Equal(&first.LastTransitionTime) {
		t.Errorf("two hours later: %+v, want it as it was: %+v", c, first)
	}
	if !h.conn.eval.seen[h.get(k).UID].failing {
		t.Error("the Alert is counted as evaluated while only an old failure stands")
	}
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{}})
	h.pass(1)
	if c, _ := condition(h.get(k)); c.Status != metav1.ConditionTrue || h.conn.eval.seen[h.get(k).UID].failing {
		t.Errorf("after an evaluation: %+v", c)
	}
	// an evaluation that broke off says nothing of an Alert that was evaluated before, and it is not counted
	h.api.Set("alerts", id, map[string]any{"executionErrors": []any{execError("UNKNOWN", now)}})
	h.pass(1)
	if c, _ := condition(h.get(k)); c.Status != metav1.ConditionUnknown || c.Reason != string(v1alpha1.ReasonNotFinished) ||
		strings.Contains(c.Message, "SECRET-TEXT") || h.conn.eval.seen[h.get(k).UID].failing {
		t.Errorf("after one that broke off: %+v", c)
	}
}

// --- the platform incident ---

// memKube is the least apiserver the platform incident needs.
type memKube struct {
	mu    sync.Mutex
	objs  map[string]map[string]any
	order []string
	// failStatus, when set, fails every status patch, or those in the namespace failIn when that is set; closeExternally is what
	// incident-provider does when the Alert is gone.
	failStatus error
	failIn     string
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
	key, value, hasValue := strings.Cut(selector, "=")
	var out []map[string]any
	for _, k := range m.order {
		o := m.objs[k]
		meta := o["metadata"].(map[string]any)
		labels, _ := meta["labels"].(map[string]any)
		if v, ok := labels[key]; ok && (!hasValue || v == value) && (ns == "" || meta["namespace"] == ns) {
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
	if m.failStatus != nil && (m.failIn == "" || m.failIn == ns) {
		return m.failStatus
	}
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
		e.note(ctx, alertN(i), f, at)
	}
}

// alertN is Alert number i of the tests of the tracker: uid-i, named alert-i.
func alertN(i int) *v1alpha1.Alert {
	return &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprint("alert-", i), Namespace: ns, UID: types.UID(fmt.Sprint("uid-", i))}}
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
	none.note(ctx, alertN(0), true, clockAt(12, 0, 0))
}

// A restart into an open incident has seen only some of the Alerts when its first pass runs: a "good" pass there says nothing
// about the rest, so it counts only from MinAlerts seen, or once a full interval has passed since the start.
// MUTATION: counting good passes at any total closes the incident on the first rows.
func TestAFewGoodAlertsAfterARestartDoNotCloseTheIncident(t *testing.T) {
	k := newMemKube()
	t0 := clockAt(12, 0, 0)
	e := newTracker(k, 15*time.Minute)
	for m := 0; m <= 15; m++ {
		round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true)
	}
	eq(t, "opened", len(k.states()), 1)
	e2 := newTracker(k, 15*time.Minute) // restarted: its passes reach the Alerts one at a time
	at := t0.Add(20 * time.Minute)
	e2.note(ctx, alertN(0), false, at)
	e2.note(ctx, alertN(0), false, at.Add(31*time.Second))
	e2.note(ctx, alertN(1), false, at.Add(32*time.Second))
	e2.note(ctx, alertN(1), false, at.Add(33*time.Second))
	eq(t, "still open with 2 Alerts seen", k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	// 3 seen: the passes count
	e2.note(ctx, alertN(2), false, at.Add(34*time.Second))
	e2.note(ctx, alertN(2), false, at.Add(time.Minute))
	e2.note(ctx, alertN(2), false, at.Add(2*time.Minute))
	eq(t, "closed from MinAlerts seen", k.states(), []string{incident.PlatformNotEvaluating + ":Closed"})
	// a platform with fewer Alerts than MinAlerts closes it once a full interval has passed since the start
	k3 := newMemKube()
	e3 := newTracker(k3, 15*time.Minute)
	for m := 0; m <= 15; m++ {
		round(e3, t0.Add(time.Duration(m)*time.Minute), true, true, true)
	}
	e4 := newTracker(k3, 15*time.Minute)
	for m := 0; m < 3; m++ {
		round(e4, t0.Add(time.Duration(20+m)*time.Second), false, false)
	}
	eq(t, "open inside the first interval", k3.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	round(e4, t0.Add(20*time.Minute+2*time.Minute), false, false)
	round(e4, t0.Add(20*time.Minute+3*time.Minute), false, false)
	eq(t, "closed after the interval", k3.states(), []string{incident.PlatformNotEvaluating + ":Closed"})
}

// When the incident is closed from outside while most Alerts are still unevaluated (incident-provider's alert-gone close, a
// person), it is opened again, not forgotten.
func TestAnIncidentClosedFromOutsideIsOpenedAgain(t *testing.T) {
	k := newMemKube()
	t0 := clockAt(12, 0, 0)
	e := newTracker(k, 15*time.Minute)
	for m := 0; m <= 15; m++ {
		round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true)
	}
	eq(t, "opened", k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	k.objs[ns+"/"+incident.PlatformNotEvaluating]["status"].(map[string]any)["state"] = "Closed"
	for m := 16; m <= 20; m++ {
		round(e, t0.Add(time.Duration(m)*time.Minute), true, true, true)
	}
	if st := k.states(); len(st) != 2 || !strings.HasPrefix(st[1], incident.PlatformNotEvaluating+"-") || !strings.HasSuffix(st[1], ":Open") {
		t.Errorf("states = %v, want the closed one and a new open one", st)
	}
}

// A declared maintenance window explains an unevaluated Alert: it is not counted as unevaluated, so an outage inside the window
// opens nothing, and the same outage without the window opens the incident.
// MUTATION: dropping the window check in noteEvaluation fails the second half.
func TestAMaintenanceWindowKeepsTheAlertsOutOfTheCount(t *testing.T) {
	t0 := clockAt(12, 0, 0)
	for _, c := range []struct {
		name    string
		windows []v1alpha1.MaintenanceWindow
		open    bool
	}{
		{"control: no window", nil, true},
		{"a window that began three hours ago and has no end", []v1alpha1.MaintenanceWindow{*declared(nightly, t0.Add(-3*time.Hour), nil, 10*time.Minute)}, false},
	} {
		k := newMemKube()
		ex := &external{home: ns, eval: newTracker(k, 15*time.Minute)}
		for m := 0; m <= 30; m++ {
			ex.maint = maintenance{at: t0.Add(time.Duration(m) * time.Minute), windows: c.windows}
			for i := range 4 {
				a := recoveredAlert(t0, "OK")
				a.Name, a.UID = fmt.Sprint("alert-", i), types.UID(fmt.Sprint("uid-", i))
				ex.noteEvaluation(ctx, a, true)
			}
		}
		if got := len(k.states()) == 1; got != c.open {
			t.Errorf("%s: opened %v (%v), want %v", c.name, got, k.states(), c.open)
		}
	}
}
