package alert

import (
	"context"
	"fmt"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// HyperDX evaluates an Alert by querying ClickHouse. When the query fails it leaves the alert's state as it was and records
// the failure on the alert (executionErrors: type, timestamp, message) and as an ERROR history row; the failed windows are
// evaluated again when the database answers. So an Alert that reads OK during such an outage may not have been looked at.
// This file reads the type and the time of those errors, never the message (it quotes the database's text), and says it on
// the Alert (condition Evaluating) and, when most Alerts say it for long enough, in one platform incident.

// queryFailureTypes are the executionErrors types that mean a database query failed (HyperDX's AlertErrorType).
var queryFailureTypes = map[string]bool{"QUERY_ERROR": true, "QUERY_TIMEOUT": true}

// MinEvaluatingWindow is the shortest time an execution error counts as recent.
const MinEvaluatingWindow = 5 * time.Minute

// queryFailure reads the live HyperDX alert's executionErrors: the type of the newest query failure stamped within recent
// of at, and whether there is one. A missing field, an empty list and any other error type (a failed webhook) are not one.
func queryFailure(live map[string]any, at time.Time, recent time.Duration) (string, bool) {
	list, _ := live["executionErrors"].([]any)
	var newest time.Time
	kind := ""
	for _, v := range list {
		e, _ := v.(map[string]any)
		typ, _ := e["type"].(string)
		ts, _ := e["timestamp"].(string)
		if !queryFailureTypes[typ] {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || at.Sub(t) > recent || t.After(at.Add(time.Minute)) {
			continue
		}
		if t.After(newest) {
			newest, kind = t, typ
		}
	}
	return kind, kind != ""
}

// evaluatingCondition is the Evaluating condition for kind (the failure type, "" for none). Its message is fixed per kind,
// with no age: it would change every pass and make a status write of each. The time is the condition's lastTransitionTime.
func evaluatingCondition(kind string) prv1.Condition {
	c := prv1.Condition{Type: v1alpha1.TypeEvaluating, Status: metav1.ConditionTrue, LastTransitionTime: metav1.Now(),
		Reason: v1alpha1.ReasonEvaluated, Message: "HyperDX has recorded no failed query for this Alert in the last two intervals."}
	if kind != "" {
		c.Status, c.Reason = metav1.ConditionFalse, v1alpha1.ReasonQueryFailing
		c.Message = "HyperDX's evaluation of this Alert failed on a database query (" + kind + "); its state is the one from before, " +
			"and the failed windows are evaluated again when the database answers."
	}
	return c
}

// notEvaluating reports an Alert whose Evaluating condition is False.
func notEvaluating(a *v1alpha1.Alert) bool {
	for _, c := range a.Status.Conditions {
		if c.Type == v1alpha1.TypeEvaluating {
			return c.Status == metav1.ConditionFalse
		}
	}
	return false
}

// recentWindow is how long an execution error of a counts as recent: two intervals, at least MinEvaluatingWindow.
func recentWindow(a *v1alpha1.Alert) time.Duration {
	return max(2*a.IntervalDuration(), MinEvaluatingWindow)
}

// EvaluatingOptions are the platform incident's rules.
type EvaluatingOptions struct {
	// After is how long most Alerts must stay unevaluated before the incident opens (at least MinEvaluatingWindow). A planned
	// update restarts the database for minutes; the default is longer than that. Zero turns the incident off: the condition
	// stays.
	After time.Duration
	// MinAlerts is the fewest Alerts that make a majority worth counting.
	MinAlerts int
	// Platform writes the incident; nil turns it off.
	Platform *incident.Platform
}

// DefaultEvaluatingAfter is After when nothing sets it.
const DefaultEvaluatingAfter = 15 * time.Minute

// evaluating decides, over the Alerts the passes have seen, when the platform incident opens and closes. State is in memory:
// a restart forgets how long it has been blind (and so waits again), and the incident, found by its label, is adopted.
type evaluating struct {
	opt  EvaluatingOptions
	gap  time.Duration // passes closer than this are one pass
	ttl  time.Duration // an Alert not seen for this long is not counted
	log  logging.Logger
	mu   sync.Mutex
	seen map[types.UID]seenAlert
	// blindSince is when the majority first read as unevaluated, zero while it does not; openNow says the incident is open as
	// far as this process knows; good counts the passes, at least gap apart, with the majority evaluated again.
	blindSince time.Time
	openNow    bool
	good       int
	lastGood   time.Time
	checked    bool
	lastErr    string
}

type seenAlert struct {
	failing bool
	at      time.Time
}

func newEvaluating(opt EvaluatingOptions, interval time.Duration, log logging.Logger) *evaluating {
	if opt.After > 0 && opt.After < MinEvaluatingWindow {
		opt.After = MinEvaluatingWindow
	}
	if opt.MinAlerts < 1 {
		opt.MinAlerts = 3
	}
	return &evaluating{opt: opt, gap: interval / 2, ttl: 3*interval + MinEvaluatingWindow, log: log, seen: map[types.UID]seenAlert{}}
}

// forget drops an Alert that was deleted.
func (t *evaluating) forget(uid types.UID) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.seen, uid)
	t.mu.Unlock()
}

// note records what a pass found for one Alert and acts on the whole. failing is whether it is unevaluated and not explained
// by a declared maintenance window (a window that explains it is not counted as blind, but stays in the total, so a majority
// has to be unexplained).
func (t *evaluating) note(ctx context.Context, uid types.UID, failing bool, at time.Time) {
	if t == nil || t.opt.After <= 0 || t.opt.Platform == nil {
		return
	}
	t.adopt(ctx)
	switch t.judge(uid, failing, at) {
	case actOpen:
		if _, err := t.opt.Platform.Open(ctx); err != nil {
			t.say("cannot open the incident", err)
			return
		}
		t.mu.Lock()
		t.openNow = true
		t.mu.Unlock()
	case actClose:
		if _, err := t.opt.Platform.Close(ctx); err != nil {
			t.say("cannot close the incident", err)
			return
		}
		t.mu.Lock()
		t.openNow, t.good = false, 0
		t.mu.Unlock()
	}
}

// adopt reads, once per process, whether the incident is already open (a restart in the middle of an outage), so that it is
// closed after two good passes whatever this process has seen. A failed read is tried again on the next pass.
func (t *evaluating) adopt(ctx context.Context) {
	t.mu.Lock()
	done := t.checked
	t.mu.Unlock()
	if done {
		return
	}
	open, err := t.opt.Platform.Find(ctx)
	if err != nil {
		t.say("cannot look for the incident", err)
		return
	}
	t.mu.Lock()
	t.checked, t.openNow = true, open != nil
	t.mu.Unlock()
}

// say logs a failure when its text changes, not on every Alert's every pass.
func (t *evaluating) say(what string, err error) {
	t.mu.Lock()
	same := t.lastErr == err.Error()
	t.lastErr = err.Error()
	t.mu.Unlock()
	if !same {
		t.log.Info(fmt.Sprintf("[platform] %s: %v", what, err))
	}
}

type act int

const (
	actNone act = iota
	actOpen
	actClose
)

// judge updates the counts and says what to do. While the incident is not open, opening is retried on every pass that finds
// the majority blind long enough, so a refused write is not lost; a process that restarted into an open incident adopts it
// on that retry (Open finds it) and then closes it once the majority is evaluated.
func (t *evaluating) judge(uid types.UID, failing bool, at time.Time) act {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seen[uid] = seenAlert{failing: failing, at: at}
	total, bad := 0, 0
	for id, s := range t.seen {
		if at.Sub(s.at) > t.ttl {
			delete(t.seen, id)
			continue
		}
		total++
		if s.failing {
			bad++
		}
	}
	blind := total >= t.opt.MinAlerts && bad*2 > total
	if blind {
		t.good = 0
		if t.blindSince.IsZero() {
			t.blindSince = at
		}
		if !t.openNow && at.Sub(t.blindSince) >= t.opt.After {
			return actOpen
		}
		return actNone
	}
	t.blindSince = time.Time{}
	if !t.openNow {
		return actNone
	}
	if t.lastGood.IsZero() || at.Sub(t.lastGood) >= t.gap {
		t.good++
		t.lastGood = at
	}
	if t.good >= 2 {
		return actClose
	}
	return actNone
}
