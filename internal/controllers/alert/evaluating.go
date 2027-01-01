package alert

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// HyperDX evaluates an Alert by querying ClickHouse. When the query fails it leaves the alert's state as it was and records
// the failure on the alert (executionErrors: type, timestamp, message) and as an ERROR history row; the failed windows are
// evaluated again when the database answers. So an Alert that reads OK during such an outage may not have been looked at.
// Every evaluation that finishes replaces the whole list, with an empty one when nothing failed: a failure that still stands
// in it, however old, says that none has finished since.
// This file reads the type and the time of those errors, never the message (it quotes the database's text), and says it on
// the Alert (condition Evaluating) and, when most Alerts say it for long enough, in one platform incident. An Alert whose query
// keeps failing while most others are evaluated is reported on its own (unevaluated.go).

// queryFailureTypes are the executionErrors types that mean a database query failed (HyperDX's AlertErrorType).
var queryFailureTypes = map[string]bool{"QUERY_ERROR": true, "QUERY_TIMEOUT": true}

// unfinishedTypes are the types of an evaluation that broke off for another reason: it left the alert's state as it was too.
var unfinishedTypes = map[string]bool{"UNKNOWN": true, "INVALID_ALERT": true}

// MinEvaluatingWindow is the shortest time an execution error counts as recent.
const MinEvaluatingWindow = 5 * time.Minute

// queryFailure reads the live HyperDX alert's executionErrors: the type of the newest query failure stamped within recent
// of at, its time (zero when there is none), and whether the response carries the field at all (reported). An empty list and any other
// error type (a failed webhook) are not a failure; a response without the field says nothing either way (an older HyperDX).
// standing: there is no such failure, and the list holds one of another time (its type) or an evaluation that broke off (UNKNOWN or
// INVALID_ALERT), so the Alert has not been evaluated since. A failed query goes before an evaluation that broke off.
func queryFailure(live map[string]any, at time.Time, recent time.Duration) (kind string, last time.Time, reported bool, standing string) {
	_, reported = live["executionErrors"]
	list, _ := live["executionErrors"].([]any)
	for _, v := range list {
		e, _ := v.(map[string]any)
		typ, _ := e["type"].(string)
		ts, _ := e["timestamp"].(string)
		if unfinishedTypes[typ] {
			if standing == "" {
				standing = typ
			}
			continue
		}
		if !queryFailureTypes[typ] {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || at.Sub(t) > recent || t.After(at.Add(time.Minute)) {
			standing = typ
			continue
		}
		if t.After(last) {
			last, kind = t, typ
		}
	}
	if kind != "" {
		standing = ""
	}
	return kind, last, reported, standing
}

// readEvaluation reads what live, the HyperDX alert of a, says at the instant at about its evaluation, and writes the condition
// Evaluating. An evaluation that has not finished since teaches nothing: the reading is empty. A failed query that still stands
// makes the condition False whatever it was before, also after a pass that did not reach HyperDX; an evaluation that broke off
// leaves a False one as it is.
func readEvaluation(a *v1alpha1.Alert, live map[string]any, at time.Time) reading {
	kind, last, reported, standing := queryFailure(live, at, recentWindow(a))
	if queryFailureTypes[standing] {
		setEvaluating(a, standing, reported, at)
		return reading{}
	}
	if standing != "" {
		if !notEvaluating(a) {
			a.SetConditions(unfinishedCondition())
		}
		return reading{}
	}
	return reading{kind: kind, last: last, evaluated: kind == "" && reported, since: setEvaluating(a, kind, reported, at)}
}

// evaluatingCondition is the Evaluating condition for kind (the failure type, "" for none); reported is whether the response
// carried executionErrors at all. Its message is fixed per kind, with no age: it would change every pass and make a status
// write of each. The time is the condition's lastTransitionTime.
func evaluatingCondition(kind string, reported bool) prv1.Condition {
	if kind == "" && !reported {
		return prv1.Condition{Type: v1alpha1.TypeEvaluating, Status: metav1.ConditionUnknown, LastTransitionTime: metav1.Now(),
			Reason: v1alpha1.ReasonNotReported, Message: "This HyperDX does not report whether its evaluation of the Alert failed (no executionErrors field)."}
	}
	c := prv1.Condition{Type: v1alpha1.TypeEvaluating, Status: metav1.ConditionTrue, LastTransitionTime: metav1.Now(),
		Reason: v1alpha1.ReasonEvaluated, Message: "HyperDX has recorded no failed query for this Alert in the last two intervals."}
	if kind != "" {
		c.Status, c.Reason = metav1.ConditionFalse, v1alpha1.ReasonQueryFailing
		c.Message = "HyperDX's evaluation of this Alert failed on a database query (" + kind + "); its state is the one from before, " +
			"and the failed windows are evaluated again when the database answers."
	}
	return c
}

// setEvaluating writes the Evaluating condition of a pass at the instant at, and returns since when it reads False (at when it
// does not). Its lastTransitionTime is when its status changed: a failure of the other type is the same outage of the Alert and
// keeps the time, so the start is on the Alert and a restart of the provider does not lose it.
func setEvaluating(a *v1alpha1.Alert, kind string, reported bool, at time.Time) time.Time {
	c, before := evaluatingCondition(kind, reported), a.GetCondition(v1alpha1.TypeEvaluating)
	c.LastTransitionTime = metav1.NewTime(at)
	if c.Status == metav1.ConditionFalse && before.Status == metav1.ConditionFalse && !before.LastTransitionTime.IsZero() {
		c.LastTransitionTime = before.LastTransitionTime
		at = before.LastTransitionTime.Time
	}
	a.SetConditions(c)
	return at
}

// unreachableCondition is the Evaluating condition of a pass that could not reach HyperDX: nothing is known of the evaluation.
func unreachableCondition() prv1.Condition {
	return prv1.Condition{Type: v1alpha1.TypeEvaluating, Status: metav1.ConditionUnknown, LastTransitionTime: metav1.Now(),
		Reason: v1alpha1.ReasonHyperDXUnreachable, Message: "HyperDX did not answer this pass (network, timeout or a server error), so whether it evaluates the Alert is not known."}
}

// unfinishedCondition is the Evaluating condition of an Alert that did not read False and whose last evaluation broke off.
func unfinishedCondition() prv1.Condition {
	return prv1.Condition{Type: v1alpha1.TypeEvaluating, Status: metav1.ConditionUnknown, LastTransitionTime: metav1.Now(),
		Reason: v1alpha1.ReasonNotFinished, Message: "HyperDX's last evaluation of this Alert did not finish, so its state is the one from before."}
}

// hyperdxUnreachable says err is HyperDX not answering: the network, a timeout, a dropped connection or a 5xx. A rate-limit
// refusal (the pass is deferred and the last reading stays) and any other refusal (a 4xx, a refused access key has its own
// error) are not.
func hyperdxUnreachable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if _, throttled := httpx.Throttled(err); throttled {
		return false
	}
	if c := httpx.Code(err); c != 0 {
		return c >= 500
	}
	var ne net.Error
	var ue *url.Error
	return errors.As(err, &ne) || errors.As(err, &ue) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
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
	// AlertAfter is how long the query of one Alert must keep failing before the Alert is reported on its own (at least
	// MinEvaluatingWindow), and Alerts writes that incident. Zero, or nil, turns it off: the condition stays.
	AlertAfter time.Duration
	Alerts     *incident.NotEvaluated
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
	// start is the first pass this process judged; verified when the open incident was last looked for; ref the newest Alert
	// that read as unevaluated.
	start, verified time.Time
	ref             alertRef
	interval        time.Duration
}

type seenAlert struct {
	failing bool
	at      time.Time
}

// alertRef names the Alert the platform incident points at: incident-provider closes an incident whose Alert does not exist
// after its alert-gone grace, so the reference must be a real Alert, one that is not being evaluated.
type alertRef struct{ name, namespace string }

func newEvaluating(opt EvaluatingOptions, interval time.Duration, log logging.Logger) *evaluating {
	if opt.After > 0 && opt.After < MinEvaluatingWindow {
		opt.After = MinEvaluatingWindow
	}
	if opt.MinAlerts < 1 {
		opt.MinAlerts = 3
	}
	return &evaluating{opt: opt, interval: interval, gap: interval / 2, ttl: 3*interval + MinEvaluatingWindow, log: log, seen: map[types.UID]seenAlert{}}
}

// covers says what the platform incident means for an Alert that is not evaluated. open: it is open and answers for the Alert.
// pending: it may be about to open, since its majority is counting towards it or this process could not look yet whether it is
// open; nobody has been told of anything then.
func (t *evaluating) covers() (open, pending bool) {
	if t == nil || t.opt.After <= 0 || t.opt.Platform == nil {
		return false, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.openNow, !t.checked || !t.blindSince.IsZero()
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
func (t *evaluating) note(ctx context.Context, a *v1alpha1.Alert, failing bool, at time.Time) {
	if t == nil || t.opt.After <= 0 || t.opt.Platform == nil {
		return
	}
	t.adopt(ctx)
	if failing {
		t.mu.Lock()
		t.ref = alertRef{a.Name, a.Namespace}
		t.mu.Unlock()
	}
	switch t.judge(a.UID, failing, at) {
	case actVerify:
		open, err := t.opt.Platform.Adopt(ctx)
		if err != nil {
			t.say("cannot look for the incident", err)
			return
		}
		t.mu.Lock()
		t.openNow = open
		t.mu.Unlock()
	case actOpen:
		t.mu.Lock()
		ref := t.ref
		t.mu.Unlock()
		if _, err := t.opt.Platform.Open(ctx, ref.name, ref.namespace); err != nil {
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
	open, err := t.opt.Platform.Adopt(ctx)
	if err != nil {
		t.say("cannot look for the incident", err)
		return
	}
	t.mu.Lock()
	t.checked, t.openNow = true, open
	t.mu.Unlock()
}

// say logs a failure when its text changes, not on every Alert's every pass.
func (t *evaluating) say(what string, err error) {
	t.mu.Lock()
	same := t.lastErr == err.Error()
	t.lastErr = err.Error()
	t.mu.Unlock()
	if !same {
		t.log.Info("[platform] " + incident.Because(what, err))
	}
}

type act int

const (
	actNone act = iota
	actOpen
	actClose
	// actVerify: the incident is believed open while the majority is still blind; look that it is (incident-provider may have
	// closed it, or a person may have), and open it again when it is not.
	actVerify
)

// judge updates the counts and says what to do. While the incident is not open, opening is retried on every pass that finds
// the majority blind long enough, so a refused write is not lost; a process that restarted into an open incident adopts it
// on that retry (Open finds it) and then closes it once the majority is evaluated.
func (t *evaluating) judge(uid types.UID, failing bool, at time.Time) act {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seen[uid] = seenAlert{failing: failing, at: at}
	if t.start.IsZero() {
		t.start = at
	}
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
		if t.openNow && at.Sub(t.verified) >= t.interval {
			t.verified = at
			return actVerify
		}
		return actNone
	}
	t.blindSince = time.Time{}
	if !t.openNow {
		return actNone
	}
	// A restart into an open incident has seen only some of the Alerts yet: a good pass counts from MinAlerts seen, or once a
	// full interval has passed since this process began (a platform with fewer Alerts can still close it).
	if total < t.opt.MinAlerts && at.Sub(t.start) < t.interval {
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
