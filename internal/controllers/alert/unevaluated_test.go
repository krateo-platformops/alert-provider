package alert

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// An Alert whose query keeps failing is reported on its own, in its namespace, unless the platform incident answers for it.

// watched is a set of Alerts whose passes, one a minute, go through both trackers as Observe hands them over.
type watched struct {
	k      *memKube
	alerts []*v1alpha1.Alert
	ex     *external
	at     time.Time
	// kind says what the pass at a minute finds for Alert i: the type of an error HyperDX has just recorded, "" for evaluated, "old"
	// for a failed query that is older than the tolerance, "?" for a HyperDX that does not answer.
	kind func(m, i int) string
	// before runs before the passes of a minute; last, when set, is the time of the newest failure.
	before func(m int)
	last   *time.Time
}

func newWatched(n int, kind func(m, i int) string) *watched {
	w := &watched{k: newMemKube(), kind: kind}
	for i := range n {
		a := alertN(i)
		a.Spec.Interval, a.Spec.Severity = "5m", "Low"
		w.alerts = append(w.alerts, a)
	}
	w.restart()
	return w
}

// restart is a new process over the same cluster.
func (w *watched) restart() {
	w.ex = &external{home: ns, eval: newTracker(w.k, 15*time.Minute), own: newUnevaluated(EvaluatingOptions{AlertAfter: 30 * time.Minute,
		Alerts: &incident.NotEvaluated{Kube: w.k, Log: logging.NewNopLogger(), Now: func() time.Time { return w.at }}}, time.Minute, logging.NewNopLogger())}
}

func minuteAt(m int) time.Time { return clockAt(12, 0, 0).Add(time.Duration(m) * time.Minute) }

// run makes the passes of the minutes from to to, both included.
func (w *watched) run(from, to int) {
	for m := from; m <= to; m++ {
		w.at = minuteAt(m)
		w.ex.maint.at = w.at
		if w.before != nil {
			w.before(m)
		}
		for i, a := range w.alerts {
			kind := w.kind(m, i)
			if kind == "?" {
				w.ex.unreachable(ctx, a, io.ErrUnexpectedEOF)
				continue
			}
			recorded := []any{}
			switch {
			case kind == "old":
				recorded = append(recorded, execError("QUERY_ERROR", w.at.Add(-recentWindow(a)-time.Minute)))
			case kind != "" && w.last != nil:
				recorded = append(recorded, execError(kind, *w.last))
			case kind != "":
				recorded = append(recorded, execError(kind, w.at.Add(-10*time.Second)))
			}
			r := readEvaluation(a, map[string]any{"executionErrors": recorded}, w.at)
			w.ex.noteEvaluation(ctx, a, notEvaluating(a))
			w.ex.noteOwn(ctx, a, r)
		}
	}
}

func (w *watched) text(namespace, name string) string {
	o := w.k.objs[namespace+"/"+name]
	if o == nil {
		return ""
	}
	return fmt.Sprint(o["spec"].(map[string]any)["prompt"])
}

// firstFails: the query of the first n Alerts fails.
func firstFails(n int) func(m, i int) string {
	return func(_, i int) string {
		if i < n {
			return "QUERY_ERROR"
		}
		return ""
	}
}

// MUTATION: opening at the first failure, or closing after one good pass, fails this.
func TestAnAlertWhoseQueryKeepsFailingIsReportedOnItsOwn(t *testing.T) {
	w := newWatched(4, func(m, i int) string {
		if i == 0 && m <= 60 {
			return "QUERY_TIMEOUT"
		}
		return ""
	})
	w.alerts[0].Spec.Severity = "High"
	w.run(0, 29)
	eq(t, "before the delay", len(w.k.states()), 0)
	w.run(30, 30)
	eq(t, "opened", w.k.states(), []string{"alert-0-not-evaluated:Open"})
	text := w.text(ns, "alert-0-not-evaluated")
	for _, want := range []string{ns + "/alert-0", "severity: High", "QUERY_TIMEOUT"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q: %s", want, text)
		}
	}
	w.run(31, 61)
	eq(t, "one incident, open after one good pass", w.k.states(), []string{"alert-0-not-evaluated:Open"})
	w.run(62, 62)
	eq(t, "closed after two", w.k.states(), []string{"alert-0-not-evaluated:Closed"})
	w.run(63, 120)
	eq(t, "nothing more", len(w.k.states()), 1)
}

// An outage of most Alerts is the platform incident alone, also for an Alert that had failed for nearly its whole delay when the
// majority formed; an Alert that still fails when it is over is reported a full delay later.
// MUTATION: covers returning false, or not moving the start while the platform incident is open, fails this.
func TestThePlatformIncidentAnswersForTheAlertsOfAnOutage(t *testing.T) {
	w := newWatched(4, func(m, i int) string {
		if i == 0 || (m >= 29 && m <= 50) {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.run(0, 43)
	eq(t, "the majority is counting", len(w.k.states()), 0)
	w.run(44, 80)
	eq(t, "the platform incident alone", w.k.states(), []string{incident.PlatformNotEvaluating + ":Closed"})
	w.run(81, 81)
	eq(t, "a full delay after it", w.k.states(), []string{incident.PlatformNotEvaluating + ":Closed", "alert-0-not-evaluated:Open"})
}

// A majority that ends before the platform incident opened told nobody, so it costs an Alert nothing of its wait: none is reported
// while it counts, and one that has waited long enough is at the next pass.
// MUTATION: moving the start while the majority is counting fails the last check of the first two parts; opening while it is
// counting fails the others.
func TestAMajorityThatOnlyCountedCostsNoWait(t *testing.T) {
	// the majority counts from 17 to 31: 14 minutes, one less than the platform incident needs
	w := newWatched(4, func(m, i int) string {
		if i == 0 || (m >= 17 && m <= 30) {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.run(0, 31)
	eq(t, "while the majority is counting", len(w.k.states()), 0)
	w.run(32, 32)
	eq(t, "the pass after it", w.k.states(), []string{"alert-0-not-evaluated:Open"})

	// HyperDX does not answer for two minutes of every twenty
	w = newWatched(4, func(m, i int) string {
		switch {
		case m%20 >= 18:
			return "?"
		case i == 0:
			return "QUERY_ERROR"
		}
		return ""
	})
	w.run(0, 29)
	eq(t, "before the delay", len(w.k.states()), 0)
	w.run(30, 100)
	eq(t, "in spite of a HyperDX that restarts", w.k.states(), []string{"alert-0-not-evaluated:Open"})

	// five that have failed from the start reach their delay while the majority is counting: the platform incident alone
	w = newWatched(12, func(m, i int) string {
		if i < 5 || m >= 29 {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.run(0, 43)
	eq(t, "the minute before the platform incident", len(w.k.states()), 0)
	w.run(44, 90)
	eq(t, "the platform incident alone", w.k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
}

// An error that still stands in HyperDX's list, too old or of an evaluation that broke off, says that the Alert has not been
// evaluated since: it opens nothing, closes nothing and does not start the wait again.
// MUTATION: reading it as evaluated fails the second and the third check; moving the condition fails the restart.
func TestAnEvaluationThatDidNotFinishChangesNothing(t *testing.T) {
	for _, standing := range []string{"old", "UNKNOWN", "INVALID_ALERT"} {
		kind := func(m, i int) string {
			switch {
			case i != 0 || m > 80:
				return ""
			case m <= 20 || (m > 40 && m <= 46):
				return "QUERY_ERROR"
			}
			return standing
		}
		w := newWatched(4, kind)
		w.run(0, 40)
		eq(t, standing+": opens nothing", len(w.k.states()), 0)
		w.run(41, 41)
		eq(t, standing+": the wait went on", w.k.states(), []string{"alert-0-not-evaluated:Open"})
		w.run(42, 81)
		eq(t, standing+": closes nothing", w.k.states(), []string{"alert-0-not-evaluated:Open"})
		w.run(82, 82)
		eq(t, standing+": evaluated twice", w.k.states(), []string{"alert-0-not-evaluated:Closed"})

		w = newWatched(4, kind)
		w.run(0, 40)
		w.restart()
		w.run(41, 46)
		eq(t, standing+": a restart keeps the start", w.k.states(), []string{"alert-0-not-evaluated:Open"})
	}
}

// The platform incident counts an Alert as its condition says: one whose failure only gets older stays counted, so most Alerts
// that are not evaluated open it, and it closes when they are evaluated. An evaluation that broke off on an Alert that was
// evaluated before is not counted.
// MUTATION: counting an old failure as evaluated, also only after a pass that did not reach HyperDX, fails this.
func TestAnOldFailureStaysCountedForThePlatformIncident(t *testing.T) {
	w := newWatched(4, func(m, _ int) string {
		switch {
		case m <= 5:
			return "QUERY_ERROR"
		case m <= 60:
			return "old"
		}
		return ""
	})
	w.run(0, 14)
	eq(t, "before its delay", len(w.k.states()), 0)
	w.run(15, 60)
	eq(t, "open while none is evaluated", w.k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
	w.run(61, 63)
	eq(t, "evaluated again", w.k.states(), []string{incident.PlatformNotEvaluating + ":Closed"})

	// HyperDX is away for some minutes and then answers with the failures from before: none was evaluated, whether the incident
	// was open by then or not.
	for _, away := range []int{8, 30} {
		w = newWatched(4, func(m, _ int) string {
			switch {
			case m < away:
				return "QUERY_ERROR"
			case m < away+6:
				return "?"
			case m <= 60:
				return "old"
			}
			return ""
		})
		w.run(0, 14)
		eq(t, fmt.Sprintf("away at %d: before its delay", away), len(w.k.states()), 0)
		for m := 15; m <= 60; m++ {
			w.run(m, m)
			eq(t, fmt.Sprintf("away at %d: open at %d", away, m), w.k.states(), []string{incident.PlatformNotEvaluating + ":Open"})
		}
		w.run(61, 63)
		eq(t, fmt.Sprintf("away at %d: evaluated again", away), w.k.states(), []string{incident.PlatformNotEvaluating + ":Closed"})
	}

	w = newWatched(4, func(m, _ int) string {
		if m == 0 {
			return ""
		}
		return "UNKNOWN"
	})
	w.run(0, 60)
	eq(t, "broken off, and no failed query", len(w.k.states()), 0)
}

// A paused Alert that still fails does not keep the incident for several open, and is not reported while it is paused.
// MUTATION: letting it count, or letting its passes start the good ones again, leaves the incident open.
func TestAPausedAlertDoesNotKeepTheIncidentForSeveralOpen(t *testing.T) {
	w := newWatched(12, func(m, i int) string {
		if (i < 3 && m <= 40) || i == 11 {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.before = func(m int) {
		if m == 50 {
			w.alerts[11].Annotations = map[string]string{v1alpha1.AnnotationPaused: "true"}
		}
	}
	w.run(0, 50)
	eq(t, "one that is not paused keeps it open", w.k.states(), []string{"alerts-not-evaluated:Open"})
	w.run(51, 52)
	eq(t, "paused", w.k.states(), []string{"alerts-not-evaluated:Closed"})
	w.run(53, 120)
	eq(t, "nothing more", len(w.k.states()), 1)
}

// An incident whose status is refused for good keeps back no other, after a restart too, and gets its status when it can.
// MUTATION: returning the refusal from List fails the first check.
func TestARefusedStatusKeepsBackNoOtherIncident(t *testing.T) {
	w := newWatched(6, func(m, i int) string {
		if i == 0 || (i == 1 && m >= 10) {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.alerts[0].Namespace = teamA
	w.k.failStatus, w.k.failIn = errors.New("refused"), teamA
	w.run(0, 30)
	w.restart()
	w.run(31, 40)
	eq(t, "the other namespace", w.k.states(), []string{"alert-0-not-evaluated:<nil>", "alert-1-not-evaluated:Open"})
	w.k.failStatus = nil
	w.run(41, 42)
	eq(t, "written when it can be", w.k.states(), []string{"alert-0-not-evaluated:Open", "alert-1-not-evaluated:Open"})
}

// MUTATION: dropping any of the resets fails its row.
func TestWhatStartsTheWaitAgain(t *testing.T) {
	for _, c := range []struct {
		name   string
		good   int // a minute with the query working
		before func(w *watched, m int)
		opens  int // the first minute with the incident
	}{
		{"control: nothing", -1, nil, 30},
		{"an evaluated pass", 20, nil, 51},
		{"a pushed change", -1, func(w *watched, m int) {
			if m == 20 {
				at := metav1.NewTime(minuteAt(20))
				w.alerts[0].Status.LastPushedAt = &at
			}
		}, 50},
		{"a pause", -1, func(w *watched, m int) {
			w.alerts[0].Annotations = nil
			if m <= 20 {
				w.alerts[0].Annotations = map[string]string{v1alpha1.AnnotationPaused: "true"}
			}
		}, 50},
		{"a maintenance window", -1, func(w *watched, m int) {
			w.ex.maint.windows = nil
			if m <= 20 {
				w.ex.maint.windows = []v1alpha1.MaintenanceWindow{*declared(nightly, minuteAt(-60), nil, 0)}
			}
		}, 50},
	} {
		w := newWatched(4, func(m, i int) string {
			if i == 0 && m != c.good {
				return "QUERY_ERROR"
			}
			return ""
		})
		if c.before != nil {
			w.before = func(m int) { c.before(w, m) }
		}
		w.run(0, c.opens-1)
		if n := len(w.k.states()); n != 0 {
			t.Errorf("%s: %v before minute %d", c.name, w.k.states(), c.opens)
		}
		w.run(c.opens, c.opens)
		if n := len(w.k.states()); n != 1 {
			t.Errorf("%s: %d incidents at minute %d, want one", c.name, n, c.opens)
		}
	}
}

// One failed query of an Alert with a long interval is not a query that keeps failing: a second failure is needed.
// MUTATION: dropping the check of the newest failure fails this.
func TestOneFailedQueryIsNotReported(t *testing.T) {
	w := newWatched(4, firstFails(1))
	w.alerts[0].Spec.Interval = "1h"
	last := minuteAt(0).Add(-10 * time.Second)
	w.last = &last
	w.run(0, 59)
	eq(t, "one failure", len(w.k.states()), 0)
	last = minuteAt(60).Add(-10 * time.Second)
	w.run(60, 60)
	eq(t, "a second one", len(w.k.states()), 1)
}

// The start is on the Alert, so a restart does not lose it; a provider that just started waits until it has seen every Alert; an
// incident a previous process opened is taken over and closed.
// MUTATION: starting the wait at the first pass of the process fails the first part, dropping the settle time the second and the
// third, not reading the open incidents the last.
func TestARestartKeepsTheStartOfTheFailure(t *testing.T) {
	w := newWatched(4, firstFails(1))
	w.run(0, 20)
	w.restart()
	w.run(21, 29)
	eq(t, "restarted at 20, before the delay", len(w.k.states()), 0)
	w.run(30, 30)
	eq(t, "restarted at 20, at the delay", len(w.k.states()), 1)

	w = newWatched(4, firstFails(1))
	w.run(0, 28)
	w.restart()
	w.run(29, 33)
	eq(t, "restarted at 28, not every Alert seen", len(w.k.states()), 0)
	w.run(34, 34)
	eq(t, "restarted at 28", len(w.k.states()), 1)

	w = newWatched(30, firstFails(10))
	w.run(0, 29)
	w.restart()
	w.run(40, 45)
	eq(t, "ten fail: one incident after a restart too", w.k.states(), []string{"alerts-not-evaluated:Open"})

	for n, name := range map[int]string{1: "alert-0-not-evaluated", 4: "alerts-not-evaluated"} {
		w = newWatched(9, func(m, i int) string {
			if i < n && m <= 35 {
				return "QUERY_ERROR"
			}
			return ""
		})
		w.run(0, 35)
		w.restart()
		w.run(36, 45)
		eq(t, "taken over and closed", w.k.states(), []string{name + ":Closed"})
	}
}

// Many Alerts that fail together, and are no majority, are one incident; up to three have one each.
// MUTATION: dropping the limit, or counting only the Alerts whose delay is over, fails this.
func TestManyFailingAlertsAreOneIncident(t *testing.T) {
	w := newWatched(30, func(m, i int) string {
		if (i < 10 && m < 40) || (i == 9 && m < 50) {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.alerts[4].Spec.Severity = "Critical"
	w.run(0, 39)
	eq(t, "ten of thirty", w.k.states(), []string{"alerts-not-evaluated:Open"})
	text := w.text(ns, "alerts-not-evaluated")
	for i := range 30 {
		if got := strings.Contains(text, fmt.Sprintf("alert-%d,", i)) || strings.Contains(text, fmt.Sprintf("alert-%d.", i)); got != (i < 10) {
			t.Errorf("names alert-%d: %v: %s", i, got, text)
		}
	}
	st, _ := w.k.objs[ns+"/alerts-not-evaluated"]["status"].(map[string]any)
	eq(t, "severity", st["severity"], "Critical")
	w.run(40, 50)
	eq(t, "one of them still failed until 49", w.k.states(), []string{"alerts-not-evaluated:Open"})
	w.run(51, 51)
	eq(t, "all work again", w.k.states(), []string{"alerts-not-evaluated:Closed"})

	w = newWatched(12, func(m, i int) string {
		if i < 3 || (i < 5 && m >= 40) {
			return "QUERY_ERROR"
		}
		return ""
	})
	w.run(0, 69)
	own := []string{"alert-0-not-evaluated:Open", "alert-1-not-evaluated:Open", "alert-2-not-evaluated:Open"}
	eq(t, "three", w.k.states(), own)
	w.run(70, 100)
	eq(t, "two more", w.k.states(), append(own, "alerts-not-evaluated:Open"))
	if text := w.text(ns, "alerts-not-evaluated"); !strings.Contains(text, "alert-3, alert-4.") || strings.Contains(text, "alert-0") {
		t.Errorf("it names those without an incident of their own: %s", text)
	}
}

// The incident is in the Alert's namespace and names nothing of another: how many fail is counted there too.
// MUTATION: counting over every namespace fails this.
func TestANamespaceReadsOnlyOfItsOwnAlerts(t *testing.T) {
	w := newWatched(14, firstFails(6))
	for i := range 6 {
		w.alerts[i].Namespace = teamA
	}
	w.alerts[4].Namespace, w.alerts[5].Namespace = teamB, teamB
	w.run(0, 40)
	var got []string
	for key := range w.k.objs {
		got = append(got, key)
	}
	slices.Sort(got)
	eq(t, "incidents", got, []string{teamA + "/alerts-not-evaluated", teamB + "/alert-4-not-evaluated", teamB + "/alert-5-not-evaluated"})
	for key, o := range w.k.objs {
		text := fmt.Sprint(o)
		for _, a := range w.alerts {
			if !strings.HasPrefix(key, a.Namespace+"/") && strings.Contains(text, a.Name) {
				t.Errorf("%s names %s of %s: %s", key, a.Name, a.Namespace, text)
			}
		}
		for _, other := range []string{teamA, teamB, ns} {
			if !strings.HasPrefix(key, other+"/") && strings.Contains(text, other) {
				t.Errorf("%s names the namespace %s: %s", key, other, text)
			}
		}
	}
}

// An incident closed from outside while the query still fails opens again at the end of a new wait, not at the next pass.
// MUTATION: not looking again leaves it closed for good; not moving the start opens it on the next pass.
func TestAnAlertsIncidentClosedFromOutsideOpensAgainAfterTheDelay(t *testing.T) {
	for n, name := range map[int]string{1: "alert-0-not-evaluated", 4: "alerts-not-evaluated"} {
		w := newWatched(9, firstFails(n))
		w.run(0, 30)
		if got := w.k.states(); len(got) != 1 || got[0] != name+":Open" {
			t.Fatalf("opened: %v", got)
		}
		w.k.objs[ns+"/"+name]["status"].(map[string]any)["state"] = "Closed"
		w.run(31, 60)
		eq(t, "the wait starts again", w.k.states(), []string{name + ":Closed"})
		w.run(61, 61)
		st := w.k.states()
		if len(st) != 2 || !strings.HasPrefix(st[1], name+"-") || !strings.HasSuffix(st[1], ":Open") {
			t.Errorf("%d failing: %v, want the closed one and a new open one", n, st)
		}
	}
}

// A pass that learnt nothing (HyperDX did not answer) neither opens nor closes, and does not
// start the wait again.
func TestAPassThatLearntNothingChangesNothing(t *testing.T) {
	w := newWatched(4, func(m, i int) string {
		switch {
		case i == 0 && (m == 20 || m > 35):
			return "?"
		case i == 0:
			return "QUERY_ERROR"
		}
		return ""
	})
	w.run(0, 30)
	eq(t, "opened in spite of it", w.k.states(), []string{"alert-0-not-evaluated:Open"})
	w.run(31, 60)
	eq(t, "still open", w.k.states(), []string{"alert-0-not-evaluated:Open"})
	w = newWatched(4, func(_, i int) string { return map[bool]string{true: "?"}[i == 0] })
	w.run(0, 60)
	eq(t, "nothing known, nothing opened", len(w.k.states()), 0)
}

// A deleted Alert counts no more, and one made again under its name closes the incident once it is evaluated.
func TestADeletedAlertIsNotReported(t *testing.T) {
	w := newWatched(9, firstFails(4))
	w.run(0, 20)
	w.ex.own.forget(w.alerts[3].UID)
	w.alerts = slices.Delete(w.alerts, 3, 4)
	w.kind = firstFails(3)
	w.run(21, 30)
	eq(t, "three are left", len(w.k.states()), 3)

	w = newWatched(4, firstFails(1))
	w.run(0, 30)
	w.ex.own.forget(w.alerts[0].UID)
	w.alerts[0] = alertN(0)
	w.alerts[0].UID = types.UID("uid-new")
	w.kind = firstFails(0)
	w.run(31, 32)
	eq(t, "made again and evaluated", w.k.states(), []string{"alert-0-not-evaluated:Closed"})
	var none *unevaluated
	none.forget("x")
	none.note(ctx, alertN(0), reading{kind: "QUERY_ERROR"}, minuteAt(0))
}

// A write that failed is tried again and opens no second incident.
func TestARefusedWriteOfAnAlertsIncidentIsTriedAgain(t *testing.T) {
	w := newWatched(4, firstFails(1))
	w.run(0, 29)
	w.k.failStatus = errors.New("refused")
	w.run(30, 31)
	eq(t, "created without a state", w.k.states(), []string{"alert-0-not-evaluated:<nil>"})
	w.k.failStatus = nil
	w.run(32, 33)
	eq(t, "the state is made up for", w.k.states(), []string{"alert-0-not-evaluated:Open"})
}

func TestTheDelayOfAnAlertsIncidentIsOffOrAtLeastFiveMinutes(t *testing.T) {
	out := &incident.NotEvaluated{}
	if newUnevaluated(EvaluatingOptions{Alerts: out}, time.Minute, logging.NewNopLogger()) != nil ||
		newUnevaluated(EvaluatingOptions{AlertAfter: time.Hour}, time.Minute, logging.NewNopLogger()) != nil {
		t.Error("zero, or nothing to write with, turns it off")
	}
	eq(t, "at least", newUnevaluated(EvaluatingOptions{AlertAfter: time.Second, Alerts: out}, time.Minute, logging.NewNopLogger()).after, MinEvaluatingWindow)
	src, err := os.ReadFile("alert.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "newUnevaluated(o.Evaluating, o.Controller.PollInterval, log)"); n != 1 {
		t.Errorf("Setup makes the tracker %d times, want once", n)
	}
}

// The condition's transition time is when its status changed: a failure of the other type keeps it, an evaluated pass does not.
// MUTATION: writing the new condition as it is fails the second check.
func TestAFailureOfTheOtherTypeKeepsTheStart(t *testing.T) {
	a := alertN(0)
	eq(t, "the first failure", setEvaluating(a, "QUERY_ERROR", true, minuteAt(0)), minuteAt(0))
	eq(t, "of the other type", setEvaluating(a, "QUERY_TIMEOUT", true, minuteAt(5)), minuteAt(0))
	c, _ := condition(a)
	if !c.LastTransitionTime.Time.Equal(minuteAt(0)) || !strings.Contains(c.Message, "QUERY_TIMEOUT") {
		t.Errorf("condition = %+v", c)
	}
	setEvaluating(a, "", true, minuteAt(6))
	eq(t, "after an evaluated pass", setEvaluating(a, "QUERY_ERROR", true, minuteAt(7)), minuteAt(7))
}

// Through the controller: an Alert of another namespace whose HyperDX alert records failed queries gets its incident there,
// without the database's text or the Alert's condition; a pass that is about to push a changed condition judges nothing.
// MUTATION: handing the failure over before the drift is known fails the second half.
func TestTheControllerReportsAFailingAlertAndNotOneItIsChanging(t *testing.T) {
	for _, change := range []bool{false, true} {
		now := minuteAt(0)
		setClock(t, &now)
		bad := tenantCR(teamA, "w", "missing_column = 'x'")
		h := newHarness(t, bad, alertCR("h1", "w", v1alpha1.AlertStatus{}), alertCR("h2", "w", v1alpha1.AlertStatus{}), alertCR("h3", "w", v1alpha1.AlertStatus{}))
		kube := newMemKube()
		h.conn.eval = newTracker(kube, 15*time.Minute)
		h.conn.own = newUnevaluated(EvaluatingOptions{AlertAfter: 30 * time.Minute, Alerts: &incident.NotEvaluated{Kube: kube, Log: logging.NewNopLogger()}},
			time.Minute, logging.NewNopLogger())
		h.pass(2)
		for _, l := range h.api.All("alerts") {
			h.api.Set("alerts", l["id"].(string), map[string]any{"executionErrors": []any{}})
		}
		id := h.getIn(teamA, "w").Status.HyperdxAlertID
		for m := 1; m <= 40; m++ {
			now = minuteAt(m)
			if m == 31 {
				eq(t, "before the delay", len(kube.states()), 0)
			}
			if m < 31 || !change {
				h.api.Set("alerts", id, map[string]any{"executionErrors": []any{execError("QUERY_ERROR", now.Add(-10*time.Second))}})
			}
			if m == 31 && change { // the failure of the old query is still listed
				a := h.getIn(teamA, "w")
				a.Spec.Where = "Body = 'x'"
				if err := h.kube.Update(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			h.pass(1)
		}
		if change {
			eq(t, "the changed Alert", len(kube.states()), 0)
			continue
		}
		o := kube.objs[teamA+"/w-not-evaluated"]
		if o == nil {
			t.Fatalf("incidents: %v", kube.states())
		}
		for _, no := range []string{"SECRET-TEXT", "missing_column"} {
			if strings.Contains(fmt.Sprint(o), no) {
				t.Errorf("the incident holds %q: %v", no, o)
			}
		}
	}
}
