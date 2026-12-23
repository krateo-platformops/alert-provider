package incident

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/httpx"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Version 0.2.107: the hardening of closing an incident as recovered.

var forbiddenGR = schema.GroupResource{Group: "observability.krateo.io", Resource: "incidents"}

func (c *writerCase) again() { c.w.quiet = map[string]quietMark{} } // the next pass looks again

func (c *writerCase) loggedPart(part string) int {
	n := 0
	for _, l := range c.log.lines {
		if strings.Contains(l, part) {
			n++
		}
	}
	return n
}

// An OPEN incident that carries a closed-reason this provider writes is a leftover: the annotation
// is removed in a patch of its own, nothing is closed in that pass, and from the next pass on it is
// an ordinary incident. Any other value is left alone.
// MUTATION: closing in the same pass, or removing any value, fails this.
func TestRecoveredRemovesALeftoverReasonAndClosesNextPass(t *testing.T) {
	for _, reason := range []string{ClosedAlertRecovered, ClosedAnalysisFailed} {
		t.Run(reason, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.seedOpen("i-1", func(o map[string]any) {
				o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: reason, AnnotationRecoveredSince: "2026-12-22T10:00:00+00:00"}
			})
			eq(t, "first pass closes nothing", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
			inc := c.kube.get(ns, "i-1")
			eq(t, "still open", statusOf(inc)["state"], "Open")
			eq(t, "not closed in spec", specOf(inc)["closed"], nil)
			if v, ok := annotations(inc)[AnnotationClosedReason]; ok {
				t.Errorf("the reason stays: %v", v)
			}
			eq(t, "one patch", closedCount(c, "i-1"), 1)
			eq(t, "said once", c.loggedPart("carried closed-reason "+reason), 1)
			c.again()
			eq(t, "the next pass closes it", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
			eq(t, "closed", statusOf(c.kube.get(ns, "i-1"))["state"], "Closed")
		})
	}
	t.Run("another value is left alone", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.seedOpen("i-1", func(o map[string]any) {
			o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: "by-hand"}
		})
		eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		c.again()
		eq(t, "closed again", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		eq(t, "no patch", closedCount(c, "i-1"), 0)
		eq(t, "the value stays", annotations(c.kube.get(ns, "i-1"))[AnnotationClosedReason], "by-hand")
	})
	t.Run("switched off: nothing changes", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.w.cfg.RecoveredAfter = 0
		c.seedOpen("i-1", func(o map[string]any) {
			o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
		})
		eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		eq(t, "no patch", closedCount(c, "i-1"), 0)
	})
	t.Run("a leftover of an incident that is not a candidate stays", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.seedOpen("i-1", func(o map[string]any) {
			o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
			statusOf(o)["severity"] = "Critical"
		})
		eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		eq(t, "no patch", closedCount(c, "i-1"), 0)
	})
}

// A refusal of the API (403, 422) is final for the incident until its resourceVersion changes: one
// log line, no attempt at every pass. A conflict and a network error are tried again as before.
// MUTATION: not remembering the refusal fails the attempt count.
func TestRecoveredAFinalRefusalIsNotRepeated(t *testing.T) {
	for name, err := range map[string]error{
		"forbidden": apierrors.NewForbidden(forbiddenGR, "i-1", errors.New("admission policy")),
		"invalid":   apierrors.NewInvalid(schema.GroupKind{Group: "observability.krateo.io", Kind: "Incident"}, "i-1", nil),
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.seedOpen("i-1", nil)
			c.kube.failPatch = err
			for i := 0; i < 4; i++ {
				c.again()
				eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
			}
			eq(t, "attempts", closedCount(c, "i-1"), 1)
			eq(t, "said once", c.loggedPart("the API refused it"), 1)
			// the incident changes: tried again, and now it works
			c.kube.failPatch = nil
			c.kube.annotate(ns, "i-1", "example/touch", "1")
			c.again()
			eq(t, "closed after a change", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		})
	}
	for name, err := range map[string]error{
		"conflict":      apierrors.NewConflict(forbiddenGR, "i-1", errors.New("modified")),
		"network error": &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
	} {
		t.Run(name+" is tried again", func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.w.closeVerified = true // not the first close: an unclear first close waits, see below
			c.seedOpen("i-1", nil)
			c.kube.failPatch = err
			for i := 0; i < 3; i++ {
				c.again()
				c.w.CloseRecovered(context.Background(), recoveredOf())
			}
			if n := closedCount(c, "i-1"); n < 3 {
				t.Errorf("attempts %d, want one at every pass", n)
			}
		})
	}
}

// An unclear end of the FIRST close (a time-out, a lost connection) keeps the place, and the
// incident is read back: if the close landed, the process goes on as for any first close; if it did
// not, nothing is decided and the next close is the first again.
// MUTATION: releasing the place on an unclear error lets the next pass close two at once.
func TestRecoveredAnUnclearFirstCloseIsReadBack(t *testing.T) {
	lost := &net.OpError{Op: "read", Err: syscall.ECONNRESET}
	t.Run("the close landed", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		c.kube.lostAnswer = lost
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		eq(t, "i-1 is closed", statusOf(c.kube.get(ns, "i-1"))["state"], "Closed")
		eq(t, "i-2 is not", statusOf(c.kube.get(ns, "i-2"))["state"], "Open")
		c.again()
		// read back: it carries alert-recovered, the process is verified, and i-2 closes
		eq(t, "second pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		eq(t, "i-2 is closed", statusOf(c.kube.get(ns, "i-2"))["state"], "Closed")
	})
	t.Run("the close did not land", func(t *testing.T) {
		c, _ := recoveredCase(t)
		cur := t0
		c.w.now = func() time.Time { return cur }
		c.seedOpen("i-1", nil)
		c.kube.failPatch = lost
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		c.kube.failPatch = nil
		cur = t0.Add(unclearWait + time.Second)
		c.again()
		eq(t, "the next close is the first again", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		if c.w.closeOff {
			t.Error("closing was switched off by an unclear close that never landed")
		}
	})
	t.Run("the place is kept meanwhile", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.kube.noController = true
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		c.kube.lostAnswer = lost
		c.w.CloseRecovered(context.Background(), recoveredOf())
		c.again()
		eq(t, "the read-back waits for the resolution", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		eq(t, "i-2 untouched", statusOf(c.kube.get(ns, "i-2"))["state"], "Open")
	})
}

// status.error of a failed call is one fixed sentence per class, never the error's own text; the
// log line says the same.
// MUTATION: writing err.Error() fails the "secret" rows.
func TestFailureSentencesCarryNoRawText(t *testing.T) {
	secret := "token abc123 and part of an answer"
	for _, row := range []struct {
		name string
		err  error
		want string
	}{
		{"403", &httpx.StatusError{Code: 403, Body: secret}, "The analysis isn't possible: the agent gateway refused access (403). Check that the group krateo:alert-provider is allowed."},
		{"401", &httpx.StatusError{Code: 401, Body: secret}, "The analysis isn't possible: the agent gateway refused access (401). Check that the group krateo:alert-provider is allowed."},
		{"not reachable", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "The analysis failed: the agent could not be reached."},
		{"wrapped nowhere", errors.New(secret + ": " + syscall.ECONNRESET.Error()), "The analysis failed: the call to the agent failed."},
		{"timed out", &errTimedOut{after: time.Minute}, "The analysis failed: the agent gave no answer in time."},
		{"read timeout", errors.New("a2a: read timed out " + secret), "The analysis failed: the agent gave no answer in time."},
		{"other status", &httpx.StatusError{Code: 503, Body: secret}, "The analysis failed: the agent answered with an error (HTTP 503)."},
		{"other", errors.New(secret), "The analysis failed: the call to the agent failed."},
	} {
		got := failureSentence(row.err, false)
		eq(t, row.name, got, row.want)
		if strings.Contains(got, "abc123") {
			t.Errorf("%s: raw text in %q", row.name, got)
		}
	}
	eq(t, "shutdown", failureSentence(errors.New(secret), true), "The analysis failed: the provider was stopped before the agent answered.")
	// through the writer: the object and the log carry the sentence only
	c := newCase(t)
	c.rcaErr = &httpx.StatusError{Code: 403, Body: secret}
	c.fire(fireOpt{})
	s := st(c.kube.only(ns))
	eq(t, "error", s["error"], "The analysis isn't possible: the agent gateway refused access (403). Check that the group krateo:alert-provider is allowed.")
	for _, l := range c.log.lines {
		if strings.Contains(l, "abc123") {
			t.Errorf("raw text in the log: %s", l)
		}
	}
}

// An EMPTY resolution.by is never a reason to switch closing off: incident-provider may hold an
// annotated close for minutes. The read-back keeps waiting, closes nothing more, and says so once
// after ten minutes; only another VALUE of resolution.by switches off.
// MUTATION: a switch-off time for the empty resolution fails the 30-minute row.
func TestRecoveredAnEmptyResolutionOnlyWaits(t *testing.T) {
	setup := func(t *testing.T) (*writerCase, *time.Time) {
		c, _ := recoveredCase(t)
		cur := t0
		c.w.now = func() time.Time { return cur }
		c.kube.noController = true // the close is held: annotated, spec.closed, state still Open
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		return c, &cur
	}
	t.Run("a resolution after five minutes verifies", func(t *testing.T) {
		c, cur := setup(t)
		eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		for _, d := range []time.Duration{time.Minute, 3 * time.Minute, 4*time.Minute + 59*time.Second} {
			*cur = t0.Add(d)
			c.again()
			eq(t, "held", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		}
		// exactly one write from us during the hold: the annotated close, never a second one
		eq(t, "writes to the held incident", closedCount(c, "i-1"), 1)
		eq(t, "the second is untouched", closedCount(c, "i-2"), 0)
		c.kube.mu.Lock()
		st := c.kube.incidents[ns+"/i-1"]["status"].(map[string]any)
		st["state"] = "Closed"
		st["resolution"] = map[string]any{"by": ClosedAlertRecovered, "at": "2026-12-22T12:05:00+00:00"}
		c.kube.mu.Unlock()
		*cur = t0.Add(5*time.Minute + 10*time.Second)
		c.again()
		eq(t, "verified, the second closes", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		eq(t, "the held incident was written once", closedCount(c, "i-1"), 1)
		if c.w.closeOff {
			t.Error("closing was switched off")
		}
	})
	t.Run("none after thirty minutes: still waiting, one line", func(t *testing.T) {
		c, cur := setup(t)
		eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		for _, d := range []time.Duration{2 * time.Minute, 11 * time.Minute, 20 * time.Minute, 30 * time.Minute} {
			*cur = t0.Add(d)
			c.again()
			eq(t, "waiting", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		}
		if c.w.closeOff {
			t.Error("an empty resolution switched closing off")
		}
		eq(t, "the second stays open", statusOf(c.kube.get(ns, "i-2"))["state"], "Open")
		eq(t, "one line", c.loggedPart("still has no resolution.by"), 1)
		*cur = t0.Add(23 * time.Hour)
		c.again()
		c.w.CloseRecovered(context.Background(), recoveredOf())
		eq(t, "none in between", c.loggedPart("still has no resolution.by"), 1)
		*cur = t0.Add(24*time.Hour + 11*time.Minute)
		c.again()
		c.w.CloseRecovered(context.Background(), recoveredOf())
		eq(t, "once a day", c.loggedPart("still has no resolution.by"), 2)
		eq(t, "no switch-off text", c.loggedPart(ResolutionWrongText), 0)
	})
	t.Run("another value switches off", func(t *testing.T) {
		c, cur := setup(t)
		eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		c.kube.mu.Lock()
		st := c.kube.incidents[ns+"/i-1"]["status"].(map[string]any)
		st["state"] = "Closed"
		st["resolution"] = map[string]any{"by": "user", "at": "2026-12-22T12:01:00+00:00"}
		c.kube.mu.Unlock()
		*cur = t0.Add(time.Minute)
		c.again()
		eq(t, "off", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		if !c.w.closeOff {
			t.Error("a wrong value did not switch closing off")
		}
		eq(t, "the error", c.loggedPart(ResolutionWrongText), 1)
	})
}

// A held incident (spec.closed true, state still Open, our annotation set) is not a leftover and not a
// candidate: no patch from us while it is held.
// MUTATION: treating it as a leftover removes the annotation and fails the patch count.
func TestRecoveredAHeldIncidentIsNotALeftover(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", func(o map[string]any) {
		o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
		specOf(o)["closed"] = true
	})
	for i := 0; i < 4; i++ {
		c.again()
		eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	}
	eq(t, "no patch from us", closedCount(c, "i-1"), 0)
	eq(t, "the annotation stays", annotations(c.kube.get(ns, "i-1"))[AnnotationClosedReason], ClosedAlertRecovered)
}

// After an unclear answer: closed counts at once, open counts as "never landed" only two minutes
// after the close was sent, and a patch that lands in between is the first close.
func TestRecoveredUnclearWaitsBeforeItCallsTheCloseLost(t *testing.T) {
	lost := &net.OpError{Op: "read", Err: syscall.ECONNRESET}
	setup := func(t *testing.T) (*writerCase, *time.Time) {
		c, _ := recoveredCase(t)
		cur := t0
		c.w.now = func() time.Time { return cur }
		c.kube.failPatch = lost
		c.seedOpen("i-1", nil)
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		c.kube.failPatch = nil
		return c, &cur
	}
	t.Run("open at once: no other close", func(t *testing.T) {
		c, cur := setup(t)
		c.seedOpen("i-2", nil)
		*cur = t0.Add(30 * time.Second)
		c.again()
		eq(t, "waits", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		eq(t, "i-2 untouched", closedCount(c, "i-2"), 0)
		eq(t, "i-1 untouched", closedCount(c, "i-1"), 1) // the one attempt
	})
	t.Run("the patch lands afterwards: it is the first close", func(t *testing.T) {
		c, cur := setup(t)
		*cur = t0.Add(30 * time.Second)
		c.again()
		eq(t, "waits", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		// the request reaches the apiserver late
		if err := c.kube.Patch(context.Background(), ns, "i-1", map[string]any{"metadata": map[string]any{"annotations": map[string]any{AnnotationClosedReason: ClosedAlertRecovered}}, "spec": map[string]any{"closed": true}}); err != nil {
			t.Fatal(err)
		}
		*cur = t0.Add(time.Minute)
		c.seedOpen("i-2", nil)
		c.again()
		eq(t, "read back right, the second closes", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	})
	t.Run("open after two minutes: the place is free", func(t *testing.T) {
		c, cur := setup(t)
		*cur = t0.Add(2*time.Minute + time.Second)
		c.again()
		eq(t, "the next close is the first again", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		if c.w.closeOff {
			t.Error("closing was switched off")
		}
	})
}

// A restart between the write of the close and the read-back: a closed incident that carries
// alert-recovered and has no resolution yet is adopted as the first close, and nothing more closes
// until it shows one.
func TestRecoveredAdoptsAnIncidentNotReadBackYet(t *testing.T) {
	c, _ := recoveredCase(t)
	c.kube.noController = true
	c.seedOpen("held", func(o map[string]any) {
		o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
		specOf(o)["closed"] = true
	})
	c.seedOpen("i-2", nil)
	eq(t, "no second close", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	eq(t, "i-2 untouched", closedCount(c, "i-2"), 0)
	c.kube.mu.Lock()
	st := c.kube.incidents[ns+"/held"]["status"].(map[string]any)
	st["state"] = "Closed"
	st["resolution"] = map[string]any{"by": ClosedAlertRecovered, "at": "2026-12-22T11:59:00+00:00"}
	c.kube.mu.Unlock()
	c.again()
	eq(t, "verified, the second closes", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
}

// Two alerts read the first incident at the same time: one is slow and has read "no resolution", the
// other has verified. The slow one must not undo it. Run with -race.
// MUTATION: acting without the check that firstClose is still prior fails this.
func TestRecoveredTwoReadersOfTheFirstIncidentUnderRace(t *testing.T) {
	c, _ := recoveredCase(t)
	c.kube.noController = true
	c.seedOpen("i-1", nil)
	eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	// the slow reader sees the incident with another value in its resolution, the fast one the right one
	gate, release := make(chan struct{}), make(chan struct{})
	slow := &gateKube{Kube: c.kube, entered: gate, release: release}
	c.kube.mu.Lock()
	st := c.kube.incidents[ns+"/i-1"]["status"].(map[string]any)
	st["state"] = "Closed"
	st["resolution"] = map[string]any{"by": "user", "at": "2026-12-22T12:01:00+00:00"} // what the slow reader will see
	c.kube.mu.Unlock()
	c.w.kube = slow
	done := make(chan struct{})
	go func() { defer close(done); c.w.mayCloseMore(context.Background()) }()
	<-gate // the slow reader holds the "user" object
	// the fast one: the right resolution, read directly
	c.kube.mu.Lock()
	c.kube.incidents[ns+"/i-1"]["status"].(map[string]any)["resolution"] = map[string]any{"by": ClosedAlertRecovered, "at": "2026-12-22T12:01:00+00:00"}
	c.kube.mu.Unlock()
	c.w.kube = c.kube
	ok, _ := c.w.mayCloseMore(context.Background())
	if !ok {
		t.Fatal("the fast reader did not verify")
	}
	close(release)
	<-done
	if c.w.closeOff || !c.w.closeVerified {
		t.Errorf("the slow reader undid it: off %v, verified %v", c.w.closeOff, c.w.closeVerified)
	}
}

type gateKube struct {
	Kube
	entered chan struct{}
	release chan struct{}
}

func (g *gateKube) Get(ctx context.Context, ns, name string) (map[string]any, error) {
	obj, err := g.Kube.Get(ctx, ns, name)
	close(g.entered)
	<-g.release
	return obj, err
}

// Two alerts and an unclear first close that has landed: both read prior.unclear while one clears it.
// Run with -race.
func TestRecoveredUnclearFlagHasNoRace(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	c.kube.lostAnswer = &net.OpError{Op: "read", Err: syscall.ECONNRESET}
	c.w.CloseRecovered(context.Background(), recoveredOf())
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.w.mayCloseMore(context.Background()) }()
	}
	wg.Wait()
	if c.w.closeOff {
		t.Error("closing was switched off")
	}
}

// A final refusal holds until the incident changes or a day has passed, and the log line says so.
func TestRecoveredARefusalExpiresAfterADay(t *testing.T) {
	c, _ := recoveredCase(t)
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.seedOpen("i-1", nil)
	c.kube.failPatch = apierrors.NewForbidden(forbiddenGR, "i-1", errors.New("admission policy"))
	c.w.CloseRecovered(context.Background(), recoveredOf())
	for _, d := range []time.Duration{time.Hour, 23 * time.Hour} {
		cur = t0.Add(d)
		c.again()
		c.w.CloseRecovered(context.Background(), recoveredOf())
	}
	eq(t, "one attempt in the first day", closedCount(c, "i-1"), 1)
	eq(t, "the words", c.loggedPart("tried again when the incident changes, or after 24 hours; if a setting was corrected, restart alert-provider to try at once"), 1)
	cur = t0.Add(24*time.Hour + time.Minute)
	c.again()
	c.w.CloseRecovered(context.Background(), recoveredOf())
	eq(t, "tried again after the day", closedCount(c, "i-1"), 2)
}

// The refusals of incidents that are not in the alert's list any more are dropped.
func TestRecoveredRefusalsArePruned(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	c.kube.failPatch = apierrors.NewForbidden(forbiddenGR, "i-1", errors.New("admission policy"))
	c.w.CloseRecovered(context.Background(), recoveredOf())
	eq(t, "remembered", len(c.w.refused), 1)
	c.kube.mu.Lock()
	delete(c.kube.incidents, ns+"/i-1")
	c.kube.order = nil
	c.kube.mu.Unlock()
	c.again()
	c.w.CloseRecovered(context.Background(), recoveredOf())
	eq(t, "dropped", len(c.w.refused), 0)
}

// Closed without a resolution is not adopted: incident-provider writes the state Closed and the
// resolution in one status write, so waiting for one would never end; the next close is the first.
// MUTATION: adopting it leaves the next close waiting for ever.
func TestRecoveredDoesNotAdoptAClosedIncidentWithoutResolution(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("old", func(o map[string]any) {
		o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
		specOf(o)["closed"] = true
		statusOf(o)["state"] = "Closed"
	})
	c.seedOpen("i-2", nil)
	eq(t, "the next close is the first again", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	eq(t, "i-2 closed", statusOf(c.kube.get(ns, "i-2"))["state"], "Closed")
}
