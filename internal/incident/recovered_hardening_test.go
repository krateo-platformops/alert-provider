package incident

import (
	"context"
	"errors"
	"net"
	"strings"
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
		c.seedOpen("i-1", nil)
		c.kube.failPatch = lost
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		c.kube.failPatch = nil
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
