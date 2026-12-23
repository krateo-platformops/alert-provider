package incident

import (
	"context"
	"testing"
	"time"
)

// The two cases of the chain test with the real programs: the protection must not stop looking
// after one right history, and alerts that recover together must not wait for the quiet mark.

func rec(name string) Recovered {
	r := recoveredOf()
	r.Name = name
	return r
}

// writeResolution is what incident-provider writes when it handles a close.
func (c *writerCase) writeResolution(name, by string) {
	c.kube.mu.Lock()
	defer c.kube.mu.Unlock()
	st := c.kube.incidents[ns+"/"+name]["status"].(map[string]any)
	st["state"] = "Closed"
	st["resolution"] = map[string]any{"by": by, "at": "2026-12-22T12:01:00+00:00"}
}

func (c *writerCase) errorLines() int {
	c.log.mu.Lock()
	defer c.log.mu.Unlock()
	n := 0
	for _, l := range c.log.errors {
		if l == ResolutionWrongText {
			n++
		}
	}
	return n
}

func stateOf(c *writerCase, name string) any { return statusOf(c.kube.get(ns, name))["state"] }

// An earlier incident carries the right history, so closing starts verified. incident-provider no
// longer lists this writer (the setting is gone after a restart) and records "user". Exactly ONE
// close lands wrong, nothing more closes for any alert, and the error line is at the error level.
// MUTATION: a history that verifies for good and no read-back of later closes fails both rows.
func TestRecoveredRightHistoryThenWritersMissingStopsAfterOne(t *testing.T) {
	setup := func(t *testing.T) (*writerCase, *time.Time) {
		c, _ := recoveredCase(t)
		cur := t0
		c.w.now = func() time.Time { return cur }
		c.seedOpen("old", func(o map[string]any) {
			o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
			statusOf(o)["state"] = "Closed"
			statusOf(o)["resolution"] = map[string]any{"by": ClosedAlertRecovered, "at": "2026-12-22T09:00:00+00:00"}
		})
		c.seedOpen("i-1", nil) // of the alert that holds the history
		c.seedOpenFor("b", "b-i")
		c.seedOpenFor("c", "c-i")
		return c, &cur
	}
	closedCount := func(c *writerCase) int {
		n := 0
		for _, i := range []string{"i-1", "b-i", "c-i"} {
			if stateOf(c, i) == "Closed" {
				n++
			}
		}
		return n
	}
	t.Run("the resolution is recorded at once", func(t *testing.T) {
		c, cur := setup(t)
		c.kube.recordsReason = false
		for _, n := range []string{alertName, "b", "c", alertName, "b", "c"} {
			c.w.CloseRecovered(context.Background(), rec(n))
			*cur = cur.Add(time.Minute)
		}
		eq(t, "closed in all", closedCount(c), 1)
		eq(t, "the error line, once, at the error level", c.errorLines(), 1)
		if !c.w.closeOff {
			t.Error("closing is not off")
		}
	})
	t.Run("the resolution comes after the other alerts were asked", func(t *testing.T) {
		c, cur := setup(t)
		c.kube.recordsReason = false
		c.kube.noController = true // the close is made, the resolution comes a moment later
		eq(t, "the first alert closes", c.w.CloseRecovered(context.Background(), rec(alertName)), 1)
		c.writeResolution("i-1", "user")
		*cur = cur.Add(time.Minute)
		for _, n := range []string{"b", "c", "b", "c"} {
			eq(t, "nothing more closes", c.w.CloseRecovered(context.Background(), rec(n)), 0)
			*cur = cur.Add(time.Minute)
		}
		eq(t, "closed in all", closedCount(c), 1)
		eq(t, "the error line, once, at the error level", c.errorLines(), 1)
	})
}

// Alerts that recover together, with no history: the first closes at once and the others in the
// pass after its resolution is written, not after the ten minutes of the quiet mark.
// MUTATION: marking an alert quiet for recoveredRecheck when the first place held it back fails this.
func TestRecoveredSeveralAtOnceAreClosedWithinTwoPasses(t *testing.T) {
	c, _ := recoveredCase(t)
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.kube.noController = true
	names := []string{"a", "b", "c"}
	for _, n := range names {
		c.seedOpenFor(n, n+"-i")
	}
	pass := func() (n int) {
		for _, a := range names {
			n += c.w.CloseRecovered(context.Background(), rec(a))
		}
		cur = cur.Add(time.Minute)
		return n
	}
	eq(t, "pass 1: the first only", pass(), 1)
	c.writeResolution("a-i", ClosedAlertRecovered)
	got := pass() // pass 2
	got += pass() // pass 3
	eq(t, "the other two within the next two passes", got, 2)
	for _, n := range names {
		eq(t, n+" closed (one patch)", len(c.kube.objectPatches(n+"-i")), 1)
	}
}

// A wrong first close is read in the pass after it, not after the ten minutes of the quiet marks:
// the alerts that were held back in the pass of the first close ask again a minute later.
// MUTATION: reading the first close back only inside a pass that is not quiet fails this.
func TestRecoveredWrongFirstCloseIsSeenInTheNextPass(t *testing.T) {
	c, _ := recoveredCase(t)
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.kube.noController = true // the resolution is written a moment after the close
	for _, n := range []string{"a", "b", "c"} {
		c.seedOpenFor(n, n+"-i")
	}
	for _, n := range []string{"a", "b", "c"} {
		c.w.CloseRecovered(context.Background(), rec(n))
	}
	c.writeResolution("a-i", "user")
	eq(t, "no error line yet", c.errorLines(), 0)
	cur = cur.Add(time.Minute)
	c.w.CloseRecovered(context.Background(), rec("b"))
	eq(t, "the error line, once, a minute later", c.errorLines(), 1)
	if !c.w.closeOff {
		t.Error("closing is not off")
	}
}
