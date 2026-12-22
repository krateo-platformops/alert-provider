package incident

import (
	"context"
	"strings"
	"sync"
	"testing"
)

// The first incident closed as recovered is read back before another is, and its place is taken
// before the patch: alerts that recover at the same moment must not each close "the first".

// seedOpenFor is seedOpen for the incident of another alert.
func (c *writerCase) seedOpenFor(alert, name string) {
	c.kube.put(ns, name, alert, seed{state: "Open"})
	c.kube.mu.Lock()
	defer c.kube.mu.Unlock()
	st := c.kube.incidents[ns+"/"+name]["status"].(map[string]any)
	st["severity"] = "Low"
	c.kube.incidents[ns+"/"+name]["metadata"].(map[string]any)["labels"].(map[string]any)[LabelSeverity] = "Low"
	st["conditions"] = []any{map[string]any{"type": ConditionAnalysisUnavailable, "status": "True", "reason": ReasonNoAgent}}
}

// Two alerts recover at once, the evidence of the first is held back, the second asks meanwhile and
// is released after: exactly ONE patch, whichever way they interleave. Run with -race.
// MUTATION: setting the first place only after the patch lets both through.
func TestRecoveredTwoAlertsAtOnceCloseOnlyOneFirst(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("a-1", nil)
	c.seedOpenFor("other", "b-1")
	entered, release := make(chan struct{}), make(chan struct{})
	a := recoveredOf()
	a.Evidence = func(context.Context) error {
		close(entered)
		<-release
		return nil
	}
	b := recoveredOf()
	b.Name = "other"
	var wg sync.WaitGroup
	var closedA, closedB int
	wg.Add(1)
	go func() { defer wg.Done(); closedA = c.w.CloseRecovered(context.Background(), a) }()
	<-entered // A holds the first place and waits for its evidence
	closedB = c.w.CloseRecovered(context.Background(), b)
	eq(t, "B finds the place taken and closes nothing", closedB, 0)
	close(release)
	wg.Wait()
	eq(t, "A closes", closedA, 1)
	eq(t, "patches in all", closedCount(c, "a-1")+closedCount(c, "b-1"), 1)

	// Many at once, nothing held back: still one.
	c2, _ := recoveredCase(t)
	c2.kube.noController = true // no resolution is written yet: nothing may follow the first
	var rs []Recovered
	for _, n := range []string{"x1", "x2", "x3", "x4"} {
		c2.seedOpenFor(n, n+"-i")
		r := recoveredOf()
		r.Name = n
		rs = append(rs, r)
	}
	var total int
	var mu sync.Mutex
	for _, r := range rs {
		wg.Add(1)
		go func(r Recovered) {
			defer wg.Done()
			n := c2.w.CloseRecovered(context.Background(), r)
			mu.Lock()
			total += n
			mu.Unlock()
		}(r)
	}
	wg.Wait()
	eq(t, "closed at once", total, 1)
}

// A close that is refused or a pass without evidence gives the place back.
func TestRecoveredGivesTheFirstPlaceBackWithoutAClose(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	r := recoveredOf()
	r.Evidence = func(context.Context) error { return context.DeadlineExceeded }
	eq(t, "no evidence", c.w.CloseRecovered(context.Background(), r), 0)
	c.w.quiet = map[string]quietMark{}
	eq(t, "the place was given back", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
}

// The first incident is deleted before it is read back: that decides nothing, the next close is the
// first again and is read back too. Another read error waits, and says so once.
// MUTATION: treating the gone incident as an error leaves closing waiting for good.
func TestRecoveredFirstIncidentDeleted(t *testing.T) {
	c, _ := recoveredCase(t)
	c.kube.noController = true
	c.seedOpen("i-1", nil)
	eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	c.kube.mu.Lock()
	delete(c.kube.incidents, ns+"/i-1")
	for i, k := range c.kube.order {
		if k == ns+"/i-1" {
			c.kube.order = append(c.kube.order[:i], c.kube.order[i+1:]...)
			break
		}
	}
	c.kube.mu.Unlock()
	c.seedOpen("i-2", nil)
	c.seedOpen("i-3", nil)
	c.w.quiet = map[string]quietMark{}
	eq(t, "the next one is the first again", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	c.w.mu.Lock()
	fc := c.w.firstClose
	c.w.mu.Unlock()
	if fc == nil || fc.name == "i-1" {
		t.Fatalf("the new first is %+v", fc)
	}
	said := 0
	for _, l := range c.log.lines {
		if strings.Contains(l, "is gone before it was read back") {
			said++
		}
	}
	eq(t, "said once", said, 1)
	// it is read back too: nothing more closes until its resolution is there
	c.w.quiet = map[string]quietMark{}
	eq(t, "waits for the new first", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
}

// A firing that comes in while the evidence is asked for closes nothing in this pass.
func TestRecoveredFiringDuringTheEvidenceClosesNothing(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	r := recoveredOf()
	r.Evidence = func(context.Context) error {
		c.w.mu.Lock()
		c.w.fired[ns+"/"+alertName]++
		c.w.mu.Unlock()
		return nil
	}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
	eq(t, "still open", statusOf(c.kube.get(ns, "i-1"))["state"], "Open")
	c.w.quiet = map[string]quietMark{}
	eq(t, "the next pass closes it", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
}
