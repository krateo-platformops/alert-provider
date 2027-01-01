package incident

import (
	"context"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

// fireWith fires a Critical alert with its own read of the records.
func (c *writerCase) fireWith(records Records) {
	c.w.Fire(context.Background(), Alert{Namespace: ns, Severity: "Critical", Alert: compare.Alert{
		Name: alertName, DisplayName: "CompositionDefinition not ready", Where: "Body LIKE '%x%'", Threshold: "1"}}, records)
}

var cartRows = []compare.Row{{Record: "service cart in namespace mobile: POST /order Error", Count: 4}}

// A new incident opens at once while HyperDX's rate limit holds the read of its records; their workloads are added when the
// read is answered.
// MUTATION: reading the records without AtOnce before the opening fails this.
func TestAnIncidentOpensBeforeItsRecordsAreRead(t *testing.T) {
	c := newCase(t)
	c.w.spawn = func(f func()) { f() }
	waited := 0
	c.fireWith(func(ctx context.Context, _ string, _ int) ([]compare.Row, error) {
		if IsAtOnce(ctx) {
			return nil, ErrNoTurn
		}
		waited++
		eq(t, "incidents while the read waits", c.kube.count(), 1)
		return cartRows, nil
	})
	eq(t, "reads that wait", waited, 1)
	inc := c.kube.only(ns)
	eq(t, "workloads", annotation(inc, compare.AnnotationWorkloads), "mobile/cart")
	eq(t, "state", st(inc)["state"], "Open")
	eq(t, "rca calls", len(c.rca), 1)
}

// Without the records in the end, the incident stands and the log says what it lacks.
func TestAnIncidentStandsWithoutItsRecords(t *testing.T) {
	c := newCase(t)
	c.w.spawn = func(f func()) { f() }
	c.fireWith(func(context.Context, string, int) ([]compare.Row, error) { return nil, ErrNoTurn })
	eq(t, "state", st(c.kube.only(ns))["state"], "Open")
	eq(t, "said", c.loggedPart("opened without its records' workloads, and they are not added (the alert's records are unreadable (HyperDX's rate limit left no room for the question))"), 1)
}

// A firing the rate limit keeps from being compared opens an incident that names the newest one it was not compared with. One:
// the firings after it wait for a verdict, and an answered comparison starts over.
// MUTATION: dropping openUnjudged fails the first check, dropping its memory the second, keeping it for good the last.
func TestAFiringTheLimitKeepsFromBeingComparedOpensOneIncident(t *testing.T) {
	c := newCase(t)
	c.w.spawn = func(f func()) { f() }
	at := time.Now()
	c.w.now = func() time.Time { return at }
	old := alertName + "-x"
	c.analyzed(old, "", "")
	refused := func(context.Context, string, int) ([]compare.Row, error) { return nil, ErrNoTurn }

	c.fireWith(refused)
	eq(t, "incidents after the first refusal", c.kube.count(), 2)
	related := 0
	for _, i := range c.kube.incidents {
		if annotation(i, AnnotationRelatedTo) == old {
			related++
		}
	}
	eq(t, "related to the one it was not compared with", related, 1)

	at = at.Add(time.Minute)
	c.fireWith(refused)
	eq(t, "incidents while the limit lasts", c.kube.count(), 2)
	eq(t, "compared", len(c.compared), 0)

	at = at.Add(time.Minute)
	c.match = old
	c.fireWith(func(context.Context, string, int) ([]compare.Row, error) { return c.records, nil })
	eq(t, "covered after an answer", c.took(old), 1)

	at = at.Add(time.Minute)
	c.fireWith(refused)
	eq(t, "incidents after a new refusal", c.kube.count(), 3)

	// Once a person closed that one, it holds nothing back any more.
	c.kube.mu.Lock()
	last := c.kube.incidents[ns+"/"+IncidentName(alertName, at)]
	if last != nil {
		st(last)["state"] = "Closed"
	}
	c.kube.mu.Unlock()
	if last == nil {
		t.Fatal("the new refusal opened no incident")
	}
	at = at.Add(time.Minute)
	c.fireWith(refused)
	eq(t, "incidents after it was closed", c.kube.count(), 4)
}

// Any other unreadable read still opens nothing: the next pass asks again.
func TestOnlyTheLimitOpensWithoutAComparison(t *testing.T) {
	c := newCase(t)
	c.analyzed(alertName+"-x", "", "")
	c.fireWith(func(context.Context, string, int) ([]compare.Row, error) { return nil, context.DeadlineExceeded })
	eq(t, "incidents", c.kube.count(), 1)
}
