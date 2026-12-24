package incident

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

// The incidents of a metric Alert's groups close by recovery only when the Alert records its series
// (Recovered.Series) and proves each has data again (Recovered.Evidence). Every reason that blocks
// has a row that closes without it: the rows are the same case with one thing changed.

// seedGroup seeds an Open incident with no analysis of one group of the alert, created at created
// (RFC 3339).
func (c *writerCase) seedGroup(name, hash, created string) {
	c.seedOpen(name, func(o map[string]any) {
		m := o["metadata"].(map[string]any)
		m["labels"].(map[string]any)[LabelGroup] = hash
		m["creationTimestamp"] = created
	})
}

// seriesRecovered is the hand-over of a metric Alert whose series were recorded 3 hours ago, OK for
// 61 minutes, with the sentence of why.
func seriesRecovered() Recovered {
	r := recoveredOf()
	r.Series = &Series{TrackedSince: t0.Add(-3 * time.Hour), Recorded: map[string]bool{"h1": true, "h2": true}}
	r.Because = "The alert read OK from 2026-12-22T10:59:00Z; every 5m0s piece of the last 60 minutes held data, for each of the 2 series that breached."
	return r
}

const openedAfterTracking = "2026-12-22T09:00:00Z"

func TestTheIncidentsOfTheGroupsCloseTogetherWithTheSentenceOfWhy(t *testing.T) {
	c, _ := recoveredCase(t)
	// A process reads back its first close before it closes another (one close, then the history is
	// checked): that is the writer's existing rule, not this feature's. Here the history is verified.
	c.w.closeVerified = true
	c.seedGroup("g-1", "h1", openedAfterTracking)
	c.seedGroup("g-2", "h2", openedAfterTracking)
	eq(t, "closed", c.w.CloseRecovered(context.Background(), seriesRecovered()), 2)
	for _, n := range []string{"g-1", "g-2"} {
		patches := c.kube.objectPatches(n)
		eq(t, n+" one patch", len(patches), 1)
		if len(patches) != 1 {
			continue
		}
		ann := patches[0]["metadata"].(map[string]any)["annotations"].(map[string]any)
		// the sentence is in the same patch as the reason: one write, never one without the other
		eq(t, n+" reason", ann[AnnotationClosedReason], ClosedAlertRecovered)
		eq(t, n+" because", ann[AnnotationClosedBecause], seriesRecovered().Because)
		eq(t, n+" spec", patches[0]["spec"], map[string]any{"closed": true})
	}
}

// The first close of a process is read back before another is closed (the writer's rule since
// 0.2.107): with a fresh writer one of the two group incidents closes, and the other in the next pass.
func TestTheFirstCloseOfAProcessIsOneEvenForGroupIncidents(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedGroup("g-1", "h1", openedAfterTracking)
	c.seedGroup("g-2", "h2", openedAfterTracking)
	eq(t, "first pass", c.w.CloseRecovered(context.Background(), seriesRecovered()), 1)
	c.again()
	eq(t, "next pass", c.w.CloseRecovered(context.Background(), seriesRecovered()), 1)
	eq(t, "both closed", closedCount(c, "g-1")+closedCount(c, "g-2"), 2)
}

// Without a sentence nothing is written for it.
func TestNoSentenceOfWhyWhenThereIsNone(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	ann := c.kube.objectPatches("i-1")[0]["metadata"].(map[string]any)["annotations"].(map[string]any)
	if _, has := ann[AnnotationClosedBecause]; has {
		t.Errorf("a close without a sentence wrote one: %v", ann)
	}
}

// Each reason that blocks, with the one change that lifts it.
// MUTATION: dropping the Series.blocks check, the Evidence error or the Series test in recoverable
// fails the row of that reason.
func TestEveryReasonThatBlocksTheGroupsFromClosing(t *testing.T) {
	for _, row := range []struct {
		name   string
		mod    func(r *Recovered)
		create string // the creationTimestamp of both incidents
		closes int
		said   string // what the log says, "" for nothing
	}{
		{name: "control: recorded, proven, opened after the record began", closes: 2},
		{name: "an old CRD (the record cannot be kept)", closes: 0,
			mod:  func(r *Recovered) { r.Series = &Series{Unproven: "the Alert's status keeps no record of its series"} },
			said: "keeps no record of its series"},
		{name: "the list is full (more series breached than it holds)", closes: 0,
			mod:  func(r *Recovered) { r.Series = &Series{Unproven: "more series breached than the 50 the record holds"} },
			said: "more series breached than the 50"},
		{name: "an incident older than the record", closes: 0, create: "2026-12-22T08:00:00Z",
			mod: func(r *Recovered) {
				r.Series = &Series{TrackedSince: t0.Add(-1 * time.Hour), Recorded: map[string]bool{"h1": true, "h2": true}}
			},
			said: "opened before the series of its alert were recorded"},
		{name: "an incident whose series is not in the record (status write lost)", closes: 0,
			mod:  func(r *Recovered) { r.Series.Recorded = map[string]bool{"h1": true} },
			said: "its series is not in the alert's record"},
		{name: "an empty record with open incidents", closes: 0,
			mod:  func(r *Recovered) { r.Series.Recorded = map[string]bool{} },
			said: "its series is not in the alert's record"},
		{name: "a series that vanished (no data for it)", closes: 0,
			mod: func(r *Recovered) {
				r.Evidence = func(context.Context) error { return errors.New("series 2 of 2 has no points") }
			},
			said: "there is no evidence that data arrived (series 2 of 2 has no points)"},
		{name: "a series with data that breached again", closes: 0,
			mod: func(r *Recovered) {
				r.Evidence = func(context.Context) error {
					return errors.New("series 1 of 2 has no complete 5m0s piece with points since it last breached")
				}
			},
			said: "since it last breached"},
		{name: "no record for the alert at all: the group incident stays with a person", closes: 0,
			mod: func(r *Recovered) { r.Series = nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.w.closeVerified = true // the first-close rule is not what these rows test
			created := row.create
			if created == "" {
				created = openedAfterTracking
			}
			c.seedGroup("g-1", "h1", created)
			c.seedGroup("g-2", "h2", created)
			r := seriesRecovered()
			if row.mod != nil {
				row.mod(&r)
			}
			eq(t, "closed", c.w.CloseRecovered(context.Background(), r), row.closes)
			eq(t, "patches", closedCount(c, "g-1")+closedCount(c, "g-2"), row.closes)
			if row.said != "" && !strings.Contains(strings.Join(c.log.lines, "\n"), row.said) {
				t.Errorf("the log does not say why (%q): %v", row.said, c.log.lines)
			}
		})
	}
}

// Two incidents of one Alert, and only one of its series has recovered: neither closes. The proof
// is the Alert's, over every series it recorded, so the one that recovered cannot be closed alone.
// MUTATION: judging each incident by its own group (or ignoring the other series) closes g-1.
func TestWhenOnlyOneOfTwoSeriesRecoveredNeitherIncidentCloses(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedGroup("g-1", "h1", openedAfterTracking) // its series reports again
	c.seedGroup("g-2", "h2", openedAfterTracking) // its series is silent
	r := seriesRecovered()
	asked := 0
	r.Evidence = func(context.Context) error {
		asked++
		return errors.New("series 2 of 2 has no points")
	}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
	eq(t, "asked once for the Alert, not once per incident", asked, 1)
	eq(t, "patches g-1", closedCount(c, "g-1"), 0)
	eq(t, "patches g-2", closedCount(c, "g-2"), 0)
	eq(t, "g-1 state", statusOf(c.kube.get(ns, "g-1"))["state"], "Open")
	eq(t, "g-2 state", statusOf(c.kube.get(ns, "g-2"))["state"], "Open")
}

// The marker and the severity rules still apply to a group's incident: Critical never closes.
func TestAGroupIncidentOfACriticalAlertStaysOpen(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedGroup("g-1", "h1", openedAfterTracking)
	r := seriesRecovered()
	r.Severity = "Critical"
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
}

// The record can be dropped once nothing is open: the pass says so when it lists no open incident.
func TestNoOpenIsSaidOnlyWhenNothingIsOpen(t *testing.T) {
	c, _ := recoveredCase(t)
	said := 0
	r := seriesRecovered()
	r.NoOpen = func() { said++ }
	c.w.CloseRecovered(context.Background(), r)
	eq(t, "said with no incident at all", said, 1)

	c, _ = recoveredCase(t)
	said = 0
	r.NoOpen = func() { said++ }
	c.seedGroup("g-1", "h1", openedAfterTracking)
	c.w.CloseRecovered(context.Background(), r)
	eq(t, "said with one open", said, 0)

	c, _ = recoveredCase(t)
	said = 0
	r.NoOpen = func() { said++ }
	c.seedGroup("g-1", "h1", openedAfterTracking)
	c.kube.writeStatus(ns, "g-1", map[string]any{"state": "Closed"})
	c.w.CloseRecovered(context.Background(), r)
	eq(t, "said with only a closed one", said, 1)
}

// An incident of a group that carries the group label is still left alone when it HAS an analysis:
// only an incident with nothing to run closes by itself.
func TestAGroupIncidentWithAnAnalysisIsStillAPersons(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedGroup("g-1", "h1", openedAfterTracking)
	c.kube.writeStatus(ns, "g-1", map[string]any{"rootCause": map[string]any{"statement": "a full volume"}})
	eq(t, "closed", c.w.CloseRecovered(context.Background(), seriesRecovered()), 0)
}

// A group value never carries a control character or a backtick into the prompt or the annotation.
func TestAGroupValueIsPlainText(t *testing.T) {
	g := map[string]string{"k8s.namespace.name": "a`b", "k8s.persistentvolumeclaim.name": "x\ny\x1b[2Jz\tw"}
	got := GroupText(g, volumeKeys)
	eq(t, "text", got, "k8s.namespace.name=a'b, k8s.persistentvolumeclaim.name=x y [2Jz w")
	// the identity of the group is not changed by the cleaning
	eq(t, "key unchanged", GroupKey(g), GroupKey(map[string]string{"k8s.namespace.name": "a`b", "k8s.persistentvolumeclaim.name": "x\ny\x1b[2Jz\tw"}))
}

// An ungrouped Alert's incident prompt has its value when a pass has read it.
func TestAnUngroupedAggregatedPromptCarriesTheValue(t *testing.T) {
	c := newCaseNoAgent(t)
	a := Alert{Namespace: ns, Severity: "High", Alert: compare.Alert{Name: alertName, Interval: "5m", Threshold: "90", ThresholdType: "above"},
		Aggregated: &Aggregated{Metric: "volume-used-percent", Aggregation: "min", Windows: 1,
			Groups: []FiringGroup{{Value: "93.5", Since: "2026-12-23T10:00:00Z"}}}}
	c.fireAgg(a)
	prompt := c.kube.only(ns)["spec"].(map[string]any)["prompt"].(string)
	if !strings.Contains(prompt, "Its value is 93.5.") {
		t.Errorf("the prompt lacks the value:\n%s", prompt)
	}
	// and without a value read, as before
	c = newCaseNoAgent(t)
	a.Aggregated.Groups = nil
	c.fireAgg(a)
	prompt = c.kube.only(ns)["spec"].(map[string]any)["prompt"].(string)
	if strings.Contains(prompt, "Its value is") {
		t.Errorf("the prompt invents a value:\n%s", prompt)
	}
}

// All or none: one group incident the record cannot vouch for holds back the others of the Alert,
// whichever reason it is blocked by, and the ones that are not blocked close once it is gone.
// MUTATION: judging each incident alone closes g-2 while g-1 stays.
func TestOneBlockedGroupIncidentHoldsBackTheOthers(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedGroup("g-1", "h1", "2026-12-22T08:00:00Z") // older than the record
	c.seedGroup("g-2", "h2", openedAfterTracking)
	r := seriesRecovered()
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
	eq(t, "g-2 patches", closedCount(c, "g-2"), 0)
	// the same with the unrecorded group
	c, _ = recoveredCase(t)
	c.seedGroup("g-1", "h1", openedAfterTracking)
	c.seedGroup("g-2", "h2", openedAfterTracking)
	r.Series.Recorded = map[string]bool{"h2": true}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
	eq(t, "g-2 patches", closedCount(c, "g-2"), 0)
}

// An ungrouped Alert's one incident carries GroupAll, which its record holds as the empty group.
func TestAnUngroupedAlertsIncidentClosesOnItsOwnRecord(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedGroup("g-1", GroupAll, openedAfterTracking)
	r := seriesRecovered()
	r.Series.Recorded = map[string]bool{GroupKey(nil): true}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 1)
}

// A firing that comes in while the list is being read opens an incident the list does not show: the
// record of its series must stay, so "nothing open" is not said.
// MUTATION: calling NoOpen without the count of firings drops the record under the new incident.
func TestNoOpenIsNotSaidWhenAFiringCameInDuringTheList(t *testing.T) {
	c, _ := recoveredCase(t)
	said := 0
	r := seriesRecovered()
	r.NoOpen = func() { said++ }
	c.w.kube = &afterList{Kube: c.kube, after: func() {
		c.w.mu.Lock()
		c.w.fired[ns+"/"+alertName]++ // what the start of a firing does
		c.w.mu.Unlock()
	}}
	c.w.CloseRecovered(context.Background(), r)
	eq(t, "said", said, 0)
	// control: with no firing meanwhile it is said
	c, _ = recoveredCase(t)
	said = 0
	r.NoOpen = func() { said++ }
	c.w.CloseRecovered(context.Background(), r)
	eq(t, "said", said, 1)
}
