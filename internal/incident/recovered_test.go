package incident

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// An incident with no analysis closes by itself once its alert has been back to normal for
// Config.RecoveredAfter. Each rule has a case that closes and the one change that keeps it open.

var t0 = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// fakeResolution is the Incident CRD's status.resolution.by enum, as the reader reports it.
type fakeResolution struct {
	values []string
	err    error
	reads  int
}

func (f *fakeResolution) ResolutionBy(context.Context) ([]string, error) {
	f.reads++
	return f.values, f.err
}

var knowsAll = []string{"verify", "user", "alert-gone", "analysis-failed", ClosedAlertRecovered}

// recoveredCase is a writer with no agent, a CRD that admits the value, and an hour to wait.
func recoveredCase(t *testing.T) (*writerCase, *fakeResolution) {
	c := newCaseNoAgent(t)
	c.w.cfg.RecoveredAfter = time.Hour
	c.w.now = func() time.Time { return t0 }
	res := &fakeResolution{values: knowsAll}
	c.w.WithResolutionReader(res)
	c.kube.recordsReason = true
	return c, res
}

// recoveredOf is the hand-over of an Alert that has been OK for 61 minutes, severity Low.
func recoveredOf() Recovered {
	return Recovered{Namespace: ns, Name: alertName, Since: t0.Add(-61 * time.Minute), At: t0, Severity: "Low",
		Evidence: func(context.Context) error { return nil }}
}

// seedOpen seeds an Open incident with no analysis (what a start with no agent opens), severity
// Low, then lets mod change it.
func (c *writerCase) seedOpen(name string, mod func(obj map[string]any)) {
	c.kube.put(ns, name, alertName, seed{state: "Open"})
	c.kube.mu.Lock()
	defer c.kube.mu.Unlock()
	obj := c.kube.incidents[ns+"/"+name]
	st := obj["status"].(map[string]any)
	st["severity"] = "Low"
	obj["metadata"].(map[string]any)["labels"].(map[string]any)[LabelSeverity] = "Low"
	st["conditions"] = []any{map[string]any{"type": ConditionAnalysisUnavailable, "status": "True", "reason": ReasonNoAgent}}
	if mod != nil {
		mod(obj)
	}
}

func specOf(obj map[string]any) map[string]any   { return obj["spec"].(map[string]any) }
func statusOf(obj map[string]any) map[string]any { return obj["status"].(map[string]any) }

func closedCount(c *writerCase, name string) int { return len(c.kube.objectPatches(name)) }

func TestRecoveredClosesAnIncidentWithNoAnalysis(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	patches := c.kube.objectPatches("i-1")
	eq(t, "one patch", len(patches), 1)
	p := patches[0]
	eq(t, "spec", p["spec"], map[string]any{"closed": true})
	ann := p["metadata"].(map[string]any)["annotations"].(map[string]any)
	eq(t, "reason", ann[AnnotationClosedReason], ClosedAlertRecovered)
	eq(t, "since", ann[AnnotationRecoveredSince], "2026-12-22T10:59:00+00:00")
	// conditioned on the version listed: a person who touched it meanwhile wins
	if p["metadata"].(map[string]any)["resourceVersion"] == nil {
		t.Error("the close is not conditioned on the resourceVersion read")
	}
	eq(t, "state", statusOf(c.kube.get(ns, "i-1"))["state"], "Closed")
	if !strings.Contains(strings.Join(c.log.lines, "\n"), "closed, alert "+alertName+" has been OK since") {
		t.Errorf("the close is not logged: %v", c.log.lines)
	}
}

// Rule 1: only an Open incident with no analysis and no scripts that nobody touched. Each row is
// the good record with one change.
func TestRecoveredLeavesWhatIsNotAnIncidentWithoutAnAnalysis(t *testing.T) {
	for _, row := range []struct {
		name string
		mod  func(obj map[string]any)
	}{
		{"Analyzing", func(o map[string]any) { statusOf(o)["state"] = "Analyzing" }},
		{"Verifying", func(o map[string]any) { statusOf(o)["state"] = "Verifying" }},
		{"Resolved", func(o map[string]any) { statusOf(o)["state"] = "Resolved" }},
		{"Closed", func(o map[string]any) { statusOf(o)["state"] = "Closed" }},
		{"closed in spec", func(o map[string]any) { specOf(o)["closed"] = true }},
		{"no state yet", func(o map[string]any) { delete(statusOf(o), "state") }},
		{"with scripts", func(o map[string]any) { statusOf(o)["howToFix"] = map[string]any{"apply": "true"} }},
		{"with confined scripts in status", func(o map[string]any) { statusOf(o)["confinedHowToFix"] = map[string]any{"apply": "true"} }},
		{"with confined scripts in spec", func(o map[string]any) { specOf(o)["confinedHowToFix"] = map[string]any{"apply": "true"} }},
		{"with a root cause", func(o map[string]any) { statusOf(o)["rootCause"] = map[string]any{"statement": "x"} }},
		{"no AnalysisUnavailable condition", func(o map[string]any) { delete(statusOf(o), "conditions") }},
		{"AnalysisUnavailable False", func(o map[string]any) {
			statusOf(o)["conditions"].([]any)[0].(map[string]any)["status"] = "False"
		}},
		{"a person's incident", func(o map[string]any) {
			o["metadata"].(map[string]any)["labels"].(map[string]any)[LabelAnalysis] = AnalysisHuman
		}},
		{"a fix applied", func(o map[string]any) { specOf(o)["applied"] = true }},
		{"a reanalysis requested", func(o map[string]any) { specOf(o)["reanalysis"] = map[string]any{"feedback": "again"} }},
		{"a reanalysis answered", func(o map[string]any) { statusOf(o)["reanalysis"] = map[string]any{"count": 1} }},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.seedOpen("i-1", row.mod)
			eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
			eq(t, "patches", closedCount(c, "i-1"), 0)
		})
	}
}

// Rule 3: BOTH the status severity and the severity label must be there and be High, Medium or
// Low; one missing, Critical or a value nobody knows is not closable. The Alert's own severity
// counts for the highest only.
// MUTATION: reading a missing status severity or a missing label as "no information" fails the
// "missing" rows; taking Critical out of severityRank, or ignoring the Alert's, fails the others.
func TestRecoveredNeverClosesCriticalOrUnknownSeverity(t *testing.T) {
	for _, row := range []struct {
		name            string
		incident, alert string // "" = absent
		label           string // the incident's label
		want            int
	}{
		{"low and low", "Low", "Low", "Low", 1},
		{"medium", "Medium", "Medium", "Medium", 1},
		{"high", "High", "High", "High", 1},
		{"low, the alert has none yet", "Low", "", "Low", 1},
		{"status and label differ, both known", "Low", "Low", "High", 1},
		{"no status severity, the label says Low", "", "Low", "Low", 0},
		{"no label, the status says Low", "Low", "Low", "", 0},
		{"neither", "", "Low", "", 0},
		{"critical incident", "Critical", "Low", "Low", 0},
		{"critical alert", "Low", "Critical", "Low", 0},
		{"critical by the label", "Low", "Low", "Critical", 0},
		{"the status says Critical, the label says Low", "Critical", "Low", "Low", 0},
		{"no severity anywhere", "", "", "", 0},
		{"a severity nobody knows, on the incident", "Urgent", "Low", "Low", 0},
		{"a severity nobody knows, on the label", "Low", "Low", "Urgent", 0},
		{"a severity nobody knows, on the Alert", "Low", "Urgent", "Low", 0},
		{"lower case critical is unknown", "critical", "Low", "Low", 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.seedOpen("i-1", func(o map[string]any) {
				labels := o["metadata"].(map[string]any)["labels"].(map[string]any)
				delete(labels, LabelSeverity)
				if row.incident == "" {
					delete(statusOf(o), "severity")
				} else {
					statusOf(o)["severity"] = row.incident
				}
				if row.label != "" {
					labels[LabelSeverity] = row.label
				}
			})
			r := recoveredOf()
			r.Severity = row.alert
			eq(t, "closed", c.w.CloseRecovered(context.Background(), r), row.want)
		})
	}
}

// Rule 2 as far as the writer sees it: the Alert has been OK long enough, by the hand-over.
func TestRecoveredWaitsForTheTime(t *testing.T) {
	for _, row := range []struct {
		name  string
		after time.Duration
		since time.Time
		want  int
	}{
		{"61 minutes", time.Hour, t0.Add(-61 * time.Minute), 1},
		{"exactly an hour", time.Hour, t0.Add(-time.Hour), 1},
		{"59 minutes", time.Hour, t0.Add(-59 * time.Minute), 0},
		{"no start time", time.Hour, time.Time{}, 0},
		{"switched off", 0, t0.Add(-100 * time.Hour), 0},
		{"a shorter wait", 10 * time.Minute, t0.Add(-11 * time.Minute), 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.w.cfg.RecoveredAfter = row.after
			c.seedOpen("i-1", nil)
			r := recoveredOf()
			r.Since = row.since
			eq(t, "closed", c.w.CloseRecovered(context.Background(), r), row.want)
		})
	}
}

// A read that fails is never "recovered": nothing is closed, and the next pass tries again.
func TestRecoveredNeverClosesOnAFailedRead(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	c.kube.fail = errors.New("the apiserver is down")
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	c.kube.fail = nil
	eq(t, "closed on the next pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
}

// A refused close is logged and the incident stays Open; another incident of the alert still closes.
func TestRecoveredCarriesOnPastARefusedClose(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	c.kube.failPatch = apierrors.NewBadRequest("refused") // a refusal that is neither final nor unclear
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	eq(t, "still open", statusOf(c.kube.get(ns, "i-1"))["state"], "Open")
	if !strings.Contains(strings.Join(c.log.lines, "\n"), "not closed as recovered") {
		t.Errorf("a refusal is not logged: %v", c.log.lines)
	}
}

// A person who touches the incident between the list and the close wins: the close is conditioned on
// the resourceVersion read.
func TestRecoveredYieldsToAPersonWhoTouchedItMeanwhile(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	c.w.kube = &afterList{Kube: c.kube, after: func() { c.kube.writeSpec(ns, "i-1", map[string]any{"reanalysis": map[string]any{"feedback": "x"}}) }}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	eq(t, "spec.closed", specOf(c.kube.get(ns, "i-1"))["closed"], nil)
}

// afterList runs after once the list has been read.
type afterList struct {
	Kube
	after func()
}

func (a *afterList) List(ctx context.Context, namespace, selector string) ([]map[string]any, error) {
	out, err := a.Kube.List(ctx, namespace, selector)
	a.after()
	return out, err
}

// The Incident CRD must admit the value: without it incident-provider would record the close as the
// user's, which would be false. Said once, not at every pass.
func TestRecoveredWaitsForACRDThatKnowsTheValue(t *testing.T) {
	for _, row := range []struct {
		name string
		res  *fakeResolution // nil: no reader at all
	}{
		{"no reader", nil},
		{"the CRD cannot be read", &fakeResolution{err: errors.New("forbidden")}},
		{"the CRD has no enum", &fakeResolution{}},
		{"the enum lacks the value", &fakeResolution{values: []string{"verify", "user", "alert-gone", "analysis-failed"}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.w.resolution = nil
			if row.res != nil {
				c.w.WithResolutionReader(row.res)
			}
			c.seedOpen("i-1", nil)
			eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
			eq(t, "closed again", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
			notes := 0
			for _, l := range c.log.lines {
				if strings.Contains(l, "NOT closed") {
					notes++
				}
			}
			if row.res != nil {
				eq(t, "said once", notes, 1)
				eq(t, "read once, within the TTL", row.res.reads, 1)
			}
		})
	}
}

// The reading holds for a few minutes and is then taken again: a CRD upgrade turns closing on.
func TestRecoveredPicksUpAnUpgradedCRD(t *testing.T) {
	c, res := recoveredCase(t)
	res.values = []string{"verify", "user"}
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.seedOpen("i-1", nil)
	eq(t, "before the upgrade", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	res.values = knowsAll
	cur = t0.Add(time.Minute)
	eq(t, "inside the TTL", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	cur = t0.Add(recoveredCRDTTL + time.Second)
	eq(t, "after the TTL", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	if !strings.Contains(strings.Join(c.log.lines, "\n"), "the Incident CRD admits resolution.by") {
		t.Errorf("the change is not logged: %v", c.log.lines)
	}
}

// An alert with nothing that could ever close is listed once, and again only after a firing wrote to
// it: an Alert that is OK with nothing open costs no list.
func TestRecoveredListsAnAlertWithNothingToCloseOnce(t *testing.T) {
	c, _ := recoveredCase(t)
	// a closed incident: it never qualifies
	c.seedOpen("i-1", func(o map[string]any) { statusOf(o)["state"] = "Closed" })
	lists := func() int {
		n := 0
		c.kube.mu.Lock()
		defer c.kube.mu.Unlock()
		for _, k := range c.kube.calls {
			if k.method == "LIST" {
				n++
			}
		}
		return n
	}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	eq(t, "lists", lists(), 1)
	for i := 0; i < 5; i++ {
		c.w.CloseRecovered(context.Background(), recoveredOf())
	}
	eq(t, "lists after five more passes", lists(), 1)
	// a firing writes to the alert: the next pass looks again
	before := lists()
	c.w.Fire(context.Background(), Alert{Namespace: ns, Severity: "Low", Alert: compare.Alert{
		Name: alertName, Where: "match(Body, 'x')", Interval: "15m", Threshold: "1"}}, c.recordsOf)
	eq(t, "closed the new one", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	if lists() <= before {
		t.Error("a firing did not make the writer look again")
	}
}

// An alert left with an incident that may not be closed now (Critical, touched, analysing) is listed
// again after recoveredRecheck, not on every pass, and at once after a firing.
func TestRecoveredLooksAgainOnlyAfterTheRecheck(t *testing.T) {
	for _, keep := range []func(map[string]any){
		func(o map[string]any) { statusOf(o)["severity"] = "Critical" },
		func(o map[string]any) { specOf(o)["applied"] = true },
		func(o map[string]any) { statusOf(o)["state"] = "Analyzing" },
	} {
		c, _ := recoveredCase(t)
		cur := t0
		c.w.now = func() time.Time { return cur }
		c.seedOpen("i-1", keep)
		lists := func() int {
			n := 0
			c.kube.mu.Lock()
			defer c.kube.mu.Unlock()
			for _, k := range c.kube.calls {
				if k.method == "LIST" {
					n++
				}
			}
			return n
		}
		for i := 0; i < 5; i++ {
			c.w.CloseRecovered(context.Background(), recoveredOf())
			cur = cur.Add(time.Minute)
		}
		eq(t, "lists within the recheck", lists(), 1)
		cur = t0.Add(recoveredRecheck + time.Second)
		c.w.CloseRecovered(context.Background(), recoveredOf())
		eq(t, "lists after the recheck", lists(), 2)
		c.w.Fire(context.Background(), Alert{Namespace: ns, Severity: "Low", Alert: compare.Alert{
			Name: alertName, Where: "match(Body, 'x')", Interval: "15m", Threshold: "1"}}, c.recordsOf)
		before := lists()
		c.w.CloseRecovered(context.Background(), recoveredOf())
		if lists() <= before {
			t.Error("a firing did not make the writer look again")
		}
	}
}

// The incident an alert opens on a firing is closed in the same way once the alert has recovered, and
// a new firing afterwards opens a new incident.
func TestRecoveredThenTheAlertFiresAgain(t *testing.T) {
	c, _ := recoveredCase(t)
	fire := func() {
		c.w.Fire(context.Background(), Alert{Namespace: ns, Severity: "Low", Alert: compare.Alert{
			Name: alertName, Where: "match(Body, 'x')", Interval: "15m", Threshold: "1"}}, c.recordsOf)
	}
	fire()
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	c.w.now = func() time.Time { return t0.Add(2 * time.Hour) } // a later firing is a new incident's name
	fire()
	eq(t, "incidents", len(c.kube.incidents), 2)
}

// An OK that nobody measured is not a recovery: the evidence is asked only when an incident could
// close, and without it (none arrived, the question failed, nobody can ask) every incident stays open
// and the log says so once for each.
// MUTATION: closing without calling Evidence, calling it with no candidate, or logging at every pass fails this.
func TestRecoveredClosesOnlyWithEvidence(t *testing.T) {
	for _, row := range []struct {
		name     string
		evidence func(context.Context) error
	}{
		{"collection stopped", func(context.Context) error {
			return errors.New("no rows from 2026-12-22T11:45:00Z to 2026-12-22T12:00:00Z")
		}},
		{"the question failed", func(context.Context) error { return errors.New("the question to HyperDX failed (502)") }},
		{"the question timed out", func(context.Context) error { return context.DeadlineExceeded }},
		{"nobody can ask", nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, _ := recoveredCase(t)
			c.seedOpen("i-1", nil)
			r := recoveredOf()
			r.Evidence = row.evidence
			eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
			c.w.quiet = map[string]quietMark{} // look again at the next pass
			eq(t, "closed again", c.w.CloseRecovered(context.Background(), r), 0)
			eq(t, "still open", statusOf(c.kube.get(ns, "i-1"))["state"], "Open")
			said := 0
			for _, l := range c.log.lines {
				if strings.Contains(l, "no evidence that data arrived") && strings.Contains(l, ns+"/i-1") {
					said++
				}
			}
			eq(t, "said once for the incident", said, 1)
			// the data comes back: it closes
			r.Evidence = func(context.Context) error { return nil }
			c.w.quiet = map[string]quietMark{}
			eq(t, "closed with evidence", c.w.CloseRecovered(context.Background(), r), 1)
		})
	}
}

// The evidence is a question to HyperDX: it is asked only once there is an incident that could close,
// and once per pass.
func TestRecoveredAsksForEvidenceOnlyWithACandidate(t *testing.T) {
	asked := 0
	r := recoveredOf()
	r.Evidence = func(context.Context) error { asked++; return nil }
	c, _ := recoveredCase(t)
	// nothing open
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
	// only incidents that may not close
	c.seedOpen("i-crit", func(o map[string]any) { statusOf(o)["severity"] = "Critical" })
	c.seedOpen("i-touched", func(o map[string]any) { specOf(o)["applied"] = true })
	c.w.quiet = map[string]quietMark{}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 0)
	eq(t, "asked with no candidate", asked, 0)
	c.seedOpen("i-1", nil)
	c.w.quiet = map[string]quietMark{}
	eq(t, "closed", c.w.CloseRecovered(context.Background(), r), 1)
	eq(t, "asked", asked, 1)
}

// An incident the controller has not given a state yet may still become closable: the alert is
// looked at again, not set aside for good.
// MUTATION: reading an empty state as "never closable" fails this.
func TestRecoveredLooksAgainAtAnIncidentWithNoStateYet(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", func(o map[string]any) { delete(statusOf(o), "state") })
	eq(t, "closed", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	if q := c.w.quiet[ns+"/"+alertName]; q.forever {
		t.Error("an alert whose only incident has no state yet was set aside for good")
	}
}

// The history is read back after the FIRST close: at most one incident gets a wrong one. With an
// incident-provider that does not know the reason it records "user": the first close stands, the
// second incident stays open, the error is logged in its fixed words, and nothing more is closed by
// this process, however often it is asked.
// MUTATION: not reading back, or closing every candidate in the first pass, fails this.
func TestRecoveredStopsAfterOneWrongHistory(t *testing.T) {
	c, _ := recoveredCase(t)
	c.kube.recordsReason = false // incident-provider does not list this writer: every close reads user
	c.seedOpen("i-1", nil)
	c.seedOpen("i-2", nil)
	c.seedOpen("i-3", nil)
	eq(t, "the first pass closes one", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	c.w.quiet = map[string]quietMark{}
	eq(t, "the second pass reads it back and stops", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	for i := 0; i < 3; i++ {
		c.w.quiet = map[string]quietMark{}
		eq(t, "later passes", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	}
	closedIncidents := 0
	for _, n := range []string{"i-1", "i-2", "i-3"} {
		if statusOf(c.kube.get(ns, n))["state"] == "Closed" {
			closedIncidents++
		}
	}
	eq(t, "incidents closed", closedIncidents, 1)
	errs := 0
	for _, l := range c.log.lines {
		if l == ResolutionWrongText {
			errs++
		}
	}
	eq(t, "the error, once, in its fixed words", errs, 1)
	if !strings.Contains(ResolutionWrongText, "ERROR") || !strings.Contains(ResolutionWrongText, "resolution.by") {
		t.Errorf("the fixed text changed: %q", ResolutionWrongText)
	}
}

// With a history that says alert-recovered the rest follow, one pass later.
func TestRecoveredGoesOnOnceTheFirstHistoryIsRight(t *testing.T) {
	c, _ := recoveredCase(t)
	c.seedOpen("i-1", nil)
	c.seedOpen("i-2", nil)
	eq(t, "the first pass closes one", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	c.w.quiet = map[string]quietMark{}
	eq(t, "the second closes the other", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	eq(t, "both closed", []any{statusOf(c.kube.get(ns, "i-1"))["state"], statusOf(c.kube.get(ns, "i-2"))["state"]}, []any{"Closed", "Closed"})
	// verified for good: a third is closed in one pass with the next one
	c.seedOpen("i-3", nil)
	c.seedOpen("i-4", nil)
	c.w.quiet = map[string]quietMark{}
	eq(t, "once verified, all at once", c.w.CloseRecovered(context.Background(), recoveredOf()), 2)
}

// While the first incident has no resolution yet (incident-provider writes it a moment after the
// close), nothing more is closed; after two minutes with none it counts as not recorded.
func TestRecoveredWaitsForTheFirstResolutionThenGivesUp(t *testing.T) {
	c, _ := recoveredCase(t)
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.kube.noController = true
	c.seedOpen("i-1", nil)
	c.seedOpen("i-2", nil)
	eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	cur = t0.Add(time.Minute)
	c.w.quiet = map[string]quietMark{}
	eq(t, "waiting", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	if c.w.closeOff {
		t.Fatal("closing was switched off before the wait ended")
	}
	cur = t0.Add(resolutionWait + time.Minute)
	c.w.quiet = map[string]quietMark{}
	eq(t, "given up", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	if !c.w.closeOff {
		t.Error("closing stayed on after the first resolution never came")
	}
}

// incident-provider writes the resolution a moment after the close: the second incident closes only
// once it is there, and not before.
// MUTATION: closing the second incident while the first has no resolution fails this.
func TestRecoveredClosesTheSecondOnlyAfterTheResolutionAppears(t *testing.T) {
	c, _ := recoveredCase(t)
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.kube.noController = true // the close is made, the resolution is not written yet
	c.seedOpen("i-1", nil)
	c.seedOpen("i-2", nil)
	eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	for _, d := range []time.Duration{20 * time.Second, 40 * time.Second, 90 * time.Second} {
		cur = t0.Add(d)
		c.w.quiet = map[string]quietMark{}
		eq(t, "no resolution yet", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	}
	// the resolution appears, 100 seconds after the close
	first := ns + "/i-1"
	c.kube.mu.Lock()
	st := c.kube.incidents[first]["status"].(map[string]any)
	st["state"] = "Closed"
	st["resolution"] = map[string]any{"by": ClosedAlertRecovered, "at": "2026-12-22T12:01:40+00:00"}
	c.kube.mu.Unlock()
	cur = t0.Add(100 * time.Second)
	c.w.quiet = map[string]quietMark{}
	eq(t, "the second closes afterwards", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	if c.w.closeOff {
		t.Error("closing was switched off though the resolution was right")
	}
}

// A resolution that never appears is treated like a wrong one: the incident stays open, the error is
// logged, and nothing more is closed.
func TestRecoveredNeverSeeingTheResolutionStopsWithTheError(t *testing.T) {
	c, _ := recoveredCase(t)
	cur := t0
	c.w.now = func() time.Time { return cur }
	c.kube.noController = true
	c.seedOpen("i-1", nil)
	c.seedOpen("i-2", nil)
	eq(t, "first", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	cur = t0.Add(resolutionWait + time.Second)
	c.w.quiet = map[string]quietMark{}
	eq(t, "after the deadline", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
	eq(t, "the second stays open", statusOf(c.kube.get(ns, "i-2"))["state"], "Open")
	if !strings.Contains(strings.Join(c.log.lines, "\n"), ResolutionWrongText) {
		t.Errorf("the error is not logged: %v", c.log.lines)
	}
}

// The check starts anew after every restart: a process closes ONE incident and reads it back before
// the second, unless the alert already holds an incident the provider closed as recovered with a
// RIGHT history, which then stands for the first check; a wrong or missing one decides nothing.
func TestRecoveredChecksAgainAfterARestart(t *testing.T) {
	closedBefore := func(by string) func(map[string]any) {
		return func(o map[string]any) {
			o["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationClosedReason: ClosedAlertRecovered}
			statusOf(o)["state"] = "Closed"
			statusOf(o)["resolution"] = map[string]any{"by": by, "at": "2026-12-22T09:00:00+00:00"}
		}
	}
	t.Run("nothing closed before: one now, the second after the read-back", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
	})
	t.Run("an earlier close shows the right history: both close at once", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.seedOpen("old", closedBefore(ClosedAlertRecovered))
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 2)
	})
	// A wrong old history decides nothing: whoever corrects closedReason.writers restarts the
	// provider, and the incident closed under the old setting must not lock closing off for good.
	// MUTATION: reading a wrong earlier history as "stop" fails the first row.
	t.Run("an earlier wrong history, setting corrected: the first closes, is read back right, the second follows", func(t *testing.T) {
		c, _ := recoveredCase(t) // recordsReason: incident-provider lists this writer now
		c.seedOpen("old", closedBefore("user"))
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		eq(t, "first pass: one, checked as usual", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		c.w.quiet = map[string]quietMark{}
		eq(t, "second pass: read back right, the second closes", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		if c.w.closeOff {
			t.Error("closing was switched off by the old history")
		}
	})
	t.Run("an earlier wrong history, setting not corrected: exactly one more wrong one, then stop", func(t *testing.T) {
		c, _ := recoveredCase(t)
		c.kube.recordsReason = false
		c.seedOpen("old", closedBefore("user"))
		c.seedOpen("i-1", nil)
		c.seedOpen("i-2", nil)
		c.seedOpen("i-3", nil)
		eq(t, "first pass", c.w.CloseRecovered(context.Background(), recoveredOf()), 1)
		for i := 0; i < 3; i++ {
			c.w.quiet = map[string]quietMark{}
			eq(t, "after the read-back", c.w.CloseRecovered(context.Background(), recoveredOf()), 0)
		}
		closed := 0
		for _, n := range []string{"i-1", "i-2", "i-3"} {
			if statusOf(c.kube.get(ns, n))["state"] == "Closed" {
				closed++
			}
		}
		eq(t, "one more wrong history", closed, 1)
		if !strings.Contains(strings.Join(c.log.lines, "\n"), ResolutionWrongText) {
			t.Errorf("the error is not logged: %v", c.log.lines)
		}
	})
}
