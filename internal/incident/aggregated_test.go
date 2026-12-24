package incident

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

var volumeKeys = []string{"k8s.namespace.name", "k8s.persistentvolumeclaim.name"}

func claim(namespace, name string) FiringGroup {
	return FiringGroup{Key: map[string]string{"k8s.namespace.name": namespace, "k8s.persistentvolumeclaim.name": name},
		Value: "93.5", Since: "2026-12-23T10:00:00Z"}
}

// aggAlert is a grouped metric alert that opens incidents, as sre-volume-almost-full would.
func aggAlert(maxNew int, groups ...FiringGroup) Alert {
	return Alert{Namespace: ns, Severity: "Critical", Alert: compare.Alert{
		Name: alertName, Interval: "15m", Threshold: "90", ThresholdType: "above",
		Description: "A volume claim is nearly full."},
		Aggregated: &Aggregated{Metric: "volume-used-percent", Aggregation: "min", GroupBy: volumeKeys, Windows: 1,
			Groups: groups, MaxNew: maxNew}}
}

func (c *writerCase) fireAgg(a Alert) { c.w.FireAggregated(context.Background(), a) }

func labelOf(inc map[string]any, key string) any {
	l, _ := inc["metadata"].(map[string]any)["labels"].(map[string]any)
	return l[key]
}

func (c *writerCase) groupIncidents() map[string]map[string]any {
	c.kube.mu.Lock()
	defer c.kube.mu.Unlock()
	out := map[string]map[string]any{}
	for _, k := range c.kube.order {
		inc := c.kube.incidents[k]
		out[fmt.Sprint(labelOf(inc, LabelGroup))] = inc
	}
	return out
}

func TestAnAggregatedFiringOpensOneIncidentPerGroup(t *testing.T) {
	c := newCaseNoAgent(t)
	c.fireAgg(aggAlert(0, claim("a", "data-0"), claim("b", "data-1")))
	eq(t, "incidents", c.kube.count(), 2)
	byGroup := c.groupIncidents()
	if len(byGroup) != 2 {
		t.Fatalf("two groups must carry two different group labels, got %v", byGroup)
	}
	k := GroupKey(claim("a", "data-0").Key)
	inc := byGroup[k]
	if inc == nil {
		t.Fatalf("no incident of group %s in %v", k, byGroup)
	}
	eq(t, "annotation", annotations(inc)[AnnotationGroup], "k8s.namespace.name=a, k8s.persistentvolumeclaim.name=data-0")
	eq(t, "severity", []any{st(inc)["severity"], labelOf(inc, LabelSeverity), labelOf(inc, LabelAlert)}, []any{"Critical", "Critical", alertName})
	wantUnavailable(t, inc, "True", ReasonNoAgent)
	prompt := inc["spec"].(map[string]any)["prompt"].(string)
	for _, want := range []string{"the min of the metric `volume-used-percent` over 15m is above 90", "k8s.namespace.name=a, k8s.persistentvolumeclaim.name=data-0", "93.5", "no rows to start from"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the prompt lacks %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "matching `") {
		t.Errorf("an aggregated prompt must not talk about matching rows:\n%s", prompt)
	}
	// Again: both are covered, nothing opens. A third group opens its own.
	c.fireAgg(aggAlert(0, claim("a", "data-0"), claim("b", "data-1")))
	eq(t, "incidents after a second pass", c.kube.count(), 2)
	c.fireAgg(aggAlert(0, claim("a", "data-0"), claim("b", "data-1"), claim("c", "data-2")))
	eq(t, "incidents with a third group", c.kube.count(), 3)
}

// The reason for a group per incident: one open incident of the alert must not hide a second claim.
func TestASecondGroupIsNotHiddenByTheFirstIncident(t *testing.T) {
	c := newCaseNoAgent(t)
	c.fireAgg(aggAlert(0, claim("a", "data-0")))
	eq(t, "incidents", c.kube.count(), 1)
	c.fireAgg(aggAlert(0, claim("b", "data-1")))
	eq(t, "incidents once another claim fills", c.kube.count(), 2)
}

// A group that is gone (a claim deleted) is not a recovery: nothing writes to its incident, and
// recoverable says no, so the recovery pass leaves it to a person whatever its severity.
func TestAGroupThatIsGoneClosesNothing(t *testing.T) {
	c := newCaseNoAgent(t)
	c.fireAgg(aggAlert(0, claim("a", "data-0")))
	inc := c.kube.only(ns)
	writes := len(c.kube.statusWrites())
	c.fireAgg(aggAlert(0))
	eq(t, "status writes", len(c.kube.statusWrites()), writes)
	eq(t, "incidents", c.kube.count(), 1)
	// Even a High one, with both severities written as the recovery pass requires.
	high := clone(inc)
	high["metadata"].(map[string]any)["labels"].(map[string]any)[LabelSeverity] = "High"
	high["status"].(map[string]any)["severity"] = "High"
	if recoverable(high, "High", false) {
		t.Fatal("an incident of an aggregated alert's group must not be closed as recovered")
	}
	delete(high["metadata"].(map[string]any)["labels"].(map[string]any), LabelGroup)
	if !recoverable(high, "High", false) {
		t.Fatal("control: the same incident without a group label is closable")
	}
}

// Ended by a person is judged per group: closing one claim's incident leaves the other's alone, and
// the next firing of the closed one opens a new incident.
func TestAnIncidentClosedByAPersonIsPerGroup(t *testing.T) {
	c := newCaseNoAgent(t)
	// An incident is named from the second it opens in: the clock moves on, as it does in life.
	t0, ticks := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), 0
	c.w.now = func() time.Time { ticks++; return t0.Add(time.Duration(ticks) * time.Second) }
	a, b := claim("a", "data-0"), claim("b", "data-1")
	c.fireAgg(aggAlert(0, a, b))
	byGroup := c.groupIncidents()
	closed := byGroup[GroupKey(a.Key)]["metadata"].(map[string]any)["name"].(string)
	c.kube.writeStatus(ns, closed, map[string]any{"state": "Closed"})
	c.fireAgg(aggAlert(0, a, b))
	eq(t, "incidents", c.kube.count(), 3)
	// Two incidents carry a's group: the closed one and the new one; b has the one it had.
	n := 0
	c.kube.mu.Lock()
	for _, inc := range c.kube.incidents {
		if labelOf(inc, LabelGroup) == GroupKey(a.Key) {
			n++
		}
	}
	c.kube.mu.Unlock()
	eq(t, "incidents of the closed group", n, 2)
}

func TestTheLimitOfNewIncidentsPerPass(t *testing.T) {
	c := newCaseNoAgent(t)
	var groups []FiringGroup
	for i := 0; i < 25; i++ {
		groups = append(groups, claim("a", fmt.Sprintf("data-%02d", i)))
	}
	c.fireAgg(aggAlert(20, groups...))
	eq(t, "incidents in the first pass", c.kube.count(), 20)
	want := fmt.Sprintf(LimitText, ns+"/"+alertName, 25, 20, 20, 5)
	found := false
	for _, l := range c.log.lines {
		if l == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("the log lacks %q:\n%s", want, strings.Join(c.log.lines, "\n"))
	}
	c.fireAgg(aggAlert(20, groups...))
	eq(t, "incidents after the second pass", c.kube.count(), 25)
}

func TestAnUngroupedAggregatedAlertOpensOneIncident(t *testing.T) {
	c := newCaseNoAgent(t)
	a := aggAlert(0)
	a.Aggregated.GroupBy, a.Aggregated.Metric = nil, "clickhouse-disk-available"
	a.Aggregated.Aggregation, a.ThresholdType, a.Threshold = "max", "below", "3221225472"
	c.fireAgg(a)
	c.fireAgg(a)
	inc := c.kube.only(ns)
	eq(t, "group label", labelOf(inc, LabelGroup), GroupAll)
	eq(t, "annotation", annotations(inc)[AnnotationGroup], nil)
	prompt := inc["spec"].(map[string]any)["prompt"].(string)
	if !strings.Contains(prompt, "the max of the metric `clickhouse-disk-available` over 15m is below 3221225472") {
		t.Errorf("the rule is not in the prompt:\n%s", prompt)
	}
}

func TestAGroupedAlertWithNoGroupListedYetOpensNothing(t *testing.T) {
	c := newCaseNoAgent(t)
	c.fireAgg(aggAlert(0))
	eq(t, "incidents", c.kube.count(), 0)
	want := fmt.Sprintf(NoGroupsText, ns+"/"+alertName)
	found := false
	for _, l := range c.log.lines {
		if l == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("the log lacks %q:\n%s", want, strings.Join(c.log.lines, "\n"))
	}
}

// With an agent each new group's incident gets its own analysis, from the prompt without rows; no
// comparison and no read of records ever happens.
func TestWithAnAgentEachNewGroupIsAnalysedAndNothingIsCompared(t *testing.T) {
	c := newCase(t)
	c.w.spawn = func(f func()) { f() }
	c.fireAgg(aggAlert(0, claim("a", "data-0"), claim("b", "data-1")))
	eq(t, "rca calls", len(c.rca), 2)
	c.fireAgg(aggAlert(0, claim("a", "data-0"), claim("b", "data-1")))
	eq(t, "rca calls after a second pass", len(c.rca), 2)
	eq(t, "comparisons", len(c.compared), 0)
	eq(t, "records read", len(c.reads), 0)
	for _, call := range c.rca {
		if !strings.Contains(call[0], "the min of the metric `volume-used-percent`") {
			t.Errorf("the analysis prompt has no rule:\n%s", call[0])
		}
	}
}

func TestAggregatedRule(t *testing.T) {
	a := aggAlert(0)
	a.Aggregated.Windows = 2
	eq(t, "rule", AggregatedRule(a), "the min of the metric `volume-used-percent` over 15m (2 consecutive windows) is above 90")
	a.ThresholdType, a.Aggregated.ThresholdMax = "not_between", "95"
	eq(t, "range", AggregatedRule(a), "the min of the metric `volume-used-percent` over 15m (2 consecutive windows) is not between 90 and 95")
	a.Aggregated.Metric = ""
	eq(t, "value from rows", strings.HasPrefix(AggregatedRule(a), "the min of the value read from rows over 15m"), true)
}

func TestGroupKey(t *testing.T) {
	eq(t, "no group", GroupKey(nil), GroupAll)
	one := map[string]string{"a": "1", "b": "2"}
	two := map[string]string{"b": "2", "a": "1"}
	eq(t, "order does not matter", GroupKey(one), GroupKey(two))
	if GroupKey(one) == GroupKey(map[string]string{"a": "1", "b": "3"}) {
		t.Fatal("a different value must be a different group")
	}
	eq(t, "length", len(GroupKey(one)), 16)
	long := map[string]string{"k": strings.Repeat("x", 400)}
	eq(t, "a long value still fits a label", len(GroupKey(long)) <= 63, true)
	eq(t, "text is clipped", len(GroupText(long, []string{"k"})) <= maxGroupText, true)
}

// With a pod in the group the incident names it for the page; a volume's group names nothing.
func TestTheGroupsObjectIsFilledOnlyWhenItsKindIsCertain(t *testing.T) {
	c := newCaseNoAgent(t)
	t0, ticks := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), 0
	c.w.now = func() time.Time { ticks++; return t0.Add(time.Duration(ticks) * time.Second) }
	pod := Alert{Namespace: ns, Severity: "High", Alert: compare.Alert{Name: "pods", Interval: "5m", Threshold: "1", ThresholdType: "below"},
		Aggregated: &Aggregated{Metric: "container-ready", Aggregation: "max", GroupBy: []string{"k8s.namespace.name", "k8s.pod.name", "k8s.container.name"},
			Groups: []FiringGroup{{Key: map[string]string{"k8s.namespace.name": "a", "k8s.pod.name": "web-1", "k8s.container.name": "c"}}}}}
	c.fireAgg(pod)
	c.fireAgg(aggAlert(0, claim("a", "data-0")))
	eq(t, "incidents", c.kube.count(), 2)
	c.kube.mu.Lock()
	defer c.kube.mu.Unlock()
	for _, inc := range c.kube.incidents {
		ar := inc["status"].(map[string]any)["analyzedResources"]
		if inc["spec"].(map[string]any)["alertRef"].(map[string]any)["name"] == "pods" {
			eq(t, "pod", ar, []any{map[string]any{"gvr": "v1/pods", "namespace": "a", "name": "web-1", "whatWasRead": "the group of the alert (no analysis)"}})
		} else {
			eq(t, "volume", ar, nil)
		}
	}
}

// The provider restarts: a new writer over the same incidents covers every group, opens nothing.
func TestARestartOpensNoSecondIncidentForTheSameGroup(t *testing.T) {
	c := newCaseNoAgent(t)
	c.fireAgg(aggAlert(0, claim("a", "data-0"), claim("b", "data-1")))
	eq(t, "incidents", c.kube.count(), 2)
	w2 := newWriter(c.w.cfg, c.kube, c.analyze, c.compare, c.log)
	w2.spawn = func(f func()) { f() }
	w2.FireAggregated(context.Background(), aggAlert(0, claim("a", "data-0"), claim("b", "data-1")))
	eq(t, "incidents after a restart", c.kube.count(), 2)
}

// 25 groups, 20 per pass: every group ends with exactly one incident, none twice.
func TestTheRestFollowsInTheNextPassesWithoutDuplicates(t *testing.T) {
	c := newCaseNoAgent(t)
	var groups []FiringGroup
	for i := 0; i < 45; i++ {
		groups = append(groups, claim("a", fmt.Sprintf("data-%02d", i)))
	}
	for pass := 1; pass <= 3; pass++ {
		c.fireAgg(aggAlert(20, groups...))
	}
	eq(t, "incidents", c.kube.count(), 45)
	seen := map[string]int{}
	for k := range c.groupIncidents() {
		seen[k]++
	}
	eq(t, "distinct groups", len(seen), 45)
}

// Never two open incidents for the same alert and group, also after the cover window: the open one
// covers however long ago it was last covered, and is stamped.
func TestAnOpenGroupIncidentCoversAfterTheCoverWindow(t *testing.T) {
	c := newCaseNoAgent(t)
	c.w.cfg.CoverWindow = 24 * time.Hour
	t0 := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := t0
	c.w.now = func() time.Time { return now }
	g := claim("a", "data-0")
	c.fireAgg(aggAlert(0, g))
	eq(t, "incidents", c.kube.count(), 1)
	now = t0.Add(3 * 24 * time.Hour) // quiet for three days, longer than the window
	c.fireAgg(aggAlert(0, g))
	eq(t, "incidents after the window", c.kube.count(), 1)
	inc := c.kube.only(ns)
	eq(t, "covered at", annotations(inc)[AnnotationLastCoveredAt], now.Format(time.RFC3339))
	eq(t, "superseded nothing", annotations(inc)[AnnotationSupersedesStale], nil)
}

func TestMoreGroupsThanStatusListsIsSaidWithBothNumbers(t *testing.T) {
	c := newCaseNoAgent(t)
	a := aggAlert(0, claim("a", "data-0"))
	a.Aggregated.Truncated = 7
	c.fireAgg(a)
	want := fmt.Sprintf(TruncatedText, ns+"/"+alertName, 8, 1, 7, 1)
	for _, l := range c.log.lines {
		if l == want {
			return
		}
	}
	t.Fatalf("the log lacks %q:\n%s", want, strings.Join(c.log.lines, "\n"))
}

// A group that leaves the listed ones and comes back is not pushed out and in as a new incident; one
// that newly gets in opens its own.
func TestGroupsEnteringAndLeavingTheListedOnesOpenOneIncidentEach(t *testing.T) {
	c := newCaseNoAgent(t)
	a, b, d := claim("a", "x"), claim("b", "y"), claim("c", "z")
	c.fireAgg(aggAlert(0, a, b))
	eq(t, "first pass", c.kube.count(), 2)
	c.fireAgg(aggAlert(0, b, d))
	eq(t, "d enters", c.kube.count(), 3)
	c.fireAgg(aggAlert(0, a, b))
	eq(t, "a comes back", c.kube.count(), 3)
}
