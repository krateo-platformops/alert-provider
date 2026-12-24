package incident

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

// The digest is of what the Alert asks, not of what it says about itself.
// MUTATION: hashing the description, display name or severity-like text fails the first loop; leaving out a field fails the
// second.
func TestTheRuleDigestFollowsTheRuleAndNotTheText(t *testing.T) {
	base := compare.Alert{Name: "a", DisplayName: "A", Where: "Body LIKE '%x%'", Interval: "5m", Threshold: "1", ThresholdType: "above",
		Description: "intent", Runbook: "read this"}
	want := RuleDigest(base)
	for name, mut := range map[string]func(*compare.Alert){
		"description":  func(a *compare.Alert) { a.Description = "another intent" },
		"display name": func(a *compare.Alert) { a.DisplayName = "Another name" },
		"runbook":      func(a *compare.Alert) { a.Runbook = "" },
		"interval":     func(a *compare.Alert) { a.Interval = "15m" },
		"name":         func(a *compare.Alert) { a.Name = "b" },
	} {
		a := base
		mut(&a)
		if got := RuleDigest(a); got != want {
			t.Errorf("a change of the %s moved the digest", name)
		}
	}
	for name, mut := range map[string]func(*compare.Alert){
		"where":      func(a *compare.Alert) { a.Where = "Body LIKE '%y%'" },
		"threshold":  func(a *compare.Alert) { a.Threshold = "5" },
		"comparator": func(a *compare.Alert) { a.ThresholdType = "below" },
		"source":     func(a *compare.Alert) { a.Source = compare.Traces },
	} {
		a := base
		mut(&a)
		if got := RuleDigest(a); got == want {
			t.Errorf("a change of the %s left the digest as it was", name)
		}
	}
	unset := base
	unset.ThresholdType = ""
	if RuleDigest(unset) != want {
		t.Error("an unset comparator must read as above")
	}
	// the parts do not run into each other
	a, b := base, base
	a.Where, a.Threshold = "x1", "2"
	b.Where, b.Threshold = "x", "12"
	if RuleDigest(a) == RuleDigest(b) {
		t.Error("two rules that concatenate alike share a digest")
	}
}

// A firing that opens an incident stamps the digest of the rule it fired under.
func TestAnIncidentCarriesTheRuleItWasOpenedUnder(t *testing.T) {
	c := newCase(t)
	c.fire(fireOpt{where: "Body LIKE '%boom%'", threshold: "3"})
	want := RuleDigest(compare.Alert{Where: "Body LIKE '%boom%'", Threshold: "3"})
	if got := annotation(c.opened(), AnnotationAlertRule); got != want {
		t.Errorf("alert-rule = %q, want %q", got, want)
	}
}

// An open incident opened under another rule is not weighed, covers nothing, and the incident the firing opens names it.
// MUTATION: dropping splitByRule fails every row: the model names the old incident and it takes the firing.
func TestAnIncidentOfAnotherRuleDoesNotCoverTheFiring(t *testing.T) {
	c := newCase(t)
	c.analyzed(alertName+"-old", "2026-09-25T09:00:00Z", "")
	c.kube.annotate(ns, alertName+"-old", AnnotationAlertRule, "0123456789abcdef")
	c.match = alertName + "-old"
	c.fire(fireOpt{})
	eq(t, "weighed", len(c.compared), 0)
	eq(t, "covered", c.took(alertName+"-old"), 0)
	n := c.opened(alertName + "-old")
	eq(t, "related-to", annotation(n, AnnotationRelatedTo), alertName+"-old")
	if annotation(n, AnnotationAlertRule) != RuleDigest(compare.Alert{Where: "Body LIKE '%x%'", Threshold: "1"}) {
		t.Error("the new incident does not carry the new digest")
	}
	// control: the same digest is compared and covers
	c2 := newCase(t)
	c2.analyzed(alertName+"-same", "2026-09-25T09:00:00Z", "")
	c2.kube.annotate(ns, alertName+"-same", AnnotationAlertRule, RuleDigest(compare.Alert{Where: "Body LIKE '%x%'", Threshold: "1"}))
	c2.match = alertName + "-same"
	c2.fire(fireOpt{})
	eq(t, "weighed", len(c2.compared), 1)
	eq(t, "covered", c2.took(alertName+"-same"), 1)
	eq(t, "no new incident", c2.kube.count(), 1)
}

// An incident opened by a version without the digest is not judged different, and the digest is not added to it afterwards:
// nobody knows the rule of that time. Otherwise every open incident would double on the day of the upgrade.
// MUTATION: reading "no digest" as different fails the first checks; stamping the digest on a cover fails the last.
func TestAnIncidentWithoutADigestStillCoversAndStaysWithout(t *testing.T) {
	c := newCase(t)
	c.analyzed(alertName+"-x", "2026-09-25T09:00:00Z", "")
	c.match = alertName + "-x"
	c.fire(fireOpt{})
	eq(t, "weighed", len(c.compared), 1)
	eq(t, "covered", c.took(alertName+"-x"), 1)
	eq(t, "no second incident", c.kube.count(), 1)
	if v := annotation(c.kube.get(ns, alertName+"-x"), AnnotationAlertRule); v != "" {
		t.Errorf("a digest was added to an incident of an unknown rule: %q", v)
	}
	if v := annotation(c.kube.get(ns, alertName+"-x"), AnnotationRelatedTo); v != "" {
		t.Errorf("related-to on a covered incident: %q", v)
	}
}

// The firings an incident covered are visible: how many in all, and the last ten with the alert's name and the time. The
// writes follow the cover-time rate limit and carry the covers counted since the last one.
func TestCoveredFiringsAreCountedInAllAndTheLastTenAreListed(t *testing.T) {
	c := newWindowCase(t, 24*time.Hour)
	c.analyzed(alertName+"-x", ago(30*time.Hour), "")
	c.kube.annotate(ns, alertName+"-x", AnnotationLastCoveredAt, ago(time.Hour+time.Minute))
	c.match = alertName + "-x"
	read := func() coveredFirings {
		var v coveredFirings
		raw := annotation(c.kube.get(ns, alertName+"-x"), AnnotationCoveredFirings)
		if raw == "" {
			return v
		}
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatalf("covered-firings is not JSON: %q", raw)
		}
		return v
	}
	c.fire(fireOpt{})
	if v := read(); v.Total != 1 || len(v.Last) != 1 || v.Last[0].Alert != alertName {
		t.Fatalf("after one cover: %+v", v)
	}
	c.fire(fireOpt{})
	c.fire(fireOpt{}) // inside the rate limit: counted, not written
	eq(t, "not yet written", read().Total, 1)
	c.kube.annotate(ns, alertName+"-x", AnnotationLastCoveredAt, ago(2*time.Hour))
	c.fire(fireOpt{})
	if v := read(); v.Total != 4 || len(v.Last) != 2 {
		t.Fatalf("after four covers: %+v, want total 4 and 2 listed", v)
	}
}

func TestAddCoversKeepsTheLastTenAndTheTotal(t *testing.T) {
	var prev any
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for i := range 25 {
		prev = addCovers(prev, 1, "alert-a", at.Add(time.Duration(i)*time.Minute))
	}
	var v coveredFirings
	if err := json.Unmarshal([]byte(prev.(string)), &v); err != nil {
		t.Fatal(err)
	}
	if v.Total != 25 || len(v.Last) != coveredLast || v.Last[len(v.Last)-1].At != "2026-12-24T10:24:00Z" || v.Last[0].At != "2026-12-24T10:15:00Z" {
		t.Errorf("%+v", v)
	}
	// an unreadable earlier value starts again, without failing
	if s := addCovers("not json", 2, "a", at); !strings.Contains(s, `"total":2`) {
		t.Errorf("after an unreadable value: %s", s)
	}
}
