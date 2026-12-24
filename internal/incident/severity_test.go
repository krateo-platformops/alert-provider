package incident

import (
	"context"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

// fireSeverity fires the alert with the severity its spec carries ("" for none).
func (c *writerCase) fireSeverity(severity string) {
	c.w.Fire(context.Background(), Alert{Namespace: ns, Severity: severity, Alert: compare.Alert{
		Name: alertName, Where: "Body LIKE '%x%'", Interval: "15m", Threshold: "1"}}, c.recordsOf)
}

// severityOf is an incident's status.severity and its label, "" where absent, and whether each is
// present at all.
func severityOf(inc map[string]any) (status, label string, inStatus, inLabel bool) {
	status, inStatus = st(inc)["severity"].(string)
	labels, _ := inc["metadata"].(map[string]any)["labels"].(map[string]any)
	label, inLabel = labels[LabelSeverity].(string)
	return
}

func wantSeverity(t *testing.T, inc map[string]any, want string) {
	t.Helper()
	s, l, inS, inL := severityOf(inc)
	eq(t, "status.severity and label", []any{s, l, inS, inL}, []any{want, want, true, true})
}

func wantNoSeverity(t *testing.T, inc map[string]any) {
	t.Helper()
	_, _, inS, inL := severityOf(inc)
	eq(t, "status.severity and label present", []bool{inS, inL}, []bool{false, false})
}

// An incident opens with the Alert's severity in its status and its label, whichever way it opens:
// analyzed, for a person only, or with no agent installed.
func TestAnIncidentOpensWithTheAlertsSeverity(t *testing.T) {
	for _, c := range []struct {
		name string
		open func() *writerCase
	}{
		{"analyzed", func() *writerCase { c := newCase(t); c.fireSeverity("High"); return c }},
		{"human", func() *writerCase {
			c := newCase(t)
			c.w.Fire(context.Background(), Alert{Namespace: ns, HumanAnalysis: true, Severity: "High", Alert: compare.Alert{
				Name: alertName, Where: "Body LIKE '%x%'", Interval: "15m", Threshold: "1"}}, c.recordsOf)
			return c
		}},
		{"no agent", func() *writerCase { c := newCaseNoAgent(t); c.fireSeverity("High"); return c }},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantSeverity(t, c.open().kube.only(ns), "High")
		})
	}
}

// Every value of the enum reaches the incident unchanged.
func TestEverySeverityReachesTheIncident(t *testing.T) {
	for _, sev := range []string{"Critical", "High", "Medium", "Low"} {
		c := newCase(t)
		c.fireSeverity(sev)
		wantSeverity(t, c.kube.only(ns), sev)
	}
}

// An Alert without a severity opens an incident with neither field nor label.
func TestAnIncidentOfAnAlertWithoutSeverityHasNone(t *testing.T) {
	for _, c := range []*writerCase{newCase(t), newCaseNoAgent(t)} {
		c.fireSeverity("")
		inc := c.kube.only(ns)
		wantNoSeverity(t, inc)
		eq(t, "labels", inc["metadata"].(map[string]any)["labels"].(map[string]any)[LabelAlert], alertName)
	}
}

// The severity is the incident's from the moment it opens: a later edit of the Alert changes
// nothing on it, a firing it covers does not rewrite it, and the next incident takes the new value.
func TestALaterSeverityChangeLeavesTheOpenIncidentAlone(t *testing.T) {
	c := newCase(t)
	// The analysis runs in the firing's own goroutine: it writes the incident's status as the
	// test counts the writes, and the count then differs from run to run.
	c.w.spawn = func(f func()) { f() }
	c.fireSeverity("Low")
	first := c.kube.only(ns)
	wantSeverity(t, first, "Low")
	name := first["metadata"].(map[string]any)["name"].(string)

	// The comparison names the open incident as the cause of the new firings, so it covers them. Left
	// at its default (no match) the test only passed while the three firings fell in the same second:
	// a new incident of the same name is refused as already existing, which reads as "covered", and
	// one second later a second incident was opened.
	c.match = name

	// The Alert became Critical, then lost its severity: firings it opens or covers leave the incident as it was.
	writes := len(c.kube.statusWrites())
	c.fireSeverity("Critical")
	c.fireSeverity("")
	eq(t, "status writes", len(c.kube.statusWrites()), writes)
	wantSeverity(t, c.kube.get(ns, name), "Low")
	c.kube.only(ns) // still one

	// Once it is closed the Alert's current value opens the next one.
	c.kube.writeStatus(ns, name, map[string]any{"state": "Closed"})
	c.later()
	c.fireSeverity("Critical")
	eq(t, "incidents", len(c.kube.incidents), 2)
	for n, inc := range c.kube.incidents {
		if n == ns+"/"+name {
			wantSeverity(t, inc, "Low")
		} else {
			wantSeverity(t, inc, "Critical")
		}
	}
}

// A firing the model matches to an analyzed incident attaches to it and writes no severity, to an
// incident without one and to one with another.
func TestACompareMatchNeverTouchesTheSeverity(t *testing.T) {
	for _, existing := range []string{"", "Low"} {
		c := newCase(t)
		c.analyzed(alertName+"-x", "2026-09-25T10:00:00Z", "")
		if existing != "" {
			c.kube.writeStatus(ns, alertName+"-x", map[string]any{"severity": existing})
			c.kube.incidents[ns+"/"+alertName+"-x"]["metadata"].(map[string]any)["labels"].(map[string]any)[LabelSeverity] = existing
		}
		c.match = alertName + "-x"
		c.fireSeverity("Critical")
		eq(t, "took", c.took(alertName+"-x"), 1)
		eq(t, "incidents", len(c.kube.incidents), 1)
		if existing == "" {
			wantNoSeverity(t, c.kube.get(ns, alertName+"-x"))
		} else {
			wantSeverity(t, c.kube.get(ns, alertName+"-x"), existing)
		}
	}
}

// A reanalysis rewrites the analysis, never the severity the incident opened with.
func TestAReanalysisKeepsTheSeverity(t *testing.T) {
	c := newCase(t)
	c.analyzedIncident("Open")
	c.kube.writeStatus(ns, incName, map[string]any{"severity": "Medium"})
	c.kube.incidents[ns+"/"+incName]["metadata"].(map[string]any)["labels"].(map[string]any)[LabelSeverity] = "Medium"
	c.kube.writeSpec(ns, incName, map[string]any{"reanalysis": map[string]any{"feedback": "again"}})
	if err := c.reanalyze(); err != nil {
		t.Fatal(err)
	}
	eq(t, "rca calls", len(c.rca), 1)
	wantSeverity(t, c.kube.get(ns, incName), "Medium")
}
