package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/report"
	"github.com/krateo-platformops/alert-provider/internal/tracing/tracingtest"
)

const (
	badVerify  = "#!/usr/bin/env bash\nkubectl get nodes.core n1 >/dev/null || exit 2\nexit 0\n"
	goodVerify = "#!/usr/bin/env bash\nkubectl get nodes n1 >/dev/null || exit 2\nexit 0\n"
)

// patchCase is a case whose first answer has a broken verify and whose next answers are next, then
// the corrected whole report.
func patchCase(t *testing.T, next string) *writerCase {
	c := newCase(t)
	c.w.cfg.CorrectionPatch = true
	c.rcaRun = func(n int) (string, error) {
		switch n {
		case 0:
			return answer(block(withScript("verify", badVerify))), nil
		case 1:
			return next, nil
		}
		return answer(block(realFix)), nil
	}
	return c
}

func patch(fields map[string]any) string {
	j, _ := json.Marshal(fields)
	return "```json\n" + string(j) + "\n```"
}

// A patch is asked for in the same thread, merged, checked and written: one correction call.
// MUTATION: asking for the whole report, or not merging the patch, fails this.
func TestACorrectionPatchIsMerged(t *testing.T) {
	c := patchCase(t, patch(map[string]any{"verify": goodVerify}))
	c.fire(fireOpt{})
	eq(t, "calls", len(c.rca), 2)
	eq(t, "thread", c.rca[1][1], c.rca[0][1])
	if !strings.HasPrefix(c.rca[1][0], "Your answer cannot be stored") || !strings.Contains(c.rca[1][0], "Do not write the report again") {
		t.Errorf("prompt %q", c.rca[1][0])
	}
	s := st(c.kube.only(ns))
	eq(t, "state", s["state"], "Open")
	fix, _ := s["howToFix"].(map[string]any)
	eq(t, "verify", fix["verify"], goodVerify)
	eq(t, "apply", fix["apply"], realFix["apply"])
	root, _ := s["rootCause"].(map[string]any)
	eq(t, "root cause", root["statement"], "chart 1.1.9 is missing")
	if !strings.Contains(pyfmtStr(s["report"]), "## Root cause") {
		t.Errorf("report %q", s["report"])
	}
	eq(t, "merged line", c.loggedPart("correction patch merged (changed: verify)"), 1)
	if strings.Contains(fmt.Sprint(s["missingContext"]), applyCorrected) {
		t.Errorf("apply did not change: %v", s["missingContext"])
	}
}

// A patch that cannot be used is followed, once, by the request for the whole report; the log names
// the field and the rule and quotes nothing.
// MUTATION: giving up after a refused patch, or logging the patch, fails this.
func TestAnUnusedCorrectionPatchAsksForTheWholeReport(t *testing.T) {
	for name, p := range map[string]struct{ patch, why string }{
		"not a patch":     {"I changed s3cr3t.", "(answer: not exactly one fenced json block)"},
		"not asked for":   {patch(map[string]any{"verify": goodVerify, "apply": "true # s3cr3t\n"}), "(apply: changed, and no change to it was asked for)"},
		"still broken":    {patch(map[string]any{"verify": "kubectl get nodes.core s3cr3t\n"}), "(verify, line 1: it names a core kind"},
		"nothing changed": {patch(map[string]any{"verify": badVerify}), "(verify, line 2: it names a core kind"},
	} {
		t.Run(name, func(t *testing.T) {
			c := patchCase(t, p.patch)
			c.fire(fireOpt{})
			if len(c.rca) != 3 {
				t.Fatalf("calls %d, want 3", len(c.rca))
			}
			eq(t, "thread", c.rca[2][1], c.rca[0][1])
			if !strings.Contains(c.rca[2][0], "Answer again for the same investigation") {
				t.Errorf("prompt %q", c.rca[2][0])
			}
			eq(t, "howToFix", st(c.kube.only(ns))["howToFix"], realFix)
			eq(t, "line", c.loggedPart("correction patch not used "+p.why), 1)
			eq(t, "no value", c.loggedPart("s3cr3t"), 0)
		})
	}
}

// When the whole report is no better either, the incident closes: no fourth call.
func TestACorrectionPatchAndAReportThatBothFail(t *testing.T) {
	c := patchCase(t, "nothing")
	c.rcaRun = func(n int) (string, error) {
		if n == 1 {
			return "nothing", nil
		}
		return answer(block(withScript("verify", badVerify))), nil
	}
	c.fire(fireOpt{})
	eq(t, "calls", len(c.rca), 3)
	s := st(c.kube.only(ns))
	eq(t, "state", s["state"], "Closed")
	if !strings.Contains(pyfmtStr(s["error"]), "sent back twice") {
		t.Errorf("error %q", s["error"])
	}
}

// A patch call answered with an HTTP error status is followed, once, by the request for the whole
// report: what refuses a patch may pass a report. The log names the status and quotes nothing.
// MUTATION: ending the correction at the failed patch call, or not logging it, fails this.
func TestARefusedPatchCallAsksForTheWholeReport(t *testing.T) {
	for code, class := range map[int]string{400: "HTTP status 400", 422: "HTTP status 422", 503: "HTTP status 503"} {
		t.Run(class, func(t *testing.T) {
			c := patchCase(t, "")
			corrected := c.rcaRun
			c.rcaRun = func(n int) (string, error) {
				if n == 1 {
					return "", &httpx.StatusError{Code: code, Body: "s3cr3t"}
				}
				return corrected(n)
			}
			c.fire(fireOpt{})
			if len(c.rca) != 3 {
				t.Fatalf("calls %d, want 3", len(c.rca))
			}
			eq(t, "thread", c.rca[2][1], c.rca[0][1])
			if !strings.Contains(c.rca[2][0], "Answer again for the same investigation") {
				t.Errorf("prompt %q", c.rca[2][0])
			}
			s := st(c.kube.only(ns))
			eq(t, "state", s["state"], "Open")
			eq(t, "howToFix", s["howToFix"], realFix)
			eq(t, "line", c.loggedPart("correction patch call failed ("+class+"); asking for the whole report"), 1)
			eq(t, "no value", c.loggedPart("s3cr3t"), 0)
		})
	}
}

// Any other failed patch call is not followed by another, and the log says that it was the patch.
// MUTATION: asking for the whole report after every failed patch call fails this.
func TestAPatchCallWithoutAnAnswerAsksNothingMore(t *testing.T) {
	for _, err := range []error{syscall.ECONNREFUSED, errors.New("x: read timed out (read timeout=15m0s)")} {
		class := failureReason(err)
		t.Run(class, func(t *testing.T) {
			c := patchCase(t, "")
			corrected := c.rcaRun
			c.rcaRun = func(n int) (string, error) {
				if n == 1 {
					return "", err
				}
				return corrected(n)
			}
			c.fire(fireOpt{})
			eq(t, "calls", len(c.rca), 2)
			s := st(c.kube.only(ns))
			eq(t, "state", s["state"], "Closed")
			if e := pyfmtStr(s["error"]); !strings.Contains(e, "sent back once") || !strings.Contains(e, "its call failed ("+class+")") {
				t.Errorf("error %q", e)
			}
			eq(t, "line", c.loggedPart("correction patch call failed ("+class+"); not asking again"), 1)
		})
	}
}

// A patch call the timeout cuts is the last one, and its slot is free after.
func TestAPatchCallPastTheTimeoutAsksNothingMore(t *testing.T) {
	c := patchCase(t, "")
	c.w.cfg.AnalysisTimeout = 50 * time.Millisecond
	c.w.analyze = func(ctx context.Context, prompt, contextID string) (string, []report.ToolResult, error) {
		c.rca = append(c.rca, [2]string{prompt, contextID})
		if len(c.rca) == 1 {
			return answer(block(withScript("verify", badVerify))), nil, nil
		}
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
	c.fire(fireOpt{})
	eq(t, "calls", len(c.rca), 2)
	if e := pyfmtStr(st(c.kube.only(ns))["error"]); !strings.Contains(e, "its call failed (timed out after 50ms)") {
		t.Errorf("error %q", e)
	}
	eq(t, "slots held", len(c.w.slots), 0)
}

// After a shutdown nothing more is asked, whatever the patch call came back with.
// MUTATION: looking at the error alone and not at the context fails this.
func TestAShutdownInAPatchCallAsksNothingMore(t *testing.T) {
	c := patchCase(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	corrected := c.rcaRun
	c.rcaRun = func(n int) (string, error) {
		if n == 1 {
			cancel()
			return "", &httpx.StatusError{Code: 503}
		}
		return corrected(n)
	}
	first := c.w.analysis(ctx, ns, "inc", "p", "id")
	r := c.w.correction(ctx, ns, "inc", first)
	eq(t, "calls", len(c.rca), 2)
	eq(t, "howToFix", r.st["howToFix"], nil)
	eq(t, "slots held", len(c.w.slots), 0)
}

// The most calls one analysis makes: the first, its retries, the patch and the whole report.
// MUTATION: asking again after the request for the whole report failed fails this.
func TestTheMostCallsOfOneAnalysis(t *testing.T) {
	c, slept := retrying(t)
	c.w.cfg.CorrectionPatch = true
	c.rcaRun = func(n int) (string, error) {
		if n == 2 {
			return answer(block(withScript("verify", badVerify))), nil
		}
		return "", &httpx.StatusError{Code: 503}
	}
	c.fire(fireOpt{})
	eq(t, "calls", len(c.rca), 1+c.w.cfg.AnalysisRetries+2)
	eq(t, "waits", *slept, []time.Duration{2 * time.Minute, 4 * time.Minute})
	s := st(c.kube.only(ns))
	eq(t, "state", s["state"], "Closed")
	if e := pyfmtStr(s["error"]); !strings.Contains(e, "sent back twice") || !strings.Contains(e, "its call failed (HTTP status 503)") {
		t.Errorf("error %q", e)
	}
}

// The span counts the correction calls, not the turns.
// MUTATION: counting a patch and the whole report after it as one fails this.
func TestTheSpanCountsTheCorrectionCalls(t *testing.T) {
	for name, p := range map[string]struct{ patch, calls string }{
		"merged":   {patch(map[string]any{"verify": goodVerify}), "1"},
		"not used": {"nothing", "2"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := tracingtest.Install(t)
			patchCase(t, p.patch).fire(fireOpt{})
			eq(t, "corrections", attrOf(rec.One("incident.analyze"), "incident.analysis.corrections"), p.calls)
		})
	}
}

// A reanalysis is corrected by a patch as a first analysis is, in the reanalysis' own thread.
func TestAReanalysisIsCorrectedByAPatch(t *testing.T) {
	c := patchCase(t, patch(map[string]any{"verify": goodVerify}))
	c.analyzedIncident("Open")
	c.kube.writeSpec(ns, incName, map[string]any{"reanalysis": map[string]any{"feedback": "f"}})
	if err := c.reanalyze(); err != nil {
		t.Fatal(err)
	}
	eq(t, "calls", len(c.rca), 2)
	eq(t, "thread", c.rca[1][1], c.rca[0][1])
	s := st(c.kube.get(ns, incName))
	eq(t, "state", s["state"], "Open")
	fix, _ := s["howToFix"].(map[string]any)
	eq(t, "verify", fix["verify"], goodVerify)
	eq(t, "apply", fix["apply"], realFix["apply"])
}

// A tenant's applyAction outside the namespace is patched together with apply, in confined calls; an
// applyAction alone, or one that still leaves the namespace, is not taken.
// MUTATION: taking an applyAction without its apply, or not confining the merged answer, fails this.
func TestATenantsActionIsPatchedWithItsApply(t *testing.T) {
	act := func(namespace string) map[string]any {
		return map[string]any{"verb": "delete", "apiVersion": "v1", "resource": "pods", "namespace": namespace, "name": "web-1"}
	}
	fix := func(namespace string) map[string]any {
		return map[string]any{"precondition": how["precondition"], "apply": how["apply"], "verify": how["verify"], "applyAction": act(namespace)}
	}
	for name, p := range map[string]struct {
		patch map[string]any
		calls int
		line  string
	}{
		"both":          {map[string]any{"apply": how["apply"], "applyAction": act(tenant)}, 2, "correction patch merged (changed: applyAction)"},
		"action alone":  {map[string]any{"applyAction": act(tenant)}, 3, "correction patch not used (apply: not given although applyAction changes)"},
		"still outside": {map[string]any{"apply": how["apply"], "applyAction": act("team-c")}, 3, "correction patch not used (howToFix: outside the incident's namespace)"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newScopedCase(t)
			c.w.cfg.CorrectionPatch = true
			answers := []string{answer(block(fix("team-b"))), patch(p.patch), answer(block(fix(tenant)))}
			c.w.scoped = func(_ context.Context, prompt, _ string, s Scope) (string, []report.ToolResult, error) {
				c.scopedCalls = append(c.scopedCalls, scopedCall{prompt, s})
				return answers[len(c.scopedCalls)-1], nil, nil
			}
			c.fireTenant(nil)
			eq(t, "calls", len(c.scopedCalls), p.calls)
			eq(t, "plain calls", len(c.rca), 0)
			for _, call := range c.scopedCalls {
				eq(t, "scope", call.scope.Namespace, tenant)
			}
			if got := c.scopedCalls[1].prompt; !strings.HasPrefix(got, "SCOPE: ") || !strings.Contains(got, "Do not write the report again") {
				t.Errorf("prompt %q", got)
			}
			eq(t, "line", c.loggedPart(p.line), 1)
			eq(t, "no namespace", c.loggedPart("team-c"), 0)
			stored, _ := st(c.kube.only(tenant))["howToFix"].(map[string]any)
			eq(t, "apply", stored["apply"], how["apply"])
			eq(t, "applyAction", stored["applyAction"], act(tenant))
		})
	}
}

// apply and its rollback are patched in one answer; apply alone, beside a rollback that was written
// for the earlier apply, is not taken. A merged report says that its scripts were corrected.
// MUTATION: not asking for rollback beside apply, or keeping the old one, fails this; so does
// dropping the missingContext line.
func TestAPatchOfApplyNeedsItsRollback(t *testing.T) {
	const oldBack = "#!/usr/bin/env bash\nkubectl set image deployments.apps/web -n shop web=reg/web:1.0\n"
	const newBack = "#!/usr/bin/env bash\nkubectl set image deployments.apps/web -n shop web=reg/web:1.1\n"
	broken := withScript("apply", "kubectl delete nodes.core n1\n")
	broken["rollback"] = oldBack
	fixed := withScript("rollback", newBack)
	for name, p := range map[string]struct {
		patch map[string]any
		calls int
		line  string
		said  bool
	}{
		"both":        {map[string]any{"apply": fixed["apply"], "rollback": newBack}, 2, "correction patch merged (changed: apply, rollback)", true},
		"apply alone": {map[string]any{"apply": fixed["apply"]}, 3, "correction patch not used (rollback: not given although apply changes)", false},
	} {
		t.Run(name, func(t *testing.T) {
			c := patchCase(t, "")
			c.rcaRun = func(n int) (string, error) {
				return []string{answer(block(broken)), patch(p.patch), answer(block(fixed))}[n], nil
			}
			c.fire(fireOpt{})
			eq(t, "calls", len(c.rca), p.calls)
			eq(t, "line", c.loggedPart(p.line), 1)
			s := st(c.kube.only(ns))
			stored, _ := s["howToFix"].(map[string]any)
			eq(t, "apply", stored["apply"], fixed["apply"])
			eq(t, "rollback", stored["rollback"], newBack)
			eq(t, "said", strings.Contains(fmt.Sprint(s["missingContext"]), applyCorrected), p.said)
		})
	}
}

// The prompt says which fields go together, in both directions.
func TestThePatchPromptSaysWhatGoesTogether(t *testing.T) {
	p := PatchPrompt([]string{"x"})
	for _, want := range []string{"When you change apply, give applyAction and rollback too", "when you change applyAction, give apply too"} {
		if !strings.Contains(p, want) {
			t.Errorf("the prompt does not say %q", want)
		}
	}
}

// With the patch form off, and for a first answer without a report, the whole report is asked for.
// MUTATION: ignoring CorrectionPatch, or patching nothing, fails this.
func TestTheWholeReportIsAskedWhereNoPatchApplies(t *testing.T) {
	for name, set := range map[string]struct {
		on    bool
		first string
	}{
		"switched off": {false, answer(block(withScript("verify", badVerify)))},
		"no report":    {true, "prose without a block"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCase(t)
			c.w.cfg.CorrectionPatch = set.on
			c.rcaRun = func(n int) (string, error) {
				if n == 0 {
					return set.first, nil
				}
				return answer(block(realFix)), nil
			}
			c.fire(fireOpt{})
			eq(t, "calls", len(c.rca), 2)
			if !strings.HasPrefix(c.rca[1][0], "Your answer cannot be stored") || strings.Contains(c.rca[1][0], "Do not write the report again") {
				t.Errorf("prompt %q", c.rca[1][0])
			}
			eq(t, "howToFix", st(c.kube.only(ns))["howToFix"], realFix)
		})
	}
}

// What each problem asks to have corrected.
// MUTATION: leaving applyAction or rollback out beside apply, or naming the namespace, fails this.
func TestWhatAProblemAsksFor(t *testing.T) {
	asked, rules := unusable([]string{"apply missing", "verify over 16384 characters"})
	eq(t, "asked", asked, []string{"apply", "applyAction", "rollback", "verify"})
	eq(t, "rules", rules, []string{"apply: missing", "verify: over 16384 characters"})
	asked, rules = unusable([]string{"howToFix reads or changes outside namespace team-a (verify names namespace x); it may touch only that namespace"})
	eq(t, "whole", len(asked), 5)
	eq(t, "no namespace", rules, []string{"howToFix: outside the incident's namespace"})
}

// apply and its applyAction are patched in one answer; apply alone, beside an applyAction, is not
// taken.
// MUTATION: merging apply and leaving the old applyAction beside it fails this.
func TestAPatchOfApplyNeedsItsAction(t *testing.T) {
	act := func(name string) map[string]any {
		return map[string]any{"verb": "delete", "apiVersion": "v1", "resource": "pods", "namespace": "shop", "name": name}
	}
	broken := withScript("apply", "kubectl delete nodes.core n1\n")
	broken["applyAction"] = act("web-1")
	fixed := withScript("apply", "kubectl delete pods web-2 -n shop\n")
	fixed["applyAction"] = act("web-2")
	for name, p := range map[string]struct {
		patch map[string]any
		calls int
	}{
		"both":        {map[string]any{"apply": fixed["apply"], "applyAction": fixed["applyAction"]}, 2},
		"apply alone": {map[string]any{"apply": fixed["apply"]}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCase(t)
			c.w.cfg.CorrectionPatch = true
			c.rcaRun = func(n int) (string, error) {
				switch n {
				case 0:
					return answer(block(broken)), nil
				case 1:
					return patch(p.patch), nil
				}
				return answer(block(fixed)), nil
			}
			c.fire(fireOpt{})
			eq(t, "calls", len(c.rca), p.calls)
			stored, _ := st(c.kube.only(ns))["howToFix"].(map[string]any)
			action, _ := stored["applyAction"].(map[string]any)
			eq(t, "apply", stored["apply"], fixed["apply"])
			eq(t, "applyAction", action["name"], "web-2")
		})
	}
}
