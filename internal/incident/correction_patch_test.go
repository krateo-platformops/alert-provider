package incident

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/httpx"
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
			eq(t, "calls", len(c.rca), 3)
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
	if !strings.Contains(pyfmtStr(s["error"]), "sent back once") {
		t.Errorf("error %q", s["error"])
	}
}

// A patch call that fails is not followed by another.
func TestAFailedPatchCallAsksNothingMore(t *testing.T) {
	c := patchCase(t, "")
	c.rcaRun = func(n int) (string, error) {
		if n == 0 {
			return answer(block(withScript("verify", badVerify))), nil
		}
		return "", &httpx.StatusError{Code: 503}
	}
	c.fire(fireOpt{})
	eq(t, "calls", len(c.rca), 2)
	if e := pyfmtStr(st(c.kube.only(ns))["error"]); !strings.Contains(e, "its call failed (HTTP status 503)") {
		t.Errorf("error %q", e)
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
// MUTATION: leaving applyAction out beside apply, or naming the namespace, fails this.
func TestWhatAProblemAsksFor(t *testing.T) {
	asked, rules := unusable([]string{"apply missing", "verify over 16384 characters"})
	eq(t, "asked", asked, []string{"apply", "applyAction", "verify"})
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
