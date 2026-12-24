package compare

import (
	"fmt"
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/golden"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// alertOf is the Alert the reconcile passes for a CR, read as Python's prompt reads it.
func alertOf(cr map[string]any) Alert {
	meta, _ := cr["metadata"].(map[string]any)
	spec, _ := cr["spec"].(map[string]any)
	str := func(k string) string {
		if v, ok := spec[k]; ok && pyfmt.Truthy(v) {
			return pyfmt.Str(v)
		}
		return ""
	}
	a := Alert{Name: meta["name"].(string), DisplayName: str("displayName"), Interval: str("interval"),
		ThresholdType: str("thresholdType"), Description: str("message"), Threshold: "1"}
	if v, ok := spec["where"]; ok {
		a.Where = pyfmt.Str(v)
	}
	if v, ok := spec["threshold"]; ok {
		a.Threshold = pyfmt.Str(v)
	}
	return a
}

// withoutScripts is the golden prompt (written by the Python controller this provider replaced) with the one thing 0.2.114
// changed taken out of it: each incident's script blocks, as they were formatted then (script name, a bash fence, the text cut
// at 1500 characters, the closing fence). Nothing else of the golden text is touched, so the test below still holds the rest
// of the prompt to the Python text, byte for byte.
func withoutScripts(t *testing.T, prompt string, incidents []map[string]any) string {
	t.Helper()
	for _, inc := range incidents {
		st, _ := inc["status"].(map[string]any)
		how, _ := st["howToFix"].(map[string]any)
		for _, sc := range []string{"precondition", "apply", "verify"} {
			text, _ := how[sc].(string)
			if pyfmt.Strip(text) == "" {
				continue
			}
			block := "\n" + fmt.Sprintf("%s:\n```bash\n%s\n```", sc, cut(text, 1500))
			if !strings.Contains(prompt, block) {
				t.Fatalf("the golden prompt does not hold the %s block of an incident:\n%s", sc, block)
			}
			prompt = strings.Replace(prompt, block, "", 1)
		}
	}
	return prompt
}

// pythonInstruction is how the golden prompts end, as the Python controller wrote them; 0.2.115 replaced it with Instruction.
const pythonInstruction = "Answer with only a JSON object: " +
	`{"match": <incident number>, "reason": "<one sentence>"}. "match" is the newest incident ` +
	"whose root cause produces any of these records, or null when none of them does."

// The golden file is the record of the move from Python to Go; no Python code compares incidents any more. The expected text
// is the golden one without the script blocks (see withoutScripts) and with the new closing instruction: the difference
// between the old and the new prompt is exactly those two.
// MUTATION: putting a script, or any other text, back or taking more out fails the cases that carry scripts and the check
// that the difference is non-empty.
func TestPromptMatchesPython(t *testing.T) {
	withScripts := 0
	for i, c := range golden.Load(t, "testdata/prompt.json.gz") {
		var incidents []map[string]any
		for _, inc := range c["incidents"].([]any) {
			incidents = append(incidents, inc.(map[string]any))
		}
		var rows []Row
		for _, r := range c["rows"].([]any) {
			pair := r.([]any)
			n, _ := pair[1].(interface{ Int64() (int64, error) }).Int64()
			rows = append(rows, Row{Record: pair[0].(string), Count: int(n)})
		}
		want := withoutScripts(t, c["prompt"].(string), incidents)
		if !strings.HasSuffix(want, pythonInstruction) {
			t.Fatalf("case %d: the golden prompt does not end with the Python instruction", i)
		}
		want = strings.TrimSuffix(want, pythonInstruction) + Instruction
		if want != c["prompt"] {
			withScripts++
		}
		if got := Prompt(alertOf(c["alert"].(map[string]any)), incidents, rows); got != want {
			t.Errorf("case %d:\n got %q\nwant %q", i, got, want)
		}
	}
	if withScripts == 0 {
		t.Error("no golden case carries a script block: the removal is not exercised")
	}
}

func TestVerdictMatchesPython(t *testing.T) {
	for i, c := range golden.Load(t, "testdata/verdict.json") {
		var names []string
		for _, n := range c["names"].([]any) {
			names = append(names, n.(string))
		}
		match, reason, err := ParseVerdict(c["text"].(string), names)
		if want, ok := c["error"]; ok {
			if err == nil || err.Error() != want {
				t.Errorf("case %d (%q): err %v, want %q", i, c["text"], err, want)
			}
			continue
		}
		wantMatch, _ := c["match"].(string)
		if err != nil || match != wantMatch || reason != c["reason"] {
			t.Errorf("case %d (%q): got (%q, %q, %v), want (%q, %q)", i, c["text"], match, reason, err, wantMatch, c["reason"])
		}
	}
}
