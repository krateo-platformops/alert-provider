package compare

import (
	"strings"
	"testing"
)

// The scripts of an incident stay out of the comparison prompt: with ten open incidents they took the call from 39 s to
// 141 s on an own model, and the verdict is decided by the root cause. The root cause stays.
// MUTATION: putting the script loop back in incidentBlock fails the first check.
func TestThePromptCarriesNoScripts(t *testing.T) {
	inc := map[string]any{
		"metadata": map[string]any{"name": "i-1", "creationTimestamp": "2026-12-24T10:00:00Z"},
		"status": map[string]any{"state": "Open",
			"rootCause": map[string]any{"statement": "the image tag does not exist"},
			"howToFix": map[string]any{"precondition": "kubectl get pod SCRIPT-PRE", "apply": "kubectl set image SCRIPT-APPLY",
				"verify": "kubectl rollout status SCRIPT-VERIFY"}}}
	p := Prompt(Alert{Name: "a", Where: "1=1"}, []map[string]any{inc}, nil)
	for _, s := range []string{"SCRIPT-PRE", "SCRIPT-APPLY", "SCRIPT-VERIFY", "```bash"} {
		if strings.Contains(p, s) {
			t.Errorf("the prompt carries %q: %s", s, p)
		}
	}
	if !strings.Contains(p, "the image tag does not exist") {
		t.Errorf("the root cause is gone: %s", p)
	}
}

func TestTheDefaultNumberOfCandidatesIsTen(t *testing.T) {
	if DefaultMaxCandidates != 10 {
		t.Errorf("DefaultMaxCandidates = %d, want 10", DefaultMaxCandidates)
	}
}
