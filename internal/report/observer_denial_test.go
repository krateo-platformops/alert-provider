package report

import (
	"strings"
	"testing"
)

// The observer role no longer reads Secrets, so an analysis that asks for one is refused, and the
// refusal must show in the report: the retrieval is recorded as denied, the confidence the agent
// declared is cut to the ceiling, and the first line of missingContext says the k8s reads were
// refused. The refusal is worded as the apiserver words it for the caller's certificate (the user
// is the CN, not a system:serviceaccount name), whether the tool flagged the call as failed or
// returned the text as a result.
func TestARefusedSecretReadIsRecordedAndBoundsConfidence(t *testing.T) {
	answer := "Root cause.\n\n```json\n" + `{"sources":[{"type":"object","ref":"v1/pods/shop/web","excerpt":"CrashLoopBackOff"}],` +
		`"rootCause":{"statement":"The credential changed.","confidence":0.95}}` + "\n```"
	refusal := `secrets "db" is forbidden: User "krateo-alert-provider" cannot get resource "secrets" in API group "" in the namespace "shop"`
	for name, ledger := range map[string][]ToolResult{
		"flagged failed": {{Name: "k8s_get_resource_yaml", Payload: refusal, Failed: true}},
		"returned text":  {{Name: "k8s_get_resource_yaml", Payload: refusal}},
	} {
		_, v2 := Parse(answer, ledger)
		rc, _ := v2["rootCause"].(map[string]any)
		if got := rc["confidence"]; got != "0.4" {
			t.Errorf("%s: confidence = %v, want 0.4", name, got)
		}
		ev, _ := v2["evidence"].(map[string]any)
		if ev["coverage"] != "degraded" {
			t.Errorf("%s: coverage = %v, want degraded", name, ev["coverage"])
		}
		mc, _ := v2["missingContext"].([]string)
		if len(mc) == 0 || !strings.Contains(mc[0], "Forbidden") {
			t.Errorf("%s: missingContext = %v, want a first line about the refusal", name, mc)
		}
	}
}
