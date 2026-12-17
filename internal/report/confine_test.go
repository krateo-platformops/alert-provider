package report

import (
	"reflect"
	"strings"
	"testing"
)

func TestConfineKeepsOnlyTheNamespace(t *testing.T) {
	v2 := map[string]any{
		"analyzedResources": []map[string]any{
			{"gvr": "v1/pods", "name": "a", "namespace": "t"},
			{"gvr": "v1/pods", "name": "b", "namespace": "other"},
			{"gvr": "v1/nodes", "name": "n", "namespace": ""},
		},
		"sources": []map[string]any{
			{"type": "object", "ref": "v1/pods/other/b"},
			{"type": "logs", "ref": "what was searched"},
			{"type": "object", "ref": "v1/pods/t/a"},
		},
		"reasoningTrace": []map[string]any{{"step": 1, "statement": "s", "evidenceRefs": []int{0, 1, 2}}},
		"rootCause": map[string]any{"statement": "x", "ownerEvidence": []map[string]any{
			{"kind": "config", "ref": "/ConfigMap/other/c"}, {"kind": "config", "ref": "/ConfigMap/t/c"}, {"kind": "trace", "ref": "abc"}}},
		"howToFix": map[string]any{"precondition": "kubectl get pod a -n t", "apply": "true", "verify": "true"},
	}
	dropped, problems := Confine(v2, "t")
	if len(dropped) != 4 || len(problems) != 0 {
		t.Fatalf("dropped %v problems %v", dropped, problems)
	}
	if got := v2["analyzedResources"].([]map[string]any); len(got) != 1 || got[0]["name"] != "a" {
		t.Errorf("analyzedResources %v", got)
	}
	if got := v2["sources"].([]map[string]any); len(got) != 2 || got[1]["ref"] != "v1/pods/t/a" {
		t.Errorf("sources %v", got)
	}
	if got := v2["reasoningTrace"].([]map[string]any)[0]["evidenceRefs"]; !reflect.DeepEqual(got, []int{0, 1}) {
		t.Errorf("evidenceRefs %v", got)
	}
	if got := v2["rootCause"].(map[string]any)["ownerEvidence"].([]map[string]any); len(got) != 2 {
		t.Errorf("ownerEvidence %v", got)
	}
	if v2["howToFix"] == nil {
		t.Error("a howToFix inside the namespace was dropped")
	}
	if mc := v2["missingContext"].([]string); !strings.Contains(mc[0], "outside namespace t") {
		t.Errorf("missingContext %v", mc)
	}
}

func TestConfineRefusesAFixOutsideTheNamespace(t *testing.T) {
	for what, fix := range map[string]map[string]any{
		"other namespace":  {"precondition": "kubectl get pods -n other"},
		"long flag":        {"verify": "kubectl get pods --namespace=other"},
		"all namespaces":   {"precondition": "kubectl get pods -A"},
		"long all":         {"apply": "kubectl get pods --all-namespaces"},
		"rollback":         {"rollback": "kubectl -n other delete pod x"},
		"joined flag":      {"precondition": "kubectl get pods -nother"},
		"action elsewhere": {"applyAction": map[string]any{"verb": "patch", "namespace": "other"}},
		"cluster action":   {"applyAction": map[string]any{"verb": "patch"}},
	} {
		v2 := map[string]any{"howToFix": fix}
		_, problems := Confine(v2, "t")
		if v2["howToFix"] != nil || len(problems) != 1 {
			t.Errorf("%s: howToFix %v problems %v", what, v2["howToFix"], problems)
		}
	}
	for what, fix := range map[string]map[string]any{
		"short flag":  {"precondition": "kubectl get pods -n t"},
		"long flag":   {"precondition": "kubectl get pods --namespace t"},
		"equals":      {"precondition": "kubectl get pods --namespace=t"},
		"no flag":     {"precondition": "kubectl get pod a -o json | jq -r .status"},
		"action here": {"applyAction": map[string]any{"verb": "patch", "namespace": "t"}},
	} {
		v2 := map[string]any{"howToFix": fix}
		if _, problems := Confine(v2, "t"); v2["howToFix"] == nil || len(problems) != 0 {
			t.Errorf("%s dropped: %v", what, problems)
		}
	}
}
