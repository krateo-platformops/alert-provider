package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

// modelNamespaceEnv is COMPARE_MODEL_NAMESPACE as the Deployment carries it, "absent" without it.
func modelNamespaceEnv(t *testing.T, args ...string) string {
	t.Helper()
	dep, _ := render(t, args...)
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		if e.Name == "COMPARE_MODEL_NAMESPACE" {
			return e.Value
		}
	}
	return "absent"
}

// readsModel is whether a rule reaches a ModelConfig or a Secret.
func readsModel(r rbacv1.PolicyRule) bool {
	return slices.Contains(r.Resources, "modelconfigs") || slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "*")
}

// Empty, and the release namespace by name, render what a release without the value renders.
// MUTATION: the variable, or the shorter Role, rendered for the release namespace fails this.
func TestTheReleaseNamespaceForTheModelChangesNothing(t *testing.T) {
	secret := []string{"--set", "config.compareModelSecretName=model-key"}
	want := renderDocs(t, secret...)
	for _, v := range []string{"", "krateo-system"} {
		args := append(slices.Clone(secret), "--set", "config.compareModelNamespace="+v)
		if got := renderDocs(t, args...); !reflect.DeepEqual(got, want) {
			t.Errorf("config.compareModelNamespace=%q renders something else than the chart without it", v)
		}
		if got := modelNamespaceEnv(t, args...); got != "absent" {
			t.Errorf("config.compareModelNamespace=%q: COMPARE_MODEL_NAMESPACE = %q, want none", v, got)
		}
	}
}

// With another namespace the pod gets its name, the pod's Role loses the two rules that read the
// model and nothing else, no Secret right is left even with compareModelSecretName set, and nothing
// is rendered in the other namespace.
// MUTATION: either rule left in the Role, a missing variable, or a Role made there fails this.
func TestTheModelInAnotherNamespace(t *testing.T) {
	args := []string{"--set", "config.compareModelSecretName=model-key,config.compareModelNamespace=krateo-assistants"}
	if got := modelNamespaceEnv(t, args...); got != "krateo-assistants" {
		t.Errorf("COMPARE_MODEL_NAMESPACE = %q, want krateo-assistants", got)
	}
	before, _, clusterBefore, err := renderNamespacedRBAC(t, "krateo-system", "--set", "config.compareModelSecretName=model-key")
	if err != nil {
		t.Fatal(err)
	}
	roles, _, cluster, err := renderNamespacedRBAC(t, "krateo-system", args...)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(before[podRole].Rules); n < 3 || !slices.ContainsFunc(before[podRole].Rules, readsModel) {
		t.Fatalf("control: the Role of the default (%d rules) has no rule that reads the model", n)
	}
	want := slices.DeleteFunc(slices.Clone(before[podRole].Rules), readsModel)
	if got := roles[podRole].Rules; !reflect.DeepEqual(got, want) {
		t.Errorf("the pod's Role = %+v\nwant the default's without the model's rules: %+v", got, want)
	}
	if p := secretProblems(roles[podRole].Rules, nil); len(p) > 0 {
		t.Errorf("the pod's Role still touches Secrets: %v", p)
	}
	if !slices.Equal(cluster, clusterBefore) {
		t.Errorf("cluster-wide roles = %v, want %v", cluster, clusterBefore)
	}
	docs := renderDocs(t, args...)
	if n := len(renderDocs(t)); len(docs) != n {
		t.Errorf("%d objects rendered, want %d as without the value", len(docs), n)
	}
	for _, d := range docs {
		meta, _ := d["metadata"].(map[string]any)
		if ns := fmt.Sprint(meta["namespace"]); strings.Contains(ns, "assistants") {
			t.Errorf("%v %v is rendered in %s", d["kind"], meta["name"], ns)
		}
	}
}

func TestTheSchemaRefusesAMalformedModelNamespace(t *testing.T) {
	for _, bad := range []string{"Not_A_Name", "has space", "-lead", "a/b", "a.b", strings.Repeat("a", 64)} {
		if _, _, _, err := renderNamespacedRBAC(t, "krateo-system", "--set-string", "config.compareModelNamespace="+bad); err == nil {
			t.Errorf("config.compareModelNamespace=%q was accepted", bad)
		}
	}
}
