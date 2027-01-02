package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

const (
	podRole       = "krateo-alert-provider"
	bootstrapRole = "krateo-alert-provider-bootstrap"
	tokenSecret   = "hyperdx-api-token"
)

// secretAllowed is whether the rules let a request with verb on the Secret called name through, as
// the RBAC authorizer decides it: a rule with resourceNames matches only a request that names an
// object in the list (so none for a list, a watch or a create, which carry no name), and a rule
// without them matches any name. name "" is a request with no name.
func secretAllowed(rules []rbacv1.PolicyRule, verb, name string) bool {
	for _, r := range rules {
		if !anyOf(r.APIGroups, func(g string) bool { return g == "" || g == "*" }) ||
			!anyOf(r.Resources, func(x string) bool { return x == "secrets" || x == "*" }) ||
			!anyOf(r.Verbs, func(v string) bool { return v == verb || v == "*" }) {
			continue
		}
		if len(r.ResourceNames) == 0 || (name != "" && slices.Contains(r.ResourceNames, name)) {
			return true
		}
	}
	return false
}

var secretVerbs = []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}

// secretProblems is every right of rules on a Secret outside the allowed set: allow maps a verb to
// the one name it may be used on. It names each one, so a test can both assert none and prove that a
// mutated role is caught.
func secretProblems(rules []rbacv1.PolicyRule, allow map[string]string) []string {
	var out []string
	for _, verb := range secretVerbs {
		for _, name := range []string{"", tokenSecret, "model-key", "some-other-secret", "kube-root-ca.crt"} {
			want := allow[verb] != "" && allow[verb] == name
			if got := secretAllowed(rules, verb, name); got != want {
				out = append(out, fmt.Sprintf("%s on the Secret %q: allowed = %v, want %v", verb, name, got, want))
			}
		}
	}
	return out
}

func TestTheSecretMatcher(t *testing.T) {
	named := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"a"}}}
	open := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}
	if !secretAllowed(named, "get", "a") || secretAllowed(named, "get", "b") || secretAllowed(named, "get", "") || secretAllowed(named, "list", "a") {
		t.Error("a rule with resourceNames must match its names, for its verbs, and no unnamed request")
	}
	if !secretAllowed(open, "get", "b") || !secretAllowed(open, "get", "") {
		t.Error("a rule without resourceNames must match any name")
	}
	namedProbe := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"model-key"}}}
	openProbe := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}
	if p := secretProblems(namedProbe, map[string]string{"get": "model-key"}); len(p) != 0 {
		t.Errorf("get on model-key alone was reported: %v", p)
	}
	if p := secretProblems(openProbe, map[string]string{"get": "model-key"}); len(p) == 0 {
		t.Error("get on every Secret was not reported")
	}
}

// The pod holds no Secret right by default, and with config.compareModelSecretName exactly one:
// get on that name. Nothing else, list, watch and every write included.
// MUTATION: a rule on secrets without resourceNames, or a verb besides get, fails this.
func TestThePodReadsOneNamedKeySecretAtMost(t *testing.T) {
	roles, _, _, err := renderNamespacedRBAC(t, "krateo-system")
	if err != nil {
		t.Fatal(err)
	}
	if p := secretProblems(roles[podRole].Rules, nil); len(p) > 0 {
		t.Errorf("the pod's Role touches Secrets by default: %v", p)
	}
	roles, _, _, err = renderNamespacedRBAC(t, "krateo-system", "--set", "config.compareModelSecretName=model-key")
	if err != nil {
		t.Fatal(err)
	}
	if p := secretProblems(roles[podRole].Rules, map[string]string{"get": "model-key"}); len(p) > 0 {
		t.Errorf("with compareModelSecretName=model-key the pod's Role differs from get on that name alone: %v", p)
	}
	if !secretAllowed(roles[podRole].Rules, "get", "model-key") {
		t.Error("the named key Secret is not readable")
	}
}

// The mutation, run: the same checker reports a Role whose Secret rule lost its names.
func TestTheCheckerCatchesAMissingResourceNames(t *testing.T) {
	roles, _, _, err := renderNamespacedRBAC(t, "krateo-system", "--set", "config.compareModelSecretName=model-key")
	if err != nil {
		t.Fatal(err)
	}
	mutated := slices.Clone(roles[podRole].Rules)
	for i := range mutated {
		if slices.Contains(mutated[i].Resources, "secrets") {
			mutated[i].ResourceNames = nil
		}
	}
	if p := secretProblems(mutated, map[string]string{"get": "model-key"}); len(p) == 0 {
		t.Error("a Role whose Secret rule lost its resourceNames passed the check")
	}
}

// The key-bootstrap Job runs as its own ServiceAccount, which may patch the one Secret it fills and
// does nothing else with Secrets (no get, update, create, list, watch, delete). The pod keeps its own.
// MUTATION: the Job on the pod's ServiceAccount, a verb besides patch, or a missing resourceNames fails this.
func TestTheBootstrapJobPatchesItsOneSecret(t *testing.T) {
	roles, bindings, _, err := renderNamespacedRBAC(t, "krateo-system")
	if err != nil {
		t.Fatal(err)
	}
	if p := secretProblems(roles[bootstrapRole].Rules, map[string]string{"patch": tokenSecret}); len(p) > 0 {
		t.Errorf("the bootstrap Role is not patch on %s alone: %v", tokenSecret, p)
	}
	if !secretAllowed(roles[bootstrapRole].Rules, "patch", tokenSecret) {
		t.Errorf("the bootstrap Role cannot patch %s", tokenSecret)
	}
	for _, r := range roles[bootstrapRole].Rules {
		if !slices.Contains(r.Resources, "secrets") {
			t.Errorf("the bootstrap Role grants more than Secrets: %+v", r)
		}
	}
	b := bindings[bootstrapRole]
	if len(b.Subjects) != 1 || b.Subjects[0].Kind != "ServiceAccount" || b.Subjects[0].Name != bootstrapRole || b.Subjects[0].Namespace != "krateo-system" {
		t.Errorf("binding subjects = %+v, want the bootstrap ServiceAccount alone", b.Subjects)
	}
	dep, job := render(t)
	if got := job.Spec.Template.Spec.ServiceAccountName; got != bootstrapRole {
		t.Errorf("the Job runs as %q, want %q", got, bootstrapRole)
	}
	// The Job stands beside its ServiceAccount and fills the Secret of the same namespace.
	// MUTATION: a fixed namespace in bootstrap-job.yaml fails this.
	_, elsewhere := render(t, "--namespace", "elsewhere")
	if elsewhere.Namespace != "elsewhere" || !slices.ContainsFunc(elsewhere.Spec.Template.Spec.Containers[0].Env, func(e corev1.EnvVar) bool { return e.Name == "NAMESPACE" && e.Value == "elsewhere" }) {
		t.Errorf("the Job of a release in elsewhere is in %q with env %+v", elsewhere.Namespace, elsewhere.Spec.Template.Spec.Containers[0].Env)
	}
	if got := dep.Spec.Template.Spec.ServiceAccountName; got != podRole {
		t.Errorf("the pod runs as %q, want %q", got, podRole)
	}
	if slices.ContainsFunc(bindings[podRole].Subjects, func(s rbacv1.Subject) bool { return s.Name == bootstrapRole }) {
		t.Error("the pod's Role is bound to the bootstrap ServiceAccount")
	}
}

func renderDocs(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatal("helm is not on PATH in CI")
		}
		t.Skip("helm is not on PATH: the chart render test did not run")
	}
	dst := filepath.Join(t.TempDir(), "alert-provider")
	if out, err := exec.Command("cp", "-R", chartDir, dst).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v: %s", err, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dst, "Chart.yaml"))
	_ = os.WriteFile(filepath.Join(dst, "Chart.yaml"), bytes.ReplaceAll(raw, []byte("CHART_VERSION"), []byte("0.0.0")), 0o600)
	out, err := exec.Command(helm, append([]string{"template", "t", dst, "--namespace", "krateo-system"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	var docs []map[string]any
	for _, doc := range strings.Split(string(out), "\n---") {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatalf("rendered document does not parse: %v\n%s", err, doc)
		}
		if m != nil {
			docs = append(docs, m)
		}
	}
	return docs
}

// The Secret the chart makes: one, with no data and no stringData whatever, kept on uninstall, and
// labelled so that a later release of the same name can adopt it. (`helm template` has no cluster,
// so lookup finds nothing and the Secret renders; the three cases of lookup are proved on a real
// cluster by hack/secret-proof/proof.sh.)
// MUTATION: `data: {}`, a key, or `stringData` in the template fails this.
func TestTheChartMakesTheTokenSecretEmpty(t *testing.T) {
	var found []map[string]any
	for _, d := range renderDocs(t) {
		if d["kind"] == "Secret" {
			found = append(found, d)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d Secrets rendered, want exactly %s", len(found), tokenSecret)
	}
	s := found[0]
	meta, _ := s["metadata"].(map[string]any)
	if meta["name"] != tokenSecret {
		t.Errorf("Secret name = %v", meta["name"])
	}
	for _, k := range []string{"data", "stringData", "binaryData"} {
		if _, ok := s[k]; ok {
			t.Errorf("the Secret carries %q: a merge on upgrade could then touch the token", k)
		}
	}
	ann, _ := meta["annotations"].(map[string]any)
	if ann["helm.sh/resource-policy"] != "keep" {
		t.Errorf("annotations = %v, want helm.sh/resource-policy: keep", ann)
	}
	lab, _ := meta["labels"].(map[string]any)
	if lab["app.kubernetes.io/managed-by"] != "Helm" {
		t.Errorf("labels = %v, want app.kubernetes.io/managed-by: Helm", lab)
	}
}

// The deployment still reads accessKey from the Secret by a plain, non-optional reference: an empty
// Secret leaves the pod in CreateContainerConfigError until the Job has filled it, exactly as a
// missing Secret did before, and never starts a pod with the reconciler silently off.
func TestThePodStillWaitsForTheKey(t *testing.T) {
	dep, _ := render(t)
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		if e.Name != "HYPERDX_ACCESS_KEY" {
			continue
		}
		ref := e.ValueFrom.SecretKeyRef
		if ref == nil || ref.Name != tokenSecret || ref.Key != "accessKey" || (ref.Optional != nil && *ref.Optional) {
			t.Errorf("HYPERDX_ACCESS_KEY = %+v, want a required reference to %s/accessKey", e.ValueFrom, tokenSecret)
		}
		return
	}
	t.Error("HYPERDX_ACCESS_KEY is not set on the pod")
}

func TestTheSchemaRefusesAMalformedKeySecretName(t *testing.T) {
	for _, bad := range []string{"Not_A_Name", "has space", "-lead", "a/b"} {
		if _, _, _, err := renderNamespacedRBAC(t, "krateo-system", "--set", "config.compareModelSecretName="+bad); err == nil {
			t.Errorf("config.compareModelSecretName=%q was accepted", bad)
		}
	}
	for _, good := range []string{"", "gemini-api-key", "llm-shared-key"} {
		if _, _, _, err := renderNamespacedRBAC(t, "krateo-system", "--set", "config.compareModelSecretName="+good); err != nil {
			t.Errorf("config.compareModelSecretName=%q was refused: %v", good, err)
		}
	}
}
