package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// verbsOn is the verbs a ClusterRole grants on a resource of the observability group; none when
// no rule names it.
func verbsOn(role rbacv1.ClusterRole, group, resource string) []string {
	var verbs []string
	for _, r := range role.Rules {
		if slices.Contains(r.APIGroups, group) && slices.Contains(r.Resources, resource) {
			verbs = append(verbs, r.Verbs...)
		}
	}
	slices.Sort(verbs)
	return slices.Compact(verbs)
}

// The controller reads, watches and caches the MaintenanceWindows, writes only their status, and
// records Events; it can neither create nor delete a window. MUTATION: dropping a verb, or adding
// create, update, patch or delete on maintenancewindows, fails this.
func TestTheControllerReadsWindowsAndWritesTheirStatusOnly(t *testing.T) {
	roles, bindings, err := renderRBAC(t)
	if err != nil {
		t.Fatal(err)
	}
	const name = "krateo-alert-provider-alerts"
	role, ok := roles[name]
	if !ok {
		t.Fatalf("%s did not render", name)
	}
	const group = "observability.krateo.io"
	for _, c := range []struct {
		resource string
		want     []string
	}{
		{"maintenancewindows", []string{"get", "list", "watch"}},
		{"maintenancewindows/status", []string{"get", "patch", "update"}},
		{"alerts", []string{"get", "list", "patch", "update", "watch"}}, // control: the rule that was there
	} {
		if got := verbsOn(role, group, c.resource); !slices.Equal(got, c.want) {
			t.Errorf("%s: verbs %v, want %v", c.resource, got, c.want)
		}
	}
	var events []string
	for _, r := range role.Rules {
		if slices.Contains(r.APIGroups, "events.k8s.io") && slices.Contains(r.Resources, "events") {
			events = append(events, r.Verbs...)
		}
	}
	slices.Sort(events)
	if !slices.Equal(events, []string{"create", "patch", "update"}) {
		t.Errorf("events verbs %v, want create, patch and update", events)
	}
	// it reaches the pod's ServiceAccount
	b := bindings[name]
	if len(b.Subjects) != 1 || b.Subjects[0].Kind != "ServiceAccount" || b.Subjects[0].Name != "krateo-alert-provider" {
		t.Errorf("binding %+v", b.Subjects)
	}
}

// People may be given read of the windows through the viewer role; no role of the chart lets
// anyone declare one. MUTATION: a create or patch verb on maintenancewindows in any role the chart
// renders for people fails this.
func TestNoRoleOfTheChartDeclaresAWindow(t *testing.T) {
	roles, _, err := renderRBAC(t, "--set", "crdReaderGroups={sre}")
	if err != nil {
		t.Fatal(err)
	}
	if got := verbsOn(roles["krateo-alert-viewer"], "observability.krateo.io", "maintenancewindows"); !slices.Equal(got, []string{"get", "list", "watch"}) {
		t.Errorf("the viewer reads windows with %v, want get, list, watch", got)
	}
	for name, role := range roles {
		if name == "krateo-alert-provider-alerts" || name == "krateo-alert-provider-observer" {
			continue // the controller's own, tested above; the observer is read-only on everything
		}
		for _, verb := range []string{"create", "update", "patch", "delete", "deletecollection", "*"} {
			if slices.Contains(verbsOn(role, "observability.krateo.io", "maintenancewindows"), verb) {
				t.Errorf("%s grants %s on maintenancewindows", name, verb)
			}
		}
	}
	observer := roles["krateo-alert-provider-observer"]
	for _, r := range observer.Rules {
		if slices.Contains(r.APIGroups, "*") && (slices.Contains(r.Verbs, "create") || slices.Contains(r.Verbs, "patch")) {
			t.Errorf("the observer can write: %+v", r)
		}
	}
}

// The CRD chart renders the MaintenanceWindow CRD, cluster-scoped and kept on uninstall, beside
// the other two.
func TestTheCRDChartShipsTheMaintenanceWindowCRD(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatal("helm is not on PATH in CI")
		}
		t.Skip("helm is not on PATH: the chart render test did not run")
	}
	dst := t.TempDir() + "/alert-provider-crds"
	if out, err := exec.Command("cp", "-R", "helm/alert-provider-crds", dst).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v: %s", err, out)
	}
	raw, _ := os.ReadFile(dst + "/Chart.yaml")
	_ = os.WriteFile(dst+"/Chart.yaml", []byte(strings.ReplaceAll(string(raw), "CHART_VERSION", "0.0.0")), 0o600)
	out, err := exec.Command(helm, "template", "t", dst, "--namespace", "krateo-system").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	scopes := map[string]apiextv1.ResourceScope{}
	for _, doc := range strings.Split(string(out), "\n---") {
		var crd apiextv1.CustomResourceDefinition
		if err := yaml.Unmarshal([]byte(doc), &crd); err != nil {
			t.Fatalf("rendered document does not parse: %v\n%s", err, doc)
		}
		if crd.Kind == "CustomResourceDefinition" {
			scopes[crd.Name] = crd.Spec.Scope
		}
	}
	want := map[string]apiextv1.ResourceScope{
		"alerts.observability.krateo.io":             apiextv1.NamespaceScoped,
		"metrics.observability.krateo.io":            apiextv1.NamespaceScoped,
		"maintenancewindows.observability.krateo.io": apiextv1.ClusterScoped,
	}
	for name, scope := range want {
		if scopes[name] != scope {
			t.Errorf("%s: scope %q, want %q", name, scopes[name], scope)
		}
	}
	if len(scopes) != len(want) {
		t.Errorf("the chart renders %d CRDs, want %d: %v", len(scopes), len(want), scopes)
	}
}
