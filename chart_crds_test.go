package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// Every CRD carries helm.sh/resource-policy: keep, so a chart rename or a release replacement
// never deletes them and, with them, every Alert and every declared window.
func TestTheCRDsAreKeptOnUninstall(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatal("helm is not on PATH in CI")
		}
		t.Skip("helm is not on PATH: the chart render test did not run")
	}
	dst := filepath.Join(t.TempDir(), "alert-provider-crds")
	if out, err := exec.Command("cp", "-R", "helm/alert-provider-crds", dst).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v: %s", err, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dst, "Chart.yaml"))
	_ = os.WriteFile(filepath.Join(dst, "Chart.yaml"), bytes.ReplaceAll(raw, []byte("CHART_VERSION"), []byte("0.0.0")), 0o600)
	out, err := exec.Command(helm, "template", "t", dst, "--namespace", "krateo-system").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	seen := map[string]bool{}
	for _, doc := range strings.Split(string(out), "\n---") {
		var crd apiextv1.CustomResourceDefinition
		if err := yaml.Unmarshal([]byte(doc), &crd); err != nil {
			t.Fatalf("rendered document does not parse: %v\n%s", err, doc)
		}
		if crd.Kind != "CustomResourceDefinition" {
			continue
		}
		seen[crd.Name] = true
		if got := crd.Annotations["helm.sh/resource-policy"]; got != "keep" {
			t.Errorf("%s: helm.sh/resource-policy = %q, want keep", crd.Name, got)
		}
	}
	for _, name := range []string{"alerts.observability.krateo.io", "metrics.observability.krateo.io", "maintenancewindows.observability.krateo.io"} {
		if !seen[name] {
			t.Errorf("%s was not rendered", name)
		}
	}
}
