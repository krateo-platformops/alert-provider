package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

// config.recoveredAfter reaches RECOVERED_AFTER, "0" (off) by default.
// MUTATION: dropping the env entry from the Deployment fails this.
func TestRecoveredAfterReachesTheDeployment(t *testing.T) {
	for set, want := range map[string]string{"": "0", "config.recoveredAfter=90m": "90m", "config.recoveredAfter=0": "0"} {
		var args []string
		if set != "" {
			args = []string{"--set-string", set}
		}
		dep, _ := render(t, args...)
		got, found := "", false
		for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
			if e.Name == "RECOVERED_AFTER" {
				got, found = e.Value, true
			}
		}
		if !found || got != want {
			t.Errorf("--set-string %q: RECOVERED_AFTER = %q (present %v), want %q", set, got, found, want)
		}
	}
}

// The schema takes a Go duration or "0".
func TestTheSchemaRefusesAMalformedRecoveredAfter(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not on PATH")
	}
	for set, ok := range map[string]bool{"1h": true, "90m": true, "0": true, "1d": false, "-1h": false, "60": false, "": false} {
		dir := filepath.Join(t.TempDir(), "alert-provider")
		if out, err := exec.Command("cp", "-R", chartDir, dir).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, "Chart.yaml"))
		_ = os.WriteFile(filepath.Join(dir, "Chart.yaml"), bytes.ReplaceAll(raw, []byte("CHART_VERSION"), []byte("0.0.0")), 0o600)
		out, err := exec.Command("helm", "template", "t", dir, "--set-string", "config.recoveredAfter="+set).CombinedOutput()
		if (err == nil) != ok {
			t.Errorf("config.recoveredAfter=%q: rendered %v, want %v:\n%.300s", set, err == nil, ok, out)
		}
	}
}

// The provider reads the Incident CRD, by name and with get only, to know whether it admits the
// resolution it records for an alert that recovered; no other CRD.
// MUTATION: dropping resourceNames, or adding list or watch, fails this.
func TestTheProviderReadsOnlyTheIncidentCRD(t *testing.T) {
	roles, _, err := renderRBAC(t)
	if err != nil {
		t.Fatal(err)
	}
	want := rbacv1.PolicyRule{
		APIGroups:     []string{"apiextensions.k8s.io"},
		Resources:     []string{"customresourcedefinitions"},
		ResourceNames: []string{"incidents.observability.krateo.io"},
		Verbs:         []string{"get"},
	}
	n := 0
	for name, r := range roles {
		for _, rule := range r.Rules {
			for _, res := range rule.Resources {
				if res == "customresourcedefinitions" && name == "krateo-alert-provider-incidents" {
					n++
					if !reflect.DeepEqual(rule, want) {
						t.Errorf("%s: rule = %+v, want %+v", name, rule, want)
					}
				}
			}
		}
	}
	if n != 1 {
		t.Errorf("krateo-alert-provider-incidents has %d rules on customresourcedefinitions, want 1", n)
	}
}
