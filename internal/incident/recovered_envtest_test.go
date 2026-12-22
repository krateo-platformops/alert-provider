//go:build integration

package incident

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// The close of an incident of a recovered alert against a real apiserver and a real Incident CRD:
// the CRD's status.resolution.by enum decides whether it closes, the close lands as one patch
// (spec.closed and the two annotations), and a person's write between the list and the close wins.
func TestEnvtestRecoveredClosesOnlyWhereTheCRDAdmitsTheResolution(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set: this test needs envtest's apiserver (make test-integration sets it)")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("testdata", "crd-resolution")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	ctx := context.Background()
	scheme := clientgoscheme.Scheme
	if err := apiextv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatal(err)
	}
	k := NewKube(direct, direct)

	// An incident as a start with no agent opens it: Open, AnalysisUnavailable True, severity Low.
	open := func(name string) {
		u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"prompt": "p"}}}
		u.SetGroupVersionKind(IncidentGVK)
		u.SetNamespace(ns)
		u.SetName(name)
		u.SetLabels(map[string]string{LabelAlert: alertName, LabelSeverity: "Low"})
		if err := direct.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := k.PatchStatus(ctx, ns, name, map[string]any{"status": map[string]any{"state": "Open", "severity": "Low",
			"conditions": []any{map[string]any{"type": ConditionAnalysisUnavailable, "status": "True", "reason": ReasonNoAgent,
				"message": "m", "lastTransitionTime": "2026-12-22T10:00:00Z"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	closedOf := func(name string) (bool, map[string]any) {
		got, err := k.Get(ctx, ns, name)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := spec(got)["closed"].(bool)
		return c, annotations(got)
	}
	setEnum := func(values []any) {
		crd := &apiextv1.CustomResourceDefinition{}
		if err := direct.Get(ctx, types.NamespacedName{Name: IncidentCRDName}, crd); err != nil {
			t.Fatal(err)
		}
		by := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"].Properties["resolution"].Properties["by"]
		by.Enum = nil
		for _, v := range values {
			by.Enum = append(by.Enum, apiextv1.JSON{Raw: []byte(`"` + v.(string) + `"`)})
		}
		crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"].Properties["resolution"].Properties["by"] = by
		if err := direct.Update(ctx, crd); err != nil {
			t.Fatal(err)
		}
	}

	// the reader reads what the CRD declares
	r := NewResolutionReader(direct)
	got, err := r.ResolutionBy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "the enum", got, []string{"verify", "user", "alert-gone", "analysis-failed"})

	cur := t0
	w := newWriter(Config{Namespace: ns, RecoveredAfter: time.Hour}, k, nil, nil, logging.NewNopLogger()).WithResolutionReader(r)
	w.now = func() time.Time { return cur }

	open("i-1")
	eq(t, "closed, the CRD does not admit the value", w.CloseRecovered(ctx, recoveredOf()), 0)
	if c, _ := closedOf("i-1"); c {
		t.Fatal("closed although the CRD does not admit alert-recovered")
	}

	setEnum([]any{"verify", "user", "alert-gone", "analysis-failed", ClosedAlertRecovered})
	cur = t0.Add(recoveredCRDTTL + time.Second)
	eq(t, "closed, the CRD admits it", w.CloseRecovered(ctx, recoveredOf()), 1)
	c, ann := closedOf("i-1")
	eq(t, "closed", c, true)
	eq(t, "annotations", []any{ann[AnnotationClosedReason], ann[AnnotationRecoveredSince]}, []any{ClosedAlertRecovered, "2026-12-22T10:59:00+00:00"})

	// A person's write between the list and the close wins: a real apiserver refuses the stale version.
	open("i-2")
	w.kube = &afterList{Kube: k, after: func() {
		if err := k.Patch(ctx, ns, "i-2", map[string]any{"spec": map[string]any{"reanalysis": map[string]any{"feedback": "x"}}}); err != nil {
			t.Fatal(err)
		}
	}}
	eq(t, "closed over a person's write", w.CloseRecovered(ctx, recoveredOf()), 0)
	if c, _ := closedOf("i-2"); c {
		t.Fatal("closed an incident a person had just touched")
	}

	// no enum at all: not closed either
	w.kube = k
	setEnum(nil)
	cur = cur.Add(recoveredCRDTTL + time.Second)
	if got, err := r.ResolutionBy(ctx); err != nil || len(got) != 0 {
		t.Fatalf("the enum of a CRD with none: %v, %v", got, err)
	}
	// i-2 was touched, so only a new untouched incident could close; it must stay open now
	open("i-3")
	eq(t, "closed, the CRD has no enum", w.CloseRecovered(ctx, recoveredOf()), 0)
	if c, _ := closedOf("i-3"); c {
		t.Fatal("closed although the CRD declares no enum")
	}
}
