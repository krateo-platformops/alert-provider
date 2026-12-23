//go:build integration

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/controllers/maintenancewindow"
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func windowObject(name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetGroupVersionKind(v1alpha1.MaintenanceWindowGroupVersionKind)
	u.SetName(name)
	return u
}

// TestEnvtestTheMaintenanceWindowAgainstARealAPIServer installs the CRDs the chart ships into a
// real apiserver, which prices every CEL rule at install and enforces them at admission, and
// runs the window controller and the cache the provider builds over it: the rules refuse what
// they should and admit what they should, the phase is written, the cluster-scoped kind is read
// through the cache the provider configures (default namespace set), and the Alert's new fields
// are kept, not pruned.
func TestEnvtestTheMaintenanceWindowAgainstARealAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set: this test needs envtest's apiserver (make test-integration sets it)")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("helm", "alert-provider-crds", "templates")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("the CRDs were refused by the apiserver: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := apis.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	// --- admission ---
	now := time.Now().UTC().Truncate(time.Second)
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	create := func(name string, spec map[string]any) error { return direct.Create(ctx, windowObject(name, spec)) }
	refused := func(what string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal containing %q", what, err, want)
		}
	}
	for _, c := range []struct {
		what, name string
		spec       map[string]any
		want       string
	}{
		{"an end before the start", "bad-order", map[string]any{"start": ts(0), "end": ts(-time.Hour), "reason": "r"}, "end must be later than start"},
		{"a settle over 24h", "bad-settle", map[string]any{"start": ts(0), "settle": "25h", "reason": "r"}, "settle is from 0s to 24h"},
		{"a reason with a newline", "bad-reason", map[string]any{"start": ts(0), "reason": "a\nb"}, "should match"},
		{"a name that is not a DNS label", "bad.name", map[string]any{"start": ts(0), "reason": "r"}, "the name is a DNS label"},
		{"no reason", "no-reason", map[string]any{"start": ts(0)}, "reason"},
	} {
		refused(c.what, create(c.name, c.spec), c.want)
	}
	// control: the same declarations, well formed, are admitted, and the default settle is applied
	if err := create("past", map[string]any{"start": ts(-72 * time.Hour), "end": ts(-70 * time.Hour), "reason": "a backfilled window"}); err != nil {
		t.Fatalf("a backfilled past window: %v", err)
	}
	var past v1alpha1.MaintenanceWindow
	if err := direct.Get(ctx, types.NamespacedName{Name: "past"}, &past); err != nil {
		t.Fatal(err)
	}
	if past.SettleDuration() != 10*time.Minute || past.Spec.Settle == nil {
		t.Errorf("the default settle was not applied: %+v", past.Spec.Settle)
	}

	// the window the provider's controllers see
	if err := create("nightly", map[string]any{"start": ts(-time.Hour), "reason": "nightly scale-down"}); err != nil {
		t.Fatal(err)
	}
	update := func(mutate func(spec map[string]any)) error {
		u := windowObject("nightly", nil)
		if err := direct.Get(ctx, types.NamespacedName{Name: "nightly"}, u); err != nil {
			return err
		}
		spec := u.Object["spec"].(map[string]any)
		mutate(spec)
		return direct.Update(ctx, u)
	}
	refused("moving start", update(func(s map[string]any) { s["start"] = ts(-2 * time.Hour) }), "start is immutable")
	refused("changing the reason", update(func(s map[string]any) { s["reason"] = "other" }), "reason is immutable")
	if err := update(func(s map[string]any) { s["settle"] = "5m" }); err != nil {
		t.Errorf("an open window's settle may change: %v", err)
	}

	// --- the controllers over the cache the provider builds ---
	skip := true
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache:   cacheOptions("krateo-system", false, true),
		// the other envtests of this package build the same controllers
		Controller: config.Controller{SkipNameValidation: &skip},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := maintenancewindow.Setup(mgr); err != nil {
		t.Fatal(err)
	}
	go func() { _ = mgr.Start(ctx) }()

	phase := func(name string) string {
		var w v1alpha1.MaintenanceWindow
		if err := direct.Get(ctx, types.NamespacedName{Name: name}, &w); err != nil {
			return ""
		}
		return w.Status.Phase
	}
	eventually(t, "the open window is Active", func() bool { return phase("nightly") == v1alpha1.WindowActive })
	eventually(t, "the backfilled window is Ended", func() bool { return phase("past") == v1alpha1.WindowEnded })
	var late v1alpha1.MaintenanceWindow
	if err := direct.Get(ctx, types.NamespacedName{Name: "past"}, &late); err != nil {
		t.Fatal(err)
	}
	if !late.Status.DeclaredLate {
		t.Error("a window declared after its start is not declaredLate")
	}
	if err := create("ahead", map[string]any{"start": ts(time.Hour), "reason": "declared before it starts"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the window declared ahead is Scheduled", func() bool { return phase("ahead") == v1alpha1.WindowScheduled })
	var ahead v1alpha1.MaintenanceWindow
	if err := direct.Get(ctx, types.NamespacedName{Name: "ahead"}, &ahead); err != nil {
		t.Fatal(err)
	}
	if ahead.Status.DeclaredLate {
		t.Error("control: a window declared before its start is declaredLate")
	}

	// the cluster-scoped kind is read through the cache with the default namespace set
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}
	var l v1alpha1.MaintenanceWindowList
	if err := mgr.GetClient().List(ctx, &l); err != nil || len(l.Items) != 3 {
		t.Fatalf("the cached list: %d windows, %v", len(l.Items), err)
	}

	// closing the open window: end is written once, then it moves to Settling, and is fixed
	closeAt := now.Add(-time.Minute).Format(time.RFC3339)
	if err := update(func(s map[string]any) { s["end"] = closeAt }); err != nil {
		t.Fatalf("closing an open window: %v", err)
	}
	eventually(t, "the closed window is Settling", func() bool { return phase("nightly") == v1alpha1.WindowSettling })
	refused("moving the end later", update(func(s map[string]any) { s["end"] = ts(0) }), "end can only move earlier")
	refused("removing the end", update(func(s map[string]any) { delete(s, "end") }), "end can only move earlier")
	if err := update(func(s map[string]any) { s["end"] = ts(-2 * time.Minute) }); err != nil {
		t.Errorf("moving the end earlier: %v", err)
	}
	refused("changing settle after the end", update(func(s map[string]any) { s["settle"] = "20m" }), "settle cannot change once end is set")

	// a delete is a delete: the window is gone from the cache
	if err := direct.Delete(ctx, windowObject("past", nil)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a deleted window leaves the cache", func() bool {
		var l v1alpha1.MaintenanceWindowList
		return mgr.GetClient().List(ctx, &l) == nil && len(l.Items) == 2
	})

	// --- the Alert's new fields ---
	if err := direct.Create(ctx, &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "default"},
		Spec: v1alpha1.AlertSpec{Where: "x", Interval: "5m", Threshold: "1", MaintenancePolicy: "Pause"}}); err == nil || !strings.Contains(err.Error(), "maintenancePolicy") {
		t.Errorf("an unknown maintenancePolicy: %v", err)
	}
	a := &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "default"},
		Spec: v1alpha1.AlertSpec{Where: "x", Interval: "5m", Threshold: "1", MaintenancePolicy: v1alpha1.MaintenanceIgnore}}
	if err := direct.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	if a.Spec.MaintenancePolicy != v1alpha1.MaintenanceIgnore {
		t.Errorf("maintenancePolicy %q was not kept", a.Spec.MaintenancePolicy)
	}
	// opensIncident: only for an Alert that compares an aggregated value, and a sparse spec still
	// admits it (the rule uses has()).
	if err := direct.Create(ctx, &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: "opens-count", Namespace: "default"},
		Spec: v1alpha1.AlertSpec{Where: "x", Interval: "5m", Threshold: "1", OpensIncident: true}}); err == nil || !strings.Contains(err.Error(), "opensIncident") {
		t.Errorf("opensIncident on an Alert that counts rows: %v", err)
	}
	opens := &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: "opens-metric", Namespace: "default"},
		Spec: v1alpha1.AlertSpec{MetricRef: &v1alpha1.MetricRef{Name: "m"}, Aggregation: v1alpha1.AggregationMin, Interval: "5m", Threshold: "1", OpensIncident: true}}
	if err := direct.Create(ctx, opens); err != nil {
		t.Errorf("opensIncident on a metric Alert: %v", err)
	} else if !opens.Spec.OpensIncident {
		t.Error("opensIncident was not kept")
	}
	b := &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "default"}, Spec: v1alpha1.AlertSpec{Where: "x", Interval: "5m", Threshold: "1"}}
	if err := direct.Create(ctx, b); err != nil {
		t.Fatal(err)
	}
	if b.Spec.MaintenancePolicy != "" {
		t.Errorf("an Alert that sets no policy was given %q: the CRD defaults it", b.Spec.MaintenancePolicy)
	}
	at := metav1.NewTime(now)
	a.Status.LastSuppressed = &v1alpha1.Suppression{Window: "nightly", At: at}
	if err := direct.Status().Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	until := metav1.NewTime(now.Add(time.Hour))
	a.Status.SuppressedBy = &v1alpha1.ActiveSuppression{Window: "nightly", Until: &until}
	if err := direct.Status().Update(ctx, a); err != nil {
		t.Fatalf("status.suppressedBy was refused: %v", err)
	}
	var back v1alpha1.Alert
	if err := direct.Get(ctx, client.ObjectKeyFromObject(a), &back); err != nil {
		t.Fatal(err)
	}
	if s := back.Status.SuppressedBy; s == nil || s.Window != "nightly" || s.Until == nil || !s.Until.Time.Equal(until.Time) {
		t.Errorf("status.suppressedBy was pruned or changed: %+v", s)
	}
	// open window: no until, and the field with only a window is admitted
	a.Status.SuppressedBy = &v1alpha1.ActiveSuppression{Window: "open"}
	if err := direct.Status().Update(ctx, a); err != nil {
		t.Fatalf("status.suppressedBy without until: %v", err)
	}
	if err := direct.Get(ctx, client.ObjectKeyFromObject(a), &back); err != nil {
		t.Fatal(err)
	}
	if s := back.Status.SuppressedBy; s == nil || s.Window != "open" || s.Until != nil {
		t.Errorf("status.suppressedBy without until: %+v", s)
	}
	if back.Status.LastSuppressed == nil || back.Status.LastSuppressed.Window != "nightly" || !back.Status.LastSuppressed.At.Time.Equal(now) {
		t.Errorf("status.lastSuppressed was pruned or changed: %+v", back.Status.LastSuppressed)
	}
}
