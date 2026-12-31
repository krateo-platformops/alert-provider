//go:build integration

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx/hyperdxtest"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// wired is the provider's controllers over a real API server and a fake HyperDX, built by the
// function run builds them with, setupControllers.
type wired struct {
	t       *testing.T
	cfg     *rest.Config
	direct  client.Client
	api     *hyperdxtest.API
	stopped chan error  // what the manager's Start returned
	down    atomic.Bool // HyperDX refuses connections
}

func startWired(t *testing.T, crdFiles []string, windows bool, opts ...func(*controllerSet)) *wired {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set: this test needs envtest's apiserver (make test-integration sets it)")
	}
	dir := t.TempDir()
	for _, f := range crdFiles {
		raw, err := os.ReadFile(filepath.Join("helm", "alert-provider-crds", "templates", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{dir}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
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
	// the event recorder reads client-go's global scheme
	if err := apis.AddToScheme(clientgoscheme.Scheme); err != nil {
		t.Fatal(err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "krateo-system"}}); err != nil {
		t.Fatal(err)
	}
	// the same answer for the cache and for the controllers, as run decides it
	if got := serves(cfg, v1alpha1.SchemeGroupVersion.String(), v1alpha1.MaintenanceWindowKind); got != windows {
		t.Fatalf("serves = %v, the test says %v", got, windows)
	}
	skip := true
	stopped := make(chan error, 1)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:     scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Cache:      cacheOptions("krateo-system", false, windows),
		Controller: config.Controller{SkipNameValidation: &skip},
	})
	if err != nil {
		t.Fatal(err)
	}
	api := hyperdxtest.New()
	t.Cleanup(api.Close)
	log := logging.NewNopLogger()
	a2a := &incident.A2A{}
	writer := incident.NewWriter(incident.Config{Namespace: "krateo-system", NoAgent: true},
		incident.NewKube(mgr.GetAPIReader(), mgr.GetClient()), a2a,
		&incident.Comparer{Reader: mgr.GetAPIReader(), Namespace: "krateo-system", ModelConfig: "m", Timeout: time.Second}, log)
	w := &wired{t: t, cfg: cfg, direct: direct, api: api, stopped: stopped}
	set := controllerSet{
		Namespace: "krateo-system",
		// An hour: a pass the poll did not schedule is one an event did.
		Interval: time.Hour,
		HyperDX: func() *hyperdx.Client {
			if w.down.Load() {
				return hyperdx.New("http://127.0.0.1:1", "k")
			}
			return hyperdx.New(api.URL, "k")
		},
		WebhookName:   "krateo-alert-provider",
		WebhookTarget: "http://x/webhook",
		Writer:        writer,
		Windows:       windows,
		KindCheck:     50 * time.Millisecond,
		Log:           log,
	}
	for _, o := range opts {
		o(&set)
	}
	if err := startProviderAsync(ctx, mgr, set, log, stopped); err != nil {
		t.Fatal(err)
	}
	return w
}

// startProviderAsync starts the provider the way run does, through startProvider, on a webhook
// port the system picks, and sends what it returns to stopped.
func startProviderAsync(ctx context.Context, mgr ctrl.Manager, c controllerSet, log logging.Logger, stopped chan<- error) error {
	go func() { stopped <- startProvider(ctx, mgr, c, "127.0.0.1:0", log) }()
	return nil
}

func (w *wired) alert(name string) *v1alpha1.Alert {
	var a v1alpha1.Alert
	if err := w.direct.Get(context.Background(), types.NamespacedName{Namespace: "krateo-system", Name: name}, &a); err != nil {
		return &v1alpha1.Alert{}
	}
	return &a
}

func (w *wired) opens(name string) string {
	return string(w.alert(name).GetCondition(v1alpha1.TypeOpensIncidents).Reason)
}

func (w *wired) makeAlert(name string) {
	w.t.Helper()
	a := &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "krateo-system"},
		Spec: v1alpha1.AlertSpec{Where: "Body = 'x'", Interval: "5m", Threshold: "1", ThresholdType: "above", Description: "d"}}
	if err := w.direct.Create(context.Background(), a); err != nil {
		w.t.Fatal(err)
	}
	eventually(w.t, name+" has its HyperDX alert", func() bool { return w.alert(name).Status.HyperdxAlertID != "" })
}

// TestEnvtestTheWindowsAreWiredThroughTheProductionSetup runs the provider's controllers as run
// builds them, over a real API server, with the poll interval at an hour: what the Alert says
// after a window is declared, closed or deleted, it says because the window's event reconciled
// it, not the poll. It goes red when the Alert controller does not read windows (Options.Windows),
// does not watch them, the window controller is not set up, or the read fails and is ignored.
func TestEnvtestTheWindowsAreWiredThroughTheProductionSetup(t *testing.T) {
	w := startWired(t, []string{"crd.alert.yaml", "crd.metric.yaml", "crd.maintenancewindow.yaml"}, true)
	ctx := context.Background()
	w.makeAlert("wired")
	if got := w.opens("wired"); got != "CountsRecords" {
		t.Fatalf("control: an Alert with no window reads %q, want CountsRecords", got)
	}
	if _, ok := conditionOf(w.alert("wired"), string(v1alpha1.TypeMaintenanceWindowsRead)); ok {
		t.Fatal("control: an Alert that reads the windows carries the read condition")
	}
	w.api.Set("alerts", w.alert("wired").Status.HyperdxAlertID, map[string]any{"state": "ALERT"})

	now := time.Now().UTC().Truncate(time.Second)
	win := windowObject("night", map[string]any{"start": now.Add(-time.Hour).Format(time.RFC3339), "reason": "wiring test"})
	if err := w.direct.Create(ctx, win); err != nil {
		t.Fatal(err)
	}
	// the window's creation reconciled the Alert: it read the ALERT state and the window
	eventually(t, "the Alert is suppressed by the new window", func() bool { return w.opens("wired") == "MaintenanceWindow" })
	a := w.alert("wired")
	if a.Status.LastSuppressed == nil || a.Status.LastSuppressed.Window != "night" {
		t.Errorf("lastSuppressed %+v", a.Status.LastSuppressed)
	}
	// the window controller is set up: it has a phase
	eventually(t, "the window has its phase", func() bool {
		var mw v1alpha1.MaintenanceWindow
		return w.direct.Get(ctx, types.NamespacedName{Name: "night"}, &mw) == nil && mw.Status.Phase == v1alpha1.WindowActive
	})

	// closing it with an end in the future (a mistyped one) keeps the Alert suppressed; moving
	// that end earlier, into the past, is an update of the window: the window is Ended at once
	// and the Alert is reconciled by the watch
	var mw v1alpha1.MaintenanceWindow
	if err := w.direct.Get(ctx, types.NamespacedName{Name: "night"}, &mw); err != nil {
		t.Fatal(err)
	}
	far := metav1.NewTime(now.Add(2 * time.Hour))
	mw.Spec.End, mw.Spec.Settle = &far, &metav1.Duration{}
	if err := w.direct.Update(ctx, &mw); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if got := w.opens("wired"); got != "MaintenanceWindow" {
		t.Fatalf("a window closed with a future end: the Alert reads %q, want MaintenanceWindow", got)
	}
	if err := w.direct.Get(ctx, types.NamespacedName{Name: "night"}, &mw); err != nil {
		t.Fatal(err)
	}
	earlier := metav1.NewTime(now.Add(-30 * time.Minute))
	mw.Spec.End = &earlier
	if err := w.direct.Update(ctx, &mw); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the Alert is back to opening incidents when the end moves earlier", func() bool { return w.opens("wired") == "CountsRecords" })
	eventually(t, "the window is Ended", func() bool {
		var cur v1alpha1.MaintenanceWindow
		return w.direct.Get(ctx, types.NamespacedName{Name: "night"}, &cur) == nil && cur.Status.Phase == v1alpha1.WindowEnded
	})

	// a second window, deleted: the Alert is reconciled by the deletion
	if err := w.direct.Create(ctx, windowObject("other", map[string]any{"start": now.Add(-time.Hour).Format(time.RFC3339), "reason": "wiring test"})); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the Alert is suppressed again", func() bool { return w.opens("wired") == "MaintenanceWindow" })
	if err := w.direct.Delete(ctx, windowObject("other", nil)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the Alert opens incidents again once the window is deleted", func() bool { return w.opens("wired") == "CountsRecords" })
}

// A provider that starts before the MaintenanceWindow CRD says on every Alert that it reads no
// window, opens the incidents it would open with none declared, and stops itself, to be
// restarted, when the kind appears.
func TestEnvtestAProviderWithoutTheKindSaysSoAndRestartsWhenItAppears(t *testing.T) {
	w := startWired(t, []string{"crd.alert.yaml", "crd.metric.yaml"}, false)
	w.makeAlert("blind")
	eventually(t, "the Alert says it reads no window", func() bool {
		c, ok := conditionOf(w.alert("blind"), string(v1alpha1.TypeMaintenanceWindowsRead))
		return ok && c.Status == metav1.ConditionFalse && c.Reason == string(v1alpha1.ReasonWindowKindNotServed)
	})
	if got := w.opens("blind"); got != "CountsRecords" {
		t.Errorf("an Alert that reads no window reads %q, want CountsRecords", got)
	}
	select {
	case err := <-w.stopped:
		t.Fatalf("the manager stopped with the kind absent: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := envtest.InstallCRDs(w.cfg, envtest.CRDInstallOptions{
		Paths: []string{filepath.Join("helm", "alert-provider-crds", "templates", "crd.maintenancewindow.yaml")}}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-w.stopped:
		if !errors.Is(err, errWindowKindAppeared) {
			t.Fatalf("the manager stopped with %v, want errWindowKindAppeared", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the kind appeared and the provider kept running blind")
	}
}

func conditionOf(a *v1alpha1.Alert, t string) (c struct {
	Status metav1.ConditionStatus
	Reason string
}, ok bool) {
	for _, x := range a.Status.Conditions {
		if string(x.Type) == t {
			return struct {
				Status metav1.ConditionStatus
				Reason string
			}{x.Status, string(x.Reason)}, true
		}
	}
	return c, false
}

// TestEnvtestAnAlertCreatedBeforeItsMetricSyncsWhenTheMetricArrives is the order a chart gives: the
// Alert first, its Metric a moment later. Over a real API server, with the poll at an hour: the
// Alert waits (Pending, Ready False Unavailable, no refusal), and the Metric's event, not the
// poll, syncs it. It goes red when the Alert is refused at once, or when the Metric is not watched.
func TestEnvtestAnAlertCreatedBeforeItsMetricSyncsWhenTheMetricArrives(t *testing.T) {
	w := startWired(t, []string{"crd.alert.yaml", "crd.metric.yaml", "crd.maintenancewindow.yaml"}, true)
	ctx := context.Background()
	a := &v1alpha1.Alert{ObjectMeta: metav1.ObjectMeta{Name: "cost", Namespace: "krateo-system"},
		Spec: v1alpha1.AlertSpec{MetricRef: &v1alpha1.MetricRef{Name: "cost-usd"}, Aggregation: "increase",
			Interval: "1d", Threshold: "6", ThresholdType: "above", Description: "d"}}
	if err := w.direct.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the Alert waits for its Metric", func() bool {
		return w.alert("cost").Status.Phase == v1alpha1.PhasePending &&
			w.alert("cost").GetCondition(prv1.TypeReady).Message == "waiting for Metric krateo-system/cost-usd"
	})
	if r := w.alert("cost").GetCondition(prv1.TypeReady).Reason; r != prv1.ReasonUnavailable {
		t.Fatalf("ready reason %q while it waits, want Unavailable", r)
	}
	m := &v1alpha1.Metric{ObjectMeta: metav1.ObjectMeta{Name: "cost-usd", Namespace: "krateo-system"},
		Spec: v1alpha1.MetricSpec{MetricName: "agentgateway_gen_ai_client_cost_usd_total", Type: v1alpha1.MetricTypeSum, Unit: "USD"}}
	time.Sleep(3 * time.Second)
	if err := w.direct.Create(ctx, m); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the Metric's event syncs the Alert", func() bool {
		return w.alert("cost").Status.Phase == v1alpha1.PhaseSynced && w.alert("cost").Status.HyperdxAlertID != ""
	})
}

func (w *wired) deleteAlert(name string) {
	w.t.Helper()
	if err := w.direct.Delete(context.Background(), w.alert(name)); err != nil {
		w.t.Fatal(err)
	}
}

// TestEnvtestADeletedAlertWaitsForHyperDX deletes Alerts over a real API server while HyperDX refuses
// connections: the Alert stays, and goes by itself, with its HyperDX alert, once HyperDX answers. Then
// the provider's own namespace is deleted: the next Alert goes at once, though HyperDX is down again.
func TestEnvtestADeletedAlertWaitsForHyperDX(t *testing.T) {
	w := startWired(t, []string{"crd.alert.yaml", "crd.metric.yaml", "crd.maintenancewindow.yaml"}, true,
		func(c *controllerSet) { c.DeleteWait = time.Hour })
	w.makeAlert("waits")
	w.makeAlert("leaves")
	w.down.Store(true)
	w.deleteAlert("waits")
	eventually(t, "the Alert says that it waits", func() bool {
		c := w.alert("waits").GetCondition(prv1.TypeSynced)
		return c.Status == metav1.ConditionFalse && strings.Contains(c.Message, "tried again until")
	})
	time.Sleep(8 * time.Second)
	if w.alert("waits").Name == "" {
		t.Fatal("the Alert went while HyperDX was down")
	}
	w.down.Store(false)
	within(t, 90*time.Second, "the Alert goes once HyperDX answers", func() bool { return w.alert("waits").Name == "" })
	if n := len(w.api.All("alerts")); n != 1 {
		t.Errorf("%d alerts in HyperDX, want only the other Alert's", n)
	}

	w.down.Store(true)
	if err := w.direct.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "krateo-system"}}); err != nil {
		t.Fatal(err)
	}
	var ns corev1.Namespace
	if err := w.direct.Get(context.Background(), types.NamespacedName{Name: "krateo-system"}, &ns); err != nil || ns.DeletionTimestamp == nil {
		t.Fatalf("control: the namespace is not being deleted: %v", err)
	}
	w.deleteAlert("leaves")
	within(t, 15*time.Second, "nothing waits while the namespace is being deleted", func() bool { return w.alert("leaves").Name == "" })
}

// TestEnvtestADeletedAlertIsLetGo: with HyperDX away for good the Alert goes when the wait is over.
func TestEnvtestADeletedAlertIsLetGo(t *testing.T) {
	w := startWired(t, []string{"crd.alert.yaml", "crd.metric.yaml", "crd.maintenancewindow.yaml"}, true,
		func(c *controllerSet) { c.DeleteWait = 10 * time.Second })
	w.makeAlert("away")
	w.down.Store(true)
	t0 := time.Now()
	w.deleteAlert("away")
	within(t, 90*time.Second, "the Alert is let go", func() bool { return w.alert("away").Name == "" })
	if d := time.Since(t0); d < 9*time.Second {
		t.Errorf("let go after %s, before the wait ended", d)
	}
	if n := len(w.api.All("alerts")); n != 1 {
		t.Errorf("control: %d alerts in HyperDX, want the one left behind", n)
	}
}

func within(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not within %s: %s", d, what)
}
