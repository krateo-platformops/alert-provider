package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// The Alerts, the Metrics and the Incidents are cached in every namespace, everything else in the
// home one only.
func TestTheCacheTakesAlertsAndMetricsFromEveryNamespace(t *testing.T) {
	o := cacheOptions("krateo-system", true, true)
	if len(o.DefaultNamespaces) != 1 {
		t.Fatalf("default namespaces %v", o.DefaultNamespaces)
	}
	if _, ok := o.DefaultNamespaces["krateo-system"]; !ok {
		t.Fatalf("default namespaces %v", o.DefaultNamespaces)
	}
	kinds := map[string]bool{}
	for obj, by := range o.ByObject {
		switch obj.(type) {
		case *v1alpha1.Alert:
			kinds["Alert"] = true
		case *v1alpha1.Metric:
			kinds["Metric"] = true
		case *metav1.PartialObjectMetadata:
			kinds["Incident"] = true
		case *v1alpha1.MaintenanceWindow:
			// cluster-scoped: it has no namespace to name, so no namespaces are configured
			kinds["MaintenanceWindow"] = true
			if len(by.Namespaces) != 0 {
				t.Errorf("%T namespaces %v, want none", obj, by.Namespaces)
			}
			continue
		default:
			t.Errorf("%T is cached outside the home namespace", obj)
		}
		if _, ok := by.Namespaces[cache.AllNamespaces]; !ok || len(by.Namespaces) != 1 {
			t.Errorf("%T namespaces %v, want all", obj, by.Namespaces)
		}
	}
	if !kinds["Alert"] || !kinds["Metric"] || !kinds["Incident"] || !kinds["MaintenanceWindow"] {
		t.Errorf("cached everywhere: %v", kinds)
	}
}

// Without the Incident CRD the cache does not name the Incident kind, and without the
// MaintenanceWindow CRD not that one, so a cluster that lacks either still starts.
func TestTheCacheOmitsIncidentsAndWindowsWithoutTheirCRDs(t *testing.T) {
	for obj := range cacheOptions("krateo-system", false, false).ByObject {
		switch obj.(type) {
		case *metav1.PartialObjectMetadata, *v1alpha1.MaintenanceWindow:
			t.Errorf("%T is cached without the CRD", obj)
		}
	}
	// control: each is named when its CRD is served, and only then
	var incidents, windows int
	for obj := range cacheOptions("krateo-system", true, false).ByObject {
		switch obj.(type) {
		case *metav1.PartialObjectMetadata:
			incidents++
		case *v1alpha1.MaintenanceWindow:
			windows++
		}
	}
	for obj := range cacheOptions("krateo-system", false, true).ByObject {
		switch obj.(type) {
		case *metav1.PartialObjectMetadata:
			incidents += 10
		case *v1alpha1.MaintenanceWindow:
			windows += 10
		}
	}
	if incidents != 1 || windows != 10 {
		t.Errorf("incident cache entries %d (want 1), window cache entries %d (want 10)", incidents, windows)
	}
}

// The cache resolves ByObject's kinds when it is created, so the APIs must be in its scheme by
// then: run registers them before it creates the manager.
func TestTheCacheNeedsTheAPIsInItsScheme(t *testing.T) {
	cfg := &rest.Config{Host: "http://127.0.0.1:1"} // never dialled: the mapper is static
	mapper := meta.NewDefaultRESTMapper(nil)
	for _, kind := range []string{v1alpha1.AlertKind, v1alpha1.MetricKind} {
		mapper.Add(v1alpha1.SchemeGroupVersion.WithKind(kind), meta.RESTScopeNamespace)
	}
	mapper.Add(incident.IncidentGVK, meta.RESTScopeNamespace)
	mapper.Add(v1alpha1.MaintenanceWindowGroupVersionKind, meta.RESTScopeRoot)
	o := cacheOptions("krateo-system", true, true)
	o.Scheme, o.Mapper = runtime.NewScheme(), mapper
	if _, err := cache.New(cfg, o); err == nil {
		t.Fatal("a cache over a scheme without the APIs was created")
	}
	o = cacheOptions("krateo-system", true, true)
	o.Scheme, o.Mapper = runtime.NewScheme(), mapper
	if err := apis.AddToScheme(o.Scheme); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.New(cfg, o); err != nil {
		t.Fatal(err)
	}
}

// INCIDENT_COVER_WINDOW is a Go duration, 24h when unset.
func TestTheCoverWindowIsAGoDuration(t *testing.T) {
	if d := envDuration("INCIDENT_COVER_WINDOW_UNSET_IN_TEST", "24h"); d != 24*time.Hour {
		t.Errorf("default = %s, want 24h", d)
	}
	t.Setenv("INCIDENT_COVER_WINDOW", "1h")
	if d := envDuration("INCIDENT_COVER_WINDOW", "24h"); d != time.Hour {
		t.Errorf("1h = %s", d)
	}
}

func TestOnlyASetAndEmptyAgentURLMeansNoAgent(t *testing.T) {
	const def = "http://incident-agent.krateo-system.svc:8080/"
	t.Setenv("AUTOPILOT_A2A_URL", "x") // restored after the test
	if err := os.Unsetenv("AUTOPILOT_A2A_URL"); err != nil {
		t.Fatal(err)
	}
	if got := agentURL(); got != def {
		t.Fatalf("unset: %q, want the default", got)
	}
	for in, want := range map[string]string{"": "", "  ": "", "http://a:1/": "http://a:1/"} {
		t.Setenv("AUTOPILOT_A2A_URL", in)
		if got := agentURL(); got != want {
			t.Fatalf("%q: %q, want %q", in, got, want)
		}
	}
}

// serves reads the apiserver's discovery for the kind itself, not for its group: the Alert CRD
// serves the group on its own, and a cluster without the Incident or the MaintenanceWindow CRD
// must not be taken for one that has it.
func TestServesNamesTheKindNotTheGroup(t *testing.T) {
	gv := v1alpha1.SchemeGroupVersion.String()
	served := map[string]bool{"Alert": true, "Metric": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/"+gv {
			http.NotFound(w, r)
			return
		}
		list := metav1.APIResourceList{TypeMeta: metav1.TypeMeta{Kind: "APIResourceList", APIVersion: "v1"}, GroupVersion: gv}
		for kind := range served {
			list.APIResources = append(list.APIResources, metav1.APIResource{Name: strings.ToLower(kind) + "s", Kind: kind})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	defer srv.Close()
	cfg := &rest.Config{Host: srv.URL}
	if !serves(cfg, gv, "Alert") {
		t.Fatal("control: the served Alert kind was not found")
	}
	if serves(cfg, gv, v1alpha1.MaintenanceWindowKind) || serves(cfg, gv, incident.IncidentGVK.Kind) {
		t.Fatal("a kind the group does not serve was found")
	}
	served[v1alpha1.MaintenanceWindowKind] = true
	if !serves(cfg, gv, v1alpha1.MaintenanceWindowKind) || serves(cfg, gv, incident.IncidentGVK.Kind) {
		t.Fatal("the MaintenanceWindow kind is served and the Incident kind is not")
	}
	if serves(cfg, "other.example.com/v1", "Alert") {
		t.Fatal("a group version the apiserver lacks was found")
	}
}

// A provider that started without the MaintenanceWindow kind keeps asking, and stops the manager
// when it appears, so that the restart reads windows: it must not run blind after the kind is
// there. The control is the watcher while the kind is still absent: it runs, and ends quietly
// with its context.
func TestTheWatcherEndsTheProcessWhenTheWindowKindAppears(t *testing.T) {
	var served atomic.Bool
	w := &kindWatcher{serves: served.Load, every: 5 * time.Millisecond, log: logging.NewNopLogger()}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { done <- w.Start(ctx) }()
	select {
	case err := <-done:
		t.Fatalf("the watcher ended while the kind was absent: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	served.Store(true)
	select {
	case err := <-done:
		if !errors.Is(err, errWindowKindAppeared) {
			t.Fatalf("ended with %v, want errWindowKindAppeared", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the kind appeared and the watcher kept running")
	}
	// control: without the kind it ends with the context and no error
	served.Store(false)
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() { done <- w.Start(ctx2) }()
	time.Sleep(30 * time.Millisecond)
	cancel2()
	if err := <-done; err != nil {
		t.Fatalf("a watcher stopped by its context: %v", err)
	}
}

// run starts the manager only through startProvider, which the envtests run: a run that stops
// calling it, or that starts the manager or sets up the controllers itself, fails here. The test
// reads main.go, since run needs a cluster.
func TestRunStartsTheManagerOnlyThroughStartProvider(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var run *ast.FuncDecl
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "run" {
			run = fn
		}
	}
	if run == nil {
		t.Fatal("main.go has no run")
	}
	calls := map[string]int{}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := c.Fun.(type) {
		case *ast.Ident:
			calls[fn.Name]++
		case *ast.SelectorExpr:
			calls["."+fn.Sel.Name]++
		}
		return true
	})
	inRun := map[string]int{}
	ast.Inspect(run.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok {
				inRun[id.Name]++
			}
		}
		return true
	})
	if inRun["startProvider"] != 1 {
		t.Errorf("run calls startProvider %d times, want 1", inRun["startProvider"])
	}
	for _, name := range []string{"setupControllers", "Setup"} {
		if inRun[name] != 0 || calls[name] != 0 {
			t.Errorf("main.go calls %s itself: the controllers are set up in startProvider", name)
		}
	}
	if calls[".Start"] != 0 {
		t.Errorf("main.go starts something itself (%d .Start calls): only startProvider starts the manager", calls[".Start"])
	}
}

// A malformed ANALYSIS_TIMEOUT stops the process at start, as the other durations do; "0" and a
// duration are accepted.
func TestABadAnalysisTimeoutStopsTheProcess(t *testing.T) {
	if os.Getenv("BE_BAD_TIMEOUT") == "1" {
		envDuration("ANALYSIS_TIMEOUT", "30m")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestABadAnalysisTimeoutStopsTheProcess")
	cmd.Env = append(os.Environ(), "BE_BAD_TIMEOUT=1", "ANALYSIS_TIMEOUT=soon")
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), "ANALYSIS_TIMEOUT") {
		t.Fatalf("err=%v out=%s", err, out)
	}
	for in, want := range map[string]time.Duration{"0": 0, "0s": 0, "45m": 45 * time.Minute} {
		t.Setenv("ANALYSIS_TIMEOUT", in)
		if d := envDuration("ANALYSIS_TIMEOUT", "30m"); d != want {
			t.Errorf("%q = %s, want %s", in, d, want)
		}
	}
}

// The analysis call asks for a JWT that outlives ANALYSIS_TIMEOUT, not the one-minute margin, and
// the comparison call for one that outlives its own timeout.
func TestTheAnalysisClientAsksForTheAnalysisTimeout(t *testing.T) {
	life := 10 * time.Minute
	var mu sync.Mutex
	n := 0
	authn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		enc := base64.RawURLEncoding.EncodeToString
		claims, _ := json.Marshal(map[string]any{"exp": time.Now().Add(life).Unix()})
		tok := strings.Join([]string{enc([]byte("h")), enc(claims), enc([]byte(fmt.Sprint("s", c)))}, ".")
		_ = json.NewEncoder(w).Encode(map[string]string{"accessToken": tok})
	}))
	defer authn.Close()
	f := filepath.Join(t.TempDir(), "sa")
	if err := os.WriteFile(f, []byte("projected"), 0o600); err != nil {
		t.Fatal(err)
	}
	jwt := &incident.ServiceJWT{URL: authn.URL, TokenFile: f, Log: logging.NewNopLogger()}
	forAnalysis, forCompare := serviceAuth(jwt, 30*time.Minute, time.Minute)
	ctx := context.Background()
	forCompare(ctx)
	forCompare(ctx)
	mu.Lock()
	got := n
	mu.Unlock()
	if got != 1 {
		t.Fatalf("the comparison call exchanged %d times, want 1 (a 10m JWT outlives 1m)", got)
	}
	forAnalysis(ctx)
	mu.Lock()
	got = n
	mu.Unlock()
	if got != 2 {
		t.Fatalf("the analysis call reused a 10m JWT for a 30m call (%d exchanges)", got)
	}
}

// The comparison model's namespace is COMPARE_MODEL_NAMESPACE; unset, empty, blank or the release namespace it is the
// release namespace, and the provider's own.
func TestTheComparisonModelsNamespace(t *testing.T) {
	made := func() string {
		c := newComparer(nil, "krateo-system", time.Minute, nil)
		return fmt.Sprintf("%s/%s elsewhere=%v timeout=%s", c.Namespace, c.ModelConfig, c.Elsewhere, c.Timeout)
	}
	own := "krateo-system/gemini-flash elsewhere=false timeout=1m0s"
	if got := made(); got != own {
		t.Errorf("unset: %s, want %s", got, own)
	}
	for in, want := range map[string]string{"": own, " ": own, "krateo-system": own,
		"krateo-assistants": "krateo-assistants/gemini-flash elsewhere=true timeout=1m0s"} {
		t.Setenv("COMPARE_MODEL_NAMESPACE", in)
		if got := made(); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// run compares with what newComparer makes, and builds no Comparer of its own.
func TestRunTakesTheComparerFromNewComparer(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if n := strings.Count(src, "comparer := newComparer(mgr.GetAPIReader(), namespace, compareTimeout, compareJWT)"); n != 1 {
		t.Errorf("run calls newComparer with the uncached reader and the release namespace %d times, want once", n)
	}
	if n := strings.Count(src, "incident.Comparer{"); n != 1 {
		t.Errorf("%d Comparers are built in main.go, want the one of newComparer", n)
	}
}

// run hands the analysis timeout from its Config to serviceAuth, not a constant.
func TestRunBindsTheAnalysisClientToTheAnalysisTimeout(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "serviceAuth" && len(c.Args) == 3 {
			a, _ := c.Args[1].(*ast.SelectorExpr)
			b, _ := c.Args[2].(*ast.Ident)
			found = a != nil && a.Sel.Name == "AnalysisTimeout" && b != nil && b.Name == "compareTimeout"
		}
		return true
	})
	if !found {
		t.Error("run does not call serviceAuth(jwt, <config>.AnalysisTimeout, compareTimeout)")
	}
}

// RECOVERED_AFTER is a Go duration, 1h when unset and "0" for off.
func TestRecoveredAfterIsAGoDuration(t *testing.T) {
	if d := envDuration("RECOVERED_AFTER_UNSET_IN_TEST", "1h"); d != time.Hour {
		t.Errorf("default = %s, want 1h", d)
	}
	t.Setenv("RECOVERED_AFTER", "0")
	if d := envDuration("RECOVERED_AFTER", "1h"); d != 0 {
		t.Errorf("0 = %s", d)
	}
}
