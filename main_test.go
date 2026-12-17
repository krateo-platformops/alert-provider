package main

import (
	"os"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// The Alerts, the Metrics and the Incidents are cached in every namespace, everything else in the
// home one only.
func TestTheCacheTakesAlertsAndMetricsFromEveryNamespace(t *testing.T) {
	o := cacheOptions("krateo-system", true)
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
		default:
			t.Errorf("%T is cached outside the home namespace", obj)
		}
		if _, ok := by.Namespaces[cache.AllNamespaces]; !ok || len(by.Namespaces) != 1 {
			t.Errorf("%T namespaces %v, want all", obj, by.Namespaces)
		}
	}
	if !kinds["Alert"] || !kinds["Metric"] || !kinds["Incident"] {
		t.Errorf("cached everywhere: %v", kinds)
	}
}

// Without the Incident CRD the cache does not name the Incident kind, so a cluster that lacks it
// still starts.
func TestTheCacheOmitsIncidentsWithoutTheCRD(t *testing.T) {
	for obj := range cacheOptions("krateo-system", false).ByObject {
		if _, ok := obj.(*metav1.PartialObjectMetadata); ok {
			t.Errorf("%T is cached without the CRD", obj)
		}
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
	o := cacheOptions("krateo-system", true)
	o.Scheme, o.Mapper = runtime.NewScheme(), mapper
	if _, err := cache.New(cfg, o); err == nil {
		t.Fatal("a cache over a scheme without the APIs was created")
	}
	o = cacheOptions("krateo-system", true)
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
