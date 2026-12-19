// Command alert-provider turns a firing Krateo observability Alert into Incidents, each with an
// incident-agent root-cause analysis. It reconciles every Alert with HyperDX, writes the Incidents
// of the firing ones, and acknowledges HyperDX's webhook. `alert-provider bootstrap` provisions
// the HyperDX API keys into a Secret, as the installer's Job.
//
// Its configuration is the environment the chart sets (see helm/alert-provider).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/krateo-platformops/provider-runtime/pkg/controller"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/bootstrap"
	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/controllers/alert"
	"github.com/krateo-platformops/alert-provider/internal/controllers/common/option"
	"github.com/krateo-platformops/alert-provider/internal/controllers/maintenancewindow"
	"github.com/krateo-platformops/alert-provider/internal/controllers/reanalysis"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
	"github.com/krateo-platformops/alert-provider/internal/tracing"
	"github.com/krateo-platformops/alert-provider/internal/webhook"
)

const serviceName = "krateo-alert-provider"

func getenv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

// agentURL is the RCA agent's A2A endpoint. "" when AUTOPILOT_A2A_URL is set and empty: there is no
// agent (see incident.Config.NoAgent).
func agentURL() string {
	return strings.TrimSpace(getenv("AUTOPILOT_A2A_URL", "http://incident-agent.krateo-system.svc:8080/"))
}

// envInt is an integer setting, at least min; an unparsable one stops the process.
func envInt(key string, fallback, min int) int {
	n, err := strconv.Atoi(strings.TrimSpace(getenv(key, strconv.Itoa(fallback))))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %s\n", key, err)
		os.Exit(1)
	}
	if n < min {
		return min
	}
	return n
}

// envList is the comma-separated list in key, without blanks; nil when it is unset or empty.
func envList(key string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(key), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// envDuration is the Go duration in key (e.g. "24h"), or fallback when it is unset. A malformed or
// negative value stops the process.
func envDuration(key, fallback string) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(getenv(key, fallback)))
	if err == nil && d < 0 {
		err = fmt.Errorf("negative duration %s", d)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %s\n", key, err)
		os.Exit(1)
	}
	return d
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "bootstrap" {
		os.Exit(runBootstrap())
	}
	debug := flag.Bool("debug", getenv("ALERT_PROVIDER_DEBUG", "") == "true", "Run with debug logging.")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	handler := logging.NewOTelJSONHandler(level, os.Stderr, logging.ServiceNameAttr(serviceName)...)
	log := logging.NewSlogLogger(*slog.New(handler))
	ctrl.SetLogger(logr.FromSlogHandler(handler))

	// Before anything that makes an HTTP client or a span. Off (the default) it registers nothing.
	shutdown, err := tracing.Setup(context.Background(), buildVersion())
	if err != nil {
		log.Error(err, "cannot set up tracing")
		os.Exit(1)
	}
	err = run(log)
	flush(shutdown)
	if err != nil {
		log.Error(err, "alert-provider stopped")
		os.Exit(1)
	}
}

// flush exports the spans still batched, bounded so a dead collector cannot hold the exit.
func flush(shutdown tracing.ShutdownFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = shutdown(ctx)
}

// buildVersion is service.version: the release the chart passes in SERVICE_VERSION (the image
// tag), else the module version or the VCS revision the binary was built from, else "dev".
func buildVersion() string {
	if v := getenv("SERVICE_VERSION", ""); v != "" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				return s.Value
			}
		}
	}
	return "dev"
}

func run(log logging.Logger) error {
	namespace := getenv("NAMESPACE", "krateo-system")
	interval := time.Duration(envInt("RECONCILE_INTERVAL", 60, 0)) * time.Second
	a2a := &incident.A2A{
		URL: agentURL(),
		// Above the agentgateway LLM route's 600s timeout: a slow model call is silence on the stream.
		Timeout: time.Duration(envInt("A2A_TIMEOUT", 900, 0)) * time.Second,
	}
	jwt := &incident.ServiceJWT{URL: getenv("AUTHN_URL", ""), TokenFile: getenv("AUTHN_TOKEN_FILE", "/var/run/secrets/authn/token"), Log: log}
	a2a.JWT = jwt.Get
	writerConfig := incident.Config{
		Namespace:             namespace,
		MaxConcurrentAnalyses: envInt("MAX_CONCURRENT_ANALYSES", 2, 1),
		FailedAnalysisHold:    time.Duration(envInt("FAILED_ANALYSIS_HOLD", 1800, 0)) * time.Second,
		MaxCandidates:         envInt("MAX_COMPARE_CANDIDATES", compare.DefaultMaxCandidates, 1),
		CoverWindow:           envDuration("INCIDENT_COVER_WINDOW", "24h"),
		AnalysisRetries:       envInt("ANALYSIS_RETRIES", 2, 0),
		AnalysisRetryDelay:    time.Duration(envInt("ANALYSIS_RETRY_DELAY", 120, 1)) * time.Second,
		NoAgent:               a2a.URL == "",
		TenantTools:           envList("TENANT_ANALYSIS_TOOLS"),
	}
	compareModelConfig := getenv("COMPARE_MODEL_CONFIG", "gemini-flash")
	compareTimeout := time.Duration(envInt("COMPARE_TIMEOUT", 60, 0)) * time.Second
	apiURL := getenv("HYPERDX_API_URL", "http://krateo-clickstack-api.krateo-system.svc:8000")
	accessKey := getenv("HYPERDX_ACCESS_KEY", "")
	addr := ":" + getenv("PORT", "8080")

	cfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("cannot get API server rest config: %w", err)
	}
	// Before the manager: its cache resolves the kinds of cacheOptions' ByObject against the scheme
	// when it is created. It is client-go's global scheme, the manager's default, which the event
	// recorder also reads.
	if err := apis.AddToScheme(clientgoscheme.Scheme); err != nil {
		return fmt.Errorf("cannot add APIs to scheme: %w", err)
	}
	windows := serves(cfg, v1alpha1.SchemeGroupVersion.String(), v1alpha1.MaintenanceWindowKind)
	if !windows {
		log.Info("[reconciler] the MaintenanceWindow kind is not served: no maintenance window is read (install the alert-provider-crds chart, then restart)")
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Cache:                  cacheOptions(namespace, servesIncidents(cfg), windows),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		return fmt.Errorf("cannot create controller manager: %w", err)
	}

	comparer := &incident.Comparer{Reader: mgr.GetAPIReader(), Namespace: namespace, ModelConfig: compareModelConfig,
		Timeout: compareTimeout, JWT: jwt.Get}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("cannot create the discovery client: %w", err)
	}
	writer := incident.NewWriter(writerConfig, incident.NewKube(mgr.GetAPIReader(), mgr.GetClient()), a2a, comparer, log).
		WithDiscovery(incident.NewDiscovery(disc, 5*time.Minute, log))

	ctx := ctrl.SetupSignalHandler()
	// Before any firing can open an incident, so only incidents a previous process left are swept.
	writer.RecoverInterrupted(ctx)

	reconcilerEnabled := strings.ToLower(getenv("RECONCILER_ENABLED", "true")) == "true"
	switch {
	case !reconcilerEnabled:
		log.Info("[reconciler] RECONCILER_ENABLED is not true — reconciler disabled")
	case accessKey == "":
		log.Info("[reconciler] HYPERDX_ACCESS_KEY unset — reconciler disabled")
	default:
		hdx := func() *hyperdx.Client { return hyperdx.New(apiURL, accessKey) }
		maxThrottle := alert.MaxThrottle
		controllerOptions := controller.Options{
			Logger:       log,
			PollInterval: interval,
			// A token bucket: provider-runtime consults it on every reconcile, not only
			// after an error, so a failure back-off here would delay every pass.
			GlobalRateLimiter: ratelimiter.NewGlobal(20),
			// One worker, as the Alert controller runs (see alert.Setup).
			MaxConcurrentReconciles: 1,
			// HyperDX rate-limits its API: the governor holds every Alert's calls until the
			// time a 429 asked for, and the passes in between are deferred, not failed.
			RateLimit: controller.RateLimitOptions{Enabled: true, MaxHold: &maxThrottle},
		}
		if err := controllerOptions.SetupRateLimitGovernor(mgr); err != nil {
			return fmt.Errorf("cannot set up the rate-limit governor: %w", err)
		}
		if err := alert.Setup(mgr, alert.Options{
			Controller: option.ControllerOptions{
				Options: controllerOptions,
				Timeout: 2 * time.Minute,
			},
			Namespace:     namespace,
			HyperDX:       hdx,
			WebhookName:   getenv("WEBHOOK_NAME", "krateo-alert-provider"),
			WebhookTarget: getenv("WEBHOOK_TARGET_URL", "http://krateo-alert-provider.krateo-system.svc:8080/webhook"),
			Writer:        writer,
			FiringContext: ctx,
			Windows:       windows,
		}); err != nil {
			return fmt.Errorf("cannot set up the Alert controller: %w", err)
		}
		if err := mgr.Add(&alert.Seeder{Reader: mgr.GetAPIReader(), Client: mgr.GetClient(), Namespace: namespace,
			Defaults: getenv("DEFAULT_ALERTS_JSON", ""), Interval: interval, Log: log}); err != nil {
			return err
		}
		log.Info("[reconciler] started", "interval", interval.String(), "api", apiURL)
	}

	if windows {
		if err := maintenancewindow.Setup(mgr); err != nil {
			return fmt.Errorf("cannot set up the MaintenanceWindow controller: %w", err)
		}
	}
	if err := reanalysis.Setup(mgr, reanalysis.Options{Writer: writer, AnalysisContext: ctx, Log: log}); err != nil {
		return fmt.Errorf("cannot set up the reanalysis controller: %w", err)
	}

	errs := make(chan error, 1)
	go func() { errs <- webhook.Serve(ctx, addr, log) }()
	rca := a2a.URL
	if writerConfig.NoAgent {
		rca = "none (no agent: one open incident per alert, for a person)"
	}
	log.Info(fmt.Sprintf("krateo-alert-provider listening on %s → RCA %s, compare ModelConfig %s/%s", addr, rca, namespace, compareModelConfig))
	go func() { errs <- mgr.Start(ctx) }()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return nil
	}
}

// cacheOptions caches the Alerts, and the Metrics their metricRef names, in every namespace: a
// tenant's Alerts live in its own namespace, where Kubernetes RBAC decides who reads them. So are
// the Incidents' metadata (the reanalysis controller's watch): a tenant's Incidents open in its
// namespace. All else (Secrets, the ModelConfig) is cached in the release namespace only, which
// the namespaced Role covers; the chart's ClusterRoles grant the rest cluster-wide.
//
// The MaintenanceWindows, which are cluster-scoped, are cached when their CRD is served (windows).
func cacheOptions(namespace string, incidentCRD, windows bool) cache.Options {
	everywhere := func() cache.ByObject { // one map each: the cache defaults the configs in place
		return cache.ByObject{Namespaces: map[string]cache.Config{cache.AllNamespaces: {}}}
	}
	by := map[client.Object]cache.ByObject{
		&v1alpha1.Alert{}:  everywhere(),
		&v1alpha1.Metric{}: everywhere(),
	}
	// A cluster-scoped kind has no namespaces to name, so DefaultNamespaces does not apply to it.
	// Only when the CRD is served: the cache resolves its kinds when it is created, and a cluster
	// without it must still start (the Alerts then read no windows).
	if windows {
		by[&v1alpha1.MaintenanceWindow{}] = cache.ByObject{}
	}
	// Likewise the Incidents: a cluster without the CRD still starts (the reanalysis controller
	// then skips itself).
	if incidentCRD {
		incidents := &metav1.PartialObjectMetadata{}
		incidents.SetGroupVersionKind(incident.IncidentGVK)
		by[incidents] = everywhere()
	}
	return cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}, ByObject: by}
}

// servesIncidents says the apiserver serves the Incident CRD. An apiserver that cannot be asked
// serves none as far as the cache is concerned: the reanalysis controller then watches nothing
// outside the home namespace, where the Role covers it.
func servesIncidents(cfg *rest.Config) bool {
	return serves(cfg, incident.IncidentGVK.GroupVersion().String(), incident.IncidentGVK.Kind)
}

// serves says the apiserver serves the kind in the group version. An apiserver that cannot be
// asked serves none as far as the cache is concerned.
func serves(cfg *rest.Config, groupVersion, kind string) bool {
	d, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return false
	}
	l, err := d.ServerResourcesForGroupVersion(groupVersion)
	if err != nil {
		return false
	}
	for _, r := range l.APIResources {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

func runBootstrap() int {
	logf := func(format string, args ...any) { fmt.Fprintf(os.Stdout, format+"\n", args...) }
	required := func(key string) string {
		v, ok := os.LookupEnv(key)
		if !ok {
			fmt.Fprintf(os.Stderr, "%s is not set\n", key)
			os.Exit(1)
		}
		return v
	}
	cfg := bootstrap.Config{
		URL:        required("HYPERDX_URL"),
		Email:      required("HYPERDX_ADMIN_EMAIL"),
		Password:   required("HYPERDX_ADMIN_PASSWORD"),
		Namespace:  getenv("NAMESPACE", "krateo-system"),
		SecretName: getenv("SECRET_NAME", "hyperdx-api-token"),
		Tries:      30,
		Wait:       5 * time.Second,
		Logf:       logf,
	}
	rc, err := ctrl.GetConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	kube, err := kubernetes.NewForConfig(rc)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	shutdown, err := tracing.Setup(context.Background(), buildVersion())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer flush(shutdown)
	if err := bootstrap.Run(context.Background(), cfg, kube); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
