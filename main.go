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

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis"
	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/bootstrap"
	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/controllers/alert"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
	"github.com/krateo-platformops/alert-provider/internal/tracing"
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

// serviceAuth binds the service JWT to how long each caller may hold it: the analysis call runs up
// to the analysis timeout and the comparison call up to its own, and the token must outlive that.
func serviceAuth(jwt *incident.ServiceJWT, analysis, compare time.Duration) (forAnalysis, forCompare func(context.Context) string) {
	return jwt.ValidFor(analysis), jwt.ValidFor(compare)
}

func run(log logging.Logger) error {
	namespace := getenv("NAMESPACE", "krateo-system")
	interval := time.Duration(envInt("RECONCILE_INTERVAL", 60, 0)) * time.Second
	// The warm-up of an absence alert also waits one pass and HyperDX's run (see WarmupLength).
	v1alpha1.WarmupSlack = interval + time.Minute
	a2a := &incident.A2A{
		URL: agentURL(),
		// Above the agentgateway LLM route's 600s timeout: a slow model call is silence on the stream.
		Timeout: time.Duration(envInt("A2A_TIMEOUT", 900, 0)) * time.Second,
	}
	jwt := &incident.ServiceJWT{URL: getenv("AUTHN_URL", ""), TokenFile: getenv("AUTHN_TOKEN_FILE", "/var/run/secrets/authn/token"), Log: log}
	writerConfig := incident.Config{
		Namespace:             namespace,
		MaxConcurrentAnalyses: envInt("MAX_CONCURRENT_ANALYSES", 2, 1),
		FailedAnalysisHold:    time.Duration(envInt("FAILED_ANALYSIS_HOLD", 1800, 0)) * time.Second,
		MaxCandidates:         envInt("MAX_COMPARE_CANDIDATES", compare.DefaultMaxCandidates, 1),
		CoverWindow:           envDuration("INCIDENT_COVER_WINDOW", "24h"),
		RecoveredAfter:        envDuration("RECOVERED_AFTER", "0"),
		AnalysisRetries:       envInt("ANALYSIS_RETRIES", 2, 0),
		AnalysisRetryDelay:    time.Duration(envInt("ANALYSIS_RETRY_DELAY", 120, 1)) * time.Second,
		AnalysisTimeout:       envDuration("ANALYSIS_TIMEOUT", "30m"),
		CorrectionPatch:       getenv("CORRECTION_PATCH", "true") != "false",
		NoAgent:               a2a.URL == "",
		TenantTools:           envList("TENANT_ANALYSIS_TOOLS"),
	}
	compareTimeout := time.Duration(envInt("COMPARE_TIMEOUT", 60, 0)) * time.Second
	var compareJWT func(context.Context) string
	a2a.JWT, compareJWT = serviceAuth(jwt, writerConfig.AnalysisTimeout, compareTimeout)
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
		log.Info("[reconciler] the MaintenanceWindow kind is not served: no maintenance window is read and no firing is suppressed; the provider restarts by itself when the kind appears")
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Cache:                  cacheOptions(namespace, servesIncidents(cfg), windows),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		return fmt.Errorf("cannot create controller manager: %w", err)
	}

	comparer := newComparer(mgr.GetAPIReader(), namespace, compareTimeout, compareJWT)
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("cannot create the discovery client: %w", err)
	}
	writer := incident.NewWriter(writerConfig, incident.NewKube(mgr.GetAPIReader(), mgr.GetClient()), a2a, comparer, log).
		WithDiscovery(incident.NewDiscovery(disc, 5*time.Minute, log)).
		WithResolutionReader(incident.NewResolutionReader(mgr.GetAPIReader()))

	ctx := ctrl.SetupSignalHandler()
	// Before any firing can open an incident, so only incidents a previous process left are swept.
	writer.RecoverInterrupted(ctx)

	set := controllerSet{Namespace: namespace, Interval: interval, WebhookName: getenv("WEBHOOK_NAME", "krateo-alert-provider"),
		WebhookTarget: getenv("WEBHOOK_TARGET_URL", "http://krateo-alert-provider.krateo-system.svc:8080/webhook"),
		DefaultAlerts: getenv("DEFAULT_ALERTS_JSON", ""), PlatformNamespaces: strings.Split(getenv("PLATFORM_NAMESPACES", ""), ","), Writer: writer, Windows: windows, KindCheck: interval, Log: log,
		DeleteWait: envDuration("DELETE_WAIT", "1h"),
		Evaluating: alert.EvaluatingOptions{After: envDuration("NOT_EVALUATING_AFTER", "15m"), MinAlerts: envInt("NOT_EVALUATING_MIN_ALERTS", 3, 1),
			Platform:   &incident.Platform{Namespace: namespace, Kube: incident.NewKube(mgr.GetAPIReader(), mgr.GetClient()), Log: log},
			AlertAfter: envDuration("ALERT_NOT_EVALUATING_AFTER", "30m"),
			Alerts:     &incident.NotEvaluated{Kube: incident.NewKube(mgr.GetAPIReader(), mgr.GetClient()), Log: log}}}
	reconcilerEnabled := strings.ToLower(getenv("RECONCILER_ENABLED", "true")) == "true"
	switch {
	case !reconcilerEnabled:
		log.Info("[reconciler] RECONCILER_ENABLED is not true — reconciler disabled")
	case accessKey == "":
		log.Info("[reconciler] HYPERDX_ACCESS_KEY unset — reconciler disabled")
	default:
		set.HyperDX = func() *hyperdx.Client { return hyperdx.New(apiURL, accessKey) }
		log.Info("[reconciler] started", "interval", interval.String(), "api", apiURL)
	}
	rca := a2a.URL
	if writerConfig.NoAgent {
		rca = "none (no agent: one open incident per alert, for a person)"
	}
	log.Info(fmt.Sprintf("krateo-alert-provider listening on %s → RCA %s, compare ModelConfig %s/%s", addr, rca, comparer.Namespace, comparer.ModelConfig))
	return startProvider(ctx, mgr, set, addr, log)
}

// newComparer is the comparison model. Its ModelConfig, and the key Secret that one names, are in
// COMPARE_MODEL_NAMESPACE, or in the release namespace when that is unset or empty. reader is the
// uncached one: a Role with resourceNames grants get, never the list and watch a cache needs.
func newComparer(reader client.Reader, release string, timeout time.Duration, jwt func(context.Context) string) *incident.Comparer {
	ns := strings.TrimSpace(getenv("COMPARE_MODEL_NAMESPACE", ""))
	if ns == "" {
		ns = release
	}
	return &incident.Comparer{Reader: reader, Namespace: ns, Elsewhere: ns != release,
		ModelConfig: getenv("COMPARE_MODEL_CONFIG", "gemini-flash"), Timeout: timeout, JWT: jwt}
}

// cacheOptions caches the Alerts, and the Metrics their metricRef names, in every namespace: a
// tenant's Alerts live in its own namespace, where Kubernetes RBAC decides who reads them. So are
// the Incidents' metadata (the reanalysis controller's watch): a tenant's Incidents open in its
// namespace. All else is cached in the release namespace only, which the namespaced Role covers (the
// comparison's ModelConfig and its key Secret are read past the cache, see newComparer); the chart's
// ClusterRoles grant the rest cluster-wide.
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
