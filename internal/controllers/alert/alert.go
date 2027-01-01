// Package alert is the controller of Alert managed resources, in every namespace. The external
// resource of an Alert is its HyperDX alert and the single-tile dashboard the alert evaluates,
// both named after the Alert (see HyperDXName): its metadata.name in the home namespace,
// <namespace>/<name> in any other.
//
// Every poll interval each Alert is one pass: its spec is pushed to HyperDX, the live state
// (OK/ALERT/PENDING) is mirrored to its status, and a pass that finds it ALERT is one firing. The
// passes of one poll interval share one read of HyperDX's alerts list (alertsList). A
// firing of an Alert is handed to the incident writer off the reconcile, unless the Alert is
// paused (krateo.io/paused: "true"). An Alert in a tenant namespace opens its Incident in that
// namespace, and the writer confines the analysis to it, or opens the Incident without one. A
// finalizer removes the HyperDX alert and dashboard before the Alert is deleted.
//
// HyperDX rate-limits its API. A refusal (429) is reported to provider-runtime's rate-limit
// governor, which defers every Alert's next calls until the time HyperDX asked for: the pass is
// deferred, not failed.
package alert

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	plconditions "github.com/krateo-platformops/plumbing/conditions"
	prevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimit"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/controllers/common/option"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
	"github.com/krateo-platformops/alert-provider/internal/tracing"
)

// Finalizer guards each Alert so its HyperDX alert and dashboard are removed before it is deleted.
const Finalizer = "observability.krateo.io/hyperdx-cleanup"

var errNotAlert = errors.New("managed resource is not an Alert")

// Options configure the Alert controller.
type Options struct {
	Controller option.ControllerOptions
	// Namespace is the provider's home namespace. Its Alerts keep their bare names in HyperDX, and
	// its Incidents are analysed unconfined; the Alerts of every other namespace are HyperDX-named
	// <namespace>/<name>, and open their Incidents in their own namespace, with a confined analysis.
	Namespace string
	// PlatformNamespaces are further namespaces, besides Namespace, whose Alerts read the rows of every namespace; the Alerts
	// of any other namespace read their own namespace's rows only (see scope).
	PlatformNamespaces []string
	// HyperDX is the HyperDX API the alerts are pushed to.
	HyperDX func() *hyperdx.Client
	// Webhook names the shared generic webhook, the HyperDX alerts' channel, and where it posts.
	WebhookName, WebhookTarget string
	// Writer writes the incidents of the firings, under FiringContext: a firing outlives its
	// reconcile, since a new incident's RCA takes minutes.
	Writer        *incident.Writer
	FiringContext context.Context
	// Windows says the MaintenanceWindow kind is served and cached (main.go): the Alerts then read
	// the declared windows, and a window's creation, end or deletion reconciles them. Without it
	// no window is read, as in a cluster whose CRD chart predates the kind.
	Windows bool
	// Evaluating are the rules of the platform incident (evaluating.go) and of the incident of an Alert whose query keeps
	// failing (unevaluated.go): with both off only the Evaluating condition of each Alert is left.
	Evaluating EvaluatingOptions
	// DeleteWait is how long after its deletion an Alert is kept while HyperDX does not delete its alert (deletion.go); zero
	// lets it go at the first failure.
	DeleteWait time.Duration
}

// MaxThrottle is the longest a HyperDX rate-limit refusal holds the Alerts back: a Retry-After
// past it is cut to it (provider-runtime's MaxHold), so a misbehaving limiter can't stop the
// mirroring, or the deletes, for an hour.
const MaxThrottle = 10 * time.Minute

// Setup adds the Alert controller to the manager. o.Controller.RateLimitGovernor must be set
// (controller.Options.SetupRateLimitGovernor with RateLimit.Enabled): HyperDX's rate-limit
// refusals are honoured through it.
//
// One Alert reconciles at a time: a recreated webhook resets every Alert, and a HyperDX alert two
// Alerts claim is released by one of them, each of which assumes no other Alert is mid-push.
func Setup(mgr ctrl.Manager, o Options) error {
	if o.Namespace == "" {
		return errors.New("the Alert controller needs its home namespace")
	}
	if o.Controller.RateLimitGovernor == nil {
		return errors.New("the Alert controller needs provider-runtime's rate-limit governor: it defers the passes HyperDX rate-limits")
	}
	name := reconciler.ControllerName(v1alpha1.AlertGroupKind)
	log := o.Controller.Logger.WithValues("controller", name)

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	events := prevent.NewAPIRecorder(recorder)
	sc := newScope(o.Namespace, o.PlatformNamespaces)
	f := &firings{home: o.Namespace, scope: sc, interval: o.Controller.PollInterval, fire: o.Writer.Fire, fireAggregated: o.Writer.FireAggregated, ctx: o.FiringContext,
		recoveredAfter: o.Writer.RecoveredAfter(), recovered: func(ctx context.Context, r incident.Recovered) { o.Writer.CloseRecovered(ctx, r) },
		hdx: o.HyperDX, turns: o.Controller.RateLimitGovernor, log: log, last: map[types.UID]time.Time{}, run: func(f func()) { go f() }, events: events}
	c := &connector{
		home:     o.Namespace,
		scope:    sc,
		kube:     mgr.GetClient(),
		hdx:      o.HyperDX,
		key:      o.HyperDX().RateLimitKey(),
		interval: o.Controller.PollInterval,
		alerts:   newAlertsList(o.Controller.PollInterval),
		webhook:  &webhook{kube: mgr.GetClient(), name: o.WebhookName, target: o.WebhookTarget, ttl: o.Controller.PollInterval, log: log},
		firings:  f,
		windows:  windowSource{kube: mgr.GetClient(), served: o.Windows},
		log:      log,
		eval:     newEvaluating(o.Evaluating, o.Controller.PollInterval, log),
		own:      newUnevaluated(o.Evaluating, o.Controller.PollInterval, log),
		// The API reader: a cached read of one Namespace would list and watch them all.
		deletions: deletions{wait: o.DeleteWait, home: o.Namespace, kube: mgr.GetAPIReader()},
	}
	r := newReconciler(mgr, c, o.Controller.PollInterval,
		reconciler.WithLogger(log),
		reconciler.WithRecorder(events),
		// No warning Events: the seeded reconcile-error alert counts CannotObserveExternalResource
		// Events cluster-wide, so a HyperDX outage would make this controller fire on itself. The
		// error is in the Synced condition, status.phase and the logs.
		reconciler.WithThrottledRecorder(prevent.NewNopRecorder()),
		reconciler.WithTimeout(o.Controller.Timeout),
		reconciler.WithRateLimitGovernor(o.Controller.RateLimitGovernor),
	)

	opts := o.Controller.ForControllerRuntime()
	opts.MaxConcurrentReconciles = 1
	b := ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(opts).
		For(&v1alpha1.Alert{}, builder.WithPredicates(predicate.Or[client.Object](changed, reconciler.JudgedAnnotationsChangedPredicate)))
	if o.Windows {
		// A window declared, closed or deleted changes what every Alert says, so every Alert is
		// reconciled now, not at its next poll. The window controller's own status writes do not
		// bump the generation, and so reconcile nothing.
		b = b.Watches(&v1alpha1.MaintenanceWindow{}, handler.EnqueueRequestsFromMapFunc(allAlerts(mgr.GetClient())),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	// A Metric made, changed or deleted reconciles the Alerts that name it, so an Alert that waits for
	// its Metric syncs when it arrives and does not wait for its next poll.
	b = b.Watches(&v1alpha1.Metric{}, handler.EnqueueRequestsFromMapFunc(alertsOfMetric(mgr.GetClient())),
		builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	return b.Complete(ratelimiter.New(name, &warmupEdge{inner: r, kube: mgr.GetClient()}, o.Controller.GlobalRateLimiter))
}

// warmupSlack is added to the warm-up's end so the requeued pass lands after it, not on it.
const warmupSlack = time.Second

// warmupEdge requeues an Alert for the end of its warm-up when that comes before its next poll, so
// the condition changes at the edge and not up to a poll interval after it. It reads the Alert
// from the manager's cache, writes nothing, and leaves every other result as the inner
// reconciler returned it.
//
// A pass that asks to come back at once keeps that: controller-runtime reads RequeueAfter before
// Requeue, so a RequeueAfter set here would put the next pass off to the end of the warm-up. A
// deletion is two passes, the second removes the finalizer, so an Alert deleted while it warmed up
// stayed until then. An Alert being deleted has no edge to wait for either.
type warmupEdge struct {
	inner reconcile.Reconciler
	kube  client.Reader
}

func (w *warmupEdge) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	res, err := w.inner.Reconcile(ctx, req)
	if err != nil || res.Requeue { //nolint:staticcheck // SA1019: provider-runtime asks for its rate-limited requeue with it.
		return res, err
	}
	var a v1alpha1.Alert
	if w.kube.Get(ctx, req.NamespacedName, &a) != nil || meta.WasDeleted(&a) {
		return res, nil
	}
	if c := a.GetCondition(prv1.TypeReady); c.Status == metav1.ConditionFalse && c.Reason == prv1.ReasonUnavailable && strings.HasPrefix(c.Message, "waiting for Metric ") {
		// The end of the wait for a Metric: the pass after it refuses the Alert (a watch on Metric ends the wait early).
		if left := c.LastTransitionTime.Add(MetricWait).Sub(clock()); left > 0 {
			if d := left + warmupSlack; res.RequeueAfter <= 0 || d < res.RequeueAfter {
				res.RequeueAfter = d
			}
		}
	}
	if until, ok := a.WarmingUntil(); ok {
		if left := until.Sub(clock()); left > 0 {
			if d := left + warmupSlack; res.RequeueAfter <= 0 || d < res.RequeueAfter {
				res.RequeueAfter = d
			}
		}
	}
	return res, nil
}

// alertsOfMetric maps a Metric event to a reconcile of the Alerts of its namespace that name it.
func alertsOfMetric(kube client.Reader) handler.MapFunc {
	return func(ctx context.Context, o client.Object) []reconcile.Request {
		var l v1alpha1.AlertList
		if err := kube.List(ctx, &l, client.InNamespace(o.GetNamespace())); err != nil {
			return nil // the next poll reads the Metric
		}
		var reqs []reconcile.Request
		for _, a := range l.Items {
			if a.Spec.MetricRef != nil && a.Spec.MetricRef.Name == o.GetName() {
				reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: a.Namespace, Name: a.Name}})
			}
		}
		return reqs
	}
}

// allAlerts maps a MaintenanceWindow event to a reconcile of every Alert, of every namespace.
func allAlerts(kube client.Reader) handler.MapFunc {
	return func(ctx context.Context, _ client.Object) []reconcile.Request {
		var l v1alpha1.AlertList
		if err := kube.List(ctx, &l); err != nil {
			return nil // the next poll reads the windows
		}
		reqs := make([]reconcile.Request, 0, len(l.Items))
		for _, a := range l.Items {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: a.Namespace, Name: a.Name}})
		}
		return reqs
	}
}

// windowSource reads the declared MaintenanceWindows from the manager's cache: a read of memory,
// so one per pass costs nothing. Without the kind served (served false) there are none.
type windowSource struct {
	kube   client.Reader
	served bool
}

// read is every window, and why none could be read: a reason when the kind is not served or the
// read failed. The direction of the failure is fixed here: windows that cannot be read suppress
// nothing, so a firing opens its incident as it would with no window declared, and the Alert says
// so (TypeMaintenanceWindowsRead). Never the other way: an unreadable window must not silence.
func (s windowSource) read(ctx context.Context) (windows []v1alpha1.MaintenanceWindow, unread prv1.ConditionReason, err error) {
	if !s.served {
		return nil, v1alpha1.ReasonWindowKindNotServed, nil
	}
	var l v1alpha1.MaintenanceWindowList
	if err := s.kube.List(ctx, &l); err != nil {
		return nil, v1alpha1.ReasonWindowReadFailed, err
	}
	return l.Items, "", nil
}

// maintenance is what a pass knows of the declared windows: the instant it judges at, and the
// windows. The OpensIncidents condition and the firing gate both read it, so they cannot disagree
// across a window's edge inside one pass.
type maintenance struct {
	at      time.Time
	windows []v1alpha1.MaintenanceWindow
	// unread is why the windows could not be read, empty when they could.
	unread prv1.ConditionReason
}

// newReconciler is the Alert controller's reconciler: provider-runtime's, over c, with opts after
// the options every Alert reconciler has. Setup and the tests build it here.
//
// It is provider-runtime's Reconciler itself, with no wrapper: provider-runtime opens the reconcile
// root span and its connect, observe, update and delete children (provider-runtime
// docs/design-tracing.md §4), and the ExternalClient sets its attributes on them (annotate). A
// wrapper span would be a second trace of one span, since provider-runtime's root never takes an
// in-process parent (§11.3, step 3).
func newReconciler(mgr manager.Manager, c *connector, poll time.Duration, opts ...reconciler.ReconcilerOption) reconcile.Reconciler {
	return reconciler.NewReconciler(mgr,
		resource.ManagedKind(v1alpha1.AlertGroupVersionKind),
		append([]reconciler.ReconcilerOption{
			reconciler.WithExternalConnecter(c),
			reconciler.WithFinalizer(resource.NewAPIFinalizer(mgr.GetClient(), Finalizer)),
			reconciler.WithPollInterval(poll),
		}, opts...)...,
	)
}

// changed lets through what a person changes: the spec, the annotations and the deletion. The
// reconcile's own status writes would otherwise requeue it at once.
var changed = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		o, n := e.ObjectOld, e.ObjectNew
		if o.GetGeneration() != n.GetGeneration() || !o.GetDeletionTimestamp().Equal(n.GetDeletionTimestamp()) {
			return true
		}
		oa, na := o.(*v1alpha1.Alert), n.(*v1alpha1.Alert)
		if len(oa.Annotations) != len(na.Annotations) {
			return true
		}
		for k, v := range oa.Annotations {
			if na.Annotations[k] != v {
				return true
			}
		}
		return false
	},
}

type connector struct {
	home  string // the home namespace, see HyperDXName
	scope scope  // which Alerts read their own namespace only
	kube  client.Client
	hdx   func() *hyperdx.Client
	// key is HyperDX's rate-limit key (RateLimitKey); interval the poll interval, the wait a
	// refusal that names no time asks for.
	key      string
	interval time.Duration
	alerts   *alertsList
	webhook  *webhook
	firings  *firings
	windows  windowSource
	log      logging.Logger
	// eval counts the Alerts HyperDX could not evaluate; nil judges nothing.
	eval *evaluating
	// own reports each Alert whose query keeps failing; nil reports none.
	own *unevaluated
	// refusals is when each refusal was last logged.
	refusals refusalLog
	// deletions bounds how long deleted Alerts wait for HyperDX.
	deletions deletions

	// winErr is the failure of the last read of the windows, as last logged.
	winMu  sync.Mutex
	winErr string

	// ver is the HyperDX version last read from /health, and verAt when: read again after
	// versionTTL, and kept when a later read fails (HyperDX is not downgraded by a blip).
	verMu sync.Mutex
	ver   string
	verAt time.Time
}

// versionTTL is how long a HyperDX version read is trusted.
const versionTTL = 10 * time.Minute

// emptyWindow is how this HyperDX is asked to evaluate a metric `below` rule.
type emptyWindow struct {
	// shortfall: push the rule as its shortfall (HyperDX 2.39 or later). Otherwise as written, and
	// an empty window may fire it.
	shortfall bool
	// version is the HyperDX version read, empty when it could not be.
	version string
}

// emptyWindow reads the HyperDX version, at most once per versionTTL for all Alerts. A version
// that cannot be read, or read as nothing a release has, is not 2.39: the rule is pushed as
// written, and the status says so, never the shortfall form to a HyperDX that would drop its formula.
func (c *connector) emptyWindow(ctx context.Context, hdx *hyperdx.Client) emptyWindow {
	c.verMu.Lock()
	defer c.verMu.Unlock()
	if c.ver == "" || time.Since(c.verAt) > versionTTL {
		if v, err := hdx.Version(ctx); err == nil {
			c.ver, c.verAt = v, time.Now()
		} else if c.ver == "" {
			c.log.Info("[reconciler] " + incident.Because("HyperDX version unreadable", err) + ": metric below rules are pushed as written")
		}
	}
	ok, known := hyperdx.SupportsFormulas(c.ver)
	if !known {
		return emptyWindow{}
	}
	return emptyWindow{shortfall: ok, version: c.ver}
}

// RateLimitKey makes provider-runtime gate every pass's calls on HyperDX's rate limit
// (reconciler.RateLimitKeyer): one key, the API's host, since every Alert reaches the one HyperDX
// with the one access key.
func (c *connector) RateLimitKey(resource.Managed) (string, error) {
	return c.key, nil
}

// noteEvaluation tells the platform incident's count whether this pass found the Alert unevaluated. An Alert a declared
// maintenance window explains is not counted as unevaluated.
func (e *external) noteEvaluation(ctx context.Context, a *v1alpha1.Alert, failing bool) {
	failing = failing && a.OpensIncidents(e.home, e.maint.at, e.maint.windows).Reason != v1alpha1.ReasonMaintenanceWindow
	e.eval.note(ctx, a, failing, e.maint.at)
}

// unreachable says on the Alert, and to the platform incident's count, that this pass could not reach HyperDX: nothing is
// evaluated while it does not answer, and no Alert can say so itself. A rate-limit refusal and a refused call (a 4xx) are not
// this.
func (e *external) unreachable(ctx context.Context, a *v1alpha1.Alert, err error) {
	if !hyperdxUnreachable(err) {
		return
	}
	a.SetConditions(unreachableCondition())
	e.noteEvaluation(ctx, a, true)
	e.noteOwn(ctx, a, reading{})
}

// Connect opens a pass: a new HyperDX client, so the pass reads the dashboards afresh, and the
// HyperDX sources and shared webhook every alert uses. The client drops the shared alerts list on
// every write it makes to the alerts or dashboards.
func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	a, ok := mg.(*v1alpha1.Alert)
	if !ok {
		return nil, errNotAlert
	}
	hdx := c.hdx()
	hdx.OnWrite, hdx.ThrottleDefault = c.alerts.invalidate, c.interval
	e := &external{home: c.home, scope: c.scope, kube: c.kube, hdx: hdx, alerts: c.alerts, firings: c.firings, eval: c.eval, own: c.own, refusals: &c.refusals, deletions: &c.deletions, log: c.log.WithValues("alert", a.Namespace+"/"+a.Name)}
	if meta.WasDeleted(a) {
		return e, nil // removing the HyperDX objects needs neither
	}
	markCreating(a)
	// Before anything can return early: every pass says whether the Alert opens incidents. A read
	// that fails does not fail the pass: it suppresses nothing, and the Alert says so.
	windows, unread, err := c.windows.read(ctx)
	c.noteWindowRead(err)
	e.maint = maintenance{at: clock(), windows: windows, unread: unread}
	sources, webhookID, err := c.webhook.ensure(ctx, e.hdx, a)
	if _, throttled := httpx.Throttled(err); throttled {
		e.throttled = err // Observe defers the pass
		return e, nil
	}
	if err != nil {
		e.unreachable(ctx, a, err)
		return nil, creatingAssessed(a, err)
	}
	e.sources, e.webhookID = sources, webhookID
	e.empty = c.emptyWindow(ctx, hdx)
	return e, nil
}

// noteWindowRead logs a failed read of the windows when it starts or its error changes, not on
// every Alert's every pass: the Alerts carry the condition, which is the per-Alert signal.
func (c *connector) noteWindowRead(err error) {
	c.winMu.Lock()
	defer c.winMu.Unlock()
	switch {
	case err == nil:
		if c.winErr != "" {
			c.log.Info("[reconciler] the maintenance windows can be read again")
		}
		c.winErr = ""
	case err.Error() != c.winErr:
		c.winErr = err.Error()
		c.log.Info("[reconciler] " + incident.Because("cannot read the maintenance windows; none is applied and no firing is suppressed", err))
	}
}

// plan is what Observe found for Update to act on. A new external serves each reconcile.
type plan struct {
	// throttled is HyperDX's rate-limit refusal that cut Observe short; nothing is pushed.
	throttled error
	// invalid is why the threshold is refused; nothing is pushed.
	invalid string
	// missingMetric is why tile found no Metric (the text of the refusal it would be). It is set only
	// by tile and read by observe, which waits for the Metric before it refuses (see waitForMetric).
	missingMetric string
	// waiting is the message of the Ready condition while the Alert waits for its Metric; Update
	// writes phase Pending and pushes nothing.
	waiting   string
	waitingAt time.Time
	// deleteShared is a HyperDX alert several Alerts claimed and none is named after: it is
	// deleted, so it stops evaluating one Alert's `where` for another.
	deleteShared string
	// create means no HyperDX alert is this Alert's yet.
	create bool
	taken  map[string]bool // tiles other alerts evaluate, never reused for a new one
	// alertID, dashboardID and tileID are the live alert's, which name the tile it evaluates.
	alertID, dashboardID, tileID string
	where                        bool     // the tile's where differs from spec.where
	drift                        []string // the alert fields that differ from the spec
}

func (p plan) String() string {
	var parts []string
	if p.deleteShared != "" {
		parts = append(parts, "delete shared HyperDX alert "+p.deleteShared)
	}
	if p.create {
		parts = append(parts, "create the HyperDX dashboard and alert")
	}
	if p.where {
		parts = append(parts, "push where")
	}
	if len(p.drift) > 0 {
		parts = append(parts, "push "+strings.Join(p.drift, ", "))
	}
	return strings.Join(parts, "; ")
}

type external struct {
	home      string
	scope     scope
	kube      client.Client
	hdx       *hyperdx.Client
	alerts    *alertsList
	throttled error // Connect's calls were refused for the rate limit
	firings   *firings
	eval      *evaluating
	own       *unevaluated
	refusals  *refusalLog
	deletions *deletions
	// maint is the windows and the instant this pass judges at.
	maint maintenance
	// log is bound to no context: each line binds the ctx of the span it runs in
	// (logging.WithContext), so it carries that span's trace_id and span_id.
	log       logging.Logger
	sources   []map[string]any // HyperDX's, every kind
	webhookID string
	plan      plan
	// rows is the source a row Alert reads (its logs or traces source, see rowSource); nil for a
	// metric Alert. Its firings read their records from it.
	rows map[string]any
	// sel and tileSource are what the Alert's tile aggregates and over which source: the count of
	// its `where` rows (or a value read from them) over rows, or its metric over the metrics source.
	sel        hyperdx.Select
	tileSource map[string]any
	// empty is how the HyperDX is asked to evaluate a metric `below` rule.
	empty emptyWindow
}

// sourceKinds are the HyperDX source kinds spec.source names.
var sourceKinds = map[string]string{v1alpha1.SourceLogs: hyperdx.KindLog, v1alpha1.SourceTraces: hyperdx.KindTrace}

// rowSource is the HyperDX source of the Alert's rows: the one of the kind spec.source names. A
// source the install lacks is an error, not a refusal: the spec is valid, the install is not.
func (e *external) rowSource(a *v1alpha1.Alert) (map[string]any, error) {
	kind, ok := sourceKinds[a.RowSource()]
	if !ok { // the CRD's enum admits no other value
		return nil, fmt.Errorf("spec.source %q: not logs or traces", a.Spec.Source)
	}
	return hyperdx.OfKind(e.sources, kind)
}

// describe sets status.type, status.severity (the spec's, absent when it has none) and the OpensIncidents condition. Both follow from the spec, the pause
// annotation and the namespace, so every pass sets them, and Update sets them again: a status
// Observe sets is lost when provider-runtime adds the finalizer to a new Alert, which reloads it.
// An unchanged condition keeps its lastTransitionTime.
func describe(home string, a *v1alpha1.Alert, m maintenance) {
	// An Alert synced before status.firstSyncedAt existed gets its creationTimestamp as the anchor,
	// once, here: before this pass can release or recreate its HyperDX alert, so the anchor is never
	// the time of a recreate. Written in this pass's status write, never again.
	if a.Status.FirstSyncedAt == nil && a.Status.HyperdxAlertID != "" && !a.CreationTimestamp.IsZero() {
		t := a.CreationTimestamp
		a.Status.FirstSyncedAt = &t
	}
	// An Alert whose HyperDX alert existed before status.lastPushedAt did gets the time of this pass,
	// once: when it was last pushed to is not known, and an OK read is trusted only one warm-up later.
	if a.Status.LastPushedAt == nil && a.Status.HyperdxAlertID != "" && !m.at.IsZero() {
		t := metav1.NewTime(m.at.Truncate(time.Second))
		a.Status.LastPushedAt = &t
	}
	a.Status.Type = a.AlertType()
	a.Status.Severity = a.Spec.Severity
	a.SetConditions(a.OpensIncidents(home, m.at, m.windows))
	// In the same update as the condition, from the same function, so they never disagree.
	a.Status.SuppressedBy = a.SuppressionAt(home, m.at, m.windows)
}

// fields are the HyperDX alert fields of a, with a metric `below` rule turned around when this
// HyperDX evaluates the formula that needs.
func (e *external) fields(a *v1alpha1.Alert) hyperdx.AlertFields {
	return fields(e.home, a, e.empty.shortfall)
}

// describe is describe plus the EmptyWindowSafe condition of a metric `below` rule: True when it
// is pushed as its shortfall, False saying why not when the HyperDX is older than 2.39 or its
// version could not be read (an empty window may then fire it). Any other Alert carries none.
func (e *external) describe(a *v1alpha1.Alert) {
	describe(e.home, a, e.maint)
	unread := e.maint.unread != "" && !a.IgnoresMaintenance()
	// EmptyWindowSafe is kept while the Alert qualifies, for the same reason: SetConditions
	// compares type, status, reason and message, so an unchanged condition keeps its
	// lastTransitionTime and a pass writes nothing.
	qualifies := a.IsMetric() && a.Spec.Ratio == nil
	if qualifies {
		_, _, _, qualifies = Shortfall(threshold(a.Spec), a.Spec.ThresholdType)
	}
	kept := a.Status.Conditions[:0:0]
	for _, c := range a.Status.Conditions {
		// MaintenanceWindowsRead is kept while it holds, so that SetConditions finds it unchanged
		// and leaves its lastTransitionTime: a pass in that state writes nothing. It goes when
		// the windows can be read again.
		if (c.Type == v1alpha1.TypeEmptyWindowSafe && !qualifies) || (c.Type == v1alpha1.TypeMaintenanceWindowsRead && !unread) {
			continue
		}
		kept = append(kept, c)
	}
	a.Status.Conditions = kept
	// Only while the windows cannot be read, and the same words every pass: it changes when the
	// state does, never per pass, and an Alert that can read them carries none.
	if unread {
		u := e.maint.unread
		msg := "The MaintenanceWindow kind is not served, so no window is read and no firing is suppressed; the provider restarts when the kind appears."
		if u == v1alpha1.ReasonWindowReadFailed {
			msg = "The maintenance windows could not be read from the provider's cache, so none is applied and no firing is suppressed."
		}
		a.SetConditions(prv1.Condition{Type: v1alpha1.TypeMaintenanceWindowsRead, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: u, Message: msg})
	}
	if !qualifies {
		return
	}
	c := prv1.Condition{Type: v1alpha1.TypeEmptyWindowSafe, Status: metav1.ConditionTrue, LastTransitionTime: metav1.Now(),
		Reason: v1alpha1.ReasonShortfall, Message: "Evaluated as the shortfall under the threshold: a window with no data does not fire it."}
	switch {
	case e.empty.shortfall:
	case e.empty.version == "":
		c.Status, c.Reason = metav1.ConditionFalse, v1alpha1.ReasonHyperDXVersionUnread
		c.Message = "The HyperDX version could not be read, so the rule is pushed as written: a window with no data may fire it."
	default:
		c.Status, c.Reason = metav1.ConditionFalse, v1alpha1.ReasonHyperDXTooOld
		c.Message = "HyperDX " + e.empty.version + " does not evaluate tile formulas (2.39 or later does), so the rule is pushed as written: a window with no data may fire it."
	}
	a.SetConditions(c)
}

// refuse is the observation of an Alert refused with why: nothing is pushed, and Update writes the
// refusal to the status, once.
func (e *external) refuse(ctx context.Context, a *v1alpha1.Alert, why string) reconciler.ExternalObservation {
	// Ready on every successful Observe (provider-runtime v1.8.0): a refused Alert is not
	// evaluating anything, and says why, until its spec is fixed. The shared BlockedUntilSpecChange, not
	// Unavailable: Unavailable means converging, and nothing here converges until the spec changes.
	setRefused(a, why)
	if a.Status.Phase == v1alpha1.PhaseInvalid && a.Status.Error == why {
		e.sayRefused(ctx, a, why) // nothing is written again but the line, once a day
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}
	}
	e.plan.invalid = why
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "refused: " + why}
}

// setRefused and setWaiting write Ready for a refused and for a waiting Alert. Observe calls them and
// update calls them again, because on the pass that adds the finalizer the runtime's own write of the
// finalizer (a client Update) replaces the object with the API server's copy, whose status has no
// Ready: what Observe set in memory is gone before the status is written.
func setRefused(a *v1alpha1.Alert, why string) {
	a.SetConditions(prv1.Condition{Type: prv1.TypeReady, Status: metav1.ConditionFalse, LastTransitionTime: metav1.Now(),
		Reason: plconditions.ReasonBlockedUntilSpecChange, Message: why})
}

func setWaiting(a *v1alpha1.Alert, msg string, at time.Time) {
	a.SetConditions(prv1.Condition{Type: prv1.TypeReady, Status: metav1.ConditionFalse, LastTransitionTime: metav1.NewTime(at),
		Reason: prv1.ReasonUnavailable, Message: msg})
}

// MetricWait is how long an Alert waits for a Metric that does not exist yet before it is refused. A
// chart that brings an Alert and its Metric together creates the Alert first (Helm sorts the kinds
// it does not know by name), so for a moment the Metric is missing on a healthy install; a mistyped
// name is still refused, and visibly, once this has passed.
const MetricWait = 5 * time.Minute

// waitForMetric is the observation of an Alert whose Metric is not there. Within MetricWait it is not
// refused: Ready is False with the converging reason (Unavailable, not BlockedUntilSpecChange), the
// message says what it waits for, the phase is Pending and nothing is written to HyperDX, so an Alert
// that is already pushed keeps its HyperDX alert and dashboard. The start of the wait is the Ready
// condition's own transition time, which SetConditions does not move while the message is the same,
// so it survives a restart, and a changed metricRef (a different message) starts it again. After
// MetricWait it is refused, with the refusal it always had. An Alert already refused for this very
// reason stays refused without waiting again.
func (e *external) waitForMetric(ctx context.Context, a *v1alpha1.Alert, why string) reconciler.ExternalObservation {
	if a.Status.Phase == v1alpha1.PhaseInvalid && a.Status.Error == why {
		return e.refuse(ctx, a, why)
	}
	msg := "waiting for Metric " + strings.TrimSuffix(strings.TrimPrefix(why, "metricRef "), ": no such Metric.")
	at := clock()
	if c := a.GetCondition(prv1.TypeReady); c.Status == metav1.ConditionFalse && c.Reason == prv1.ReasonUnavailable && c.Message == msg {
		at = c.LastTransitionTime.Time
	}
	if clock().Sub(at) >= MetricWait {
		return e.refuse(ctx, a, why)
	}
	setWaiting(a, msg, at)
	e.plan.waiting, e.plan.waitingAt = msg, at
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: msg}
}

// tile resolves what the Alert's tile aggregates. A row Alert reads the source spec.source names;
// a metric Alert reads its Metric and the metrics source. A missing Metric, or one its aggregation
// cannot apply to, is why it is refused.
func (e *external) tile(ctx context.Context, a *v1alpha1.Alert) (string, error) {
	if !a.IsMetric() {
		if a.Grouped() { // the CRD refuses it too
			return "groupBy splits a metric's series; it requires metricRef.", nil
		}
		rows, err := e.rowSource(a)
		if err != nil {
			return "", err
		}
		// An Alert outside the platform namespaces reads the rows of its own namespace (see scope).
		where, why := e.scope.where(a.Namespace, a.Spec.Where)
		if why != "" {
			return why, nil
		}
		for _, f := range [...]struct{ name, text string }{{"value", a.Spec.Value}, {"evidenceWhere", a.Spec.EvidenceWhere}} {
			if why := e.scope.field(a.Namespace, f.name, f.text); why != "" {
				return why, nil
			}
		}
		sel := hyperdx.CountSelect(where)
		if a.Aggregated() {
			spec := a.Spec
			spec.Where = where
			if sel, why = ValueSelect(spec); why != "" {
				return why, nil
			}
		}
		e.rows, e.sel, e.tileSource = rows, sel, rows
		return "", nil
	}
	if a.Spec.EvidenceWhere != "" {
		return "evidenceWhere filters log or span rows; a metric alert's evidence is the points of its own metric.", nil
	}
	ref, ns := a.Spec.MetricRef, a.Namespace
	var m v1alpha1.Metric
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &m); err != nil {
		if apierrors.IsNotFound(err) {
			e.plan.missingMetric = fmt.Sprintf("metricRef %s/%s: no such Metric.", ns, ref.Name)
			return e.plan.missingMetric, nil
		}
		return "", err
	}
	if why := e.scope.metricName(a.Namespace, m.Spec.MetricName); why != "" {
		return why, nil
	}
	if why := e.scope.groupKeys(a.Namespace, a.Spec.GroupBy); why != "" {
		return why, nil
	}
	sel, why := MetricSelect(a.Spec, m.Spec)
	if why != "" {
		return why, nil
	}
	// The points of its own namespace's resources (see scope).
	sel.Where = e.scope.generated(a.Namespace, sel.Where)
	if sel.Ratio != nil {
		sel.Ratio.Where = e.scope.generated(a.Namespace, sel.Ratio.Where)
	}
	if !e.empty.shortfall {
		sel.Formula = ""
	}
	src, err := e.hdx.MetricSource(ctx)
	if err != nil {
		return "", err
	}
	e.sel, e.tileSource = sel, src
	return "", nil
}

// fields are the HyperDX alert fields of the Alert. An Alert outside the home namespace without a
// description gets a message that does not promise the incident-agent triage it never gets.
func fields(home string, a *v1alpha1.Alert, shortfall bool) hyperdx.AlertFields {
	spec := a.Spec
	f := hyperdx.AlertFields{Interval: spec.Interval, Threshold: threshold(spec),
		ThresholdType: spec.ThresholdType, Message: spec.Description, Runbook: spec.Runbook,
		ConsecutiveWindows: a.Windows()}
	if spec.ThresholdMax != "" {
		f.ThresholdMax = spec.ThresholdMax
	}
	// A metric 'below' rule is evaluated as the shortfall under its threshold, so that a window with
	// no data cannot fire it (see Shortfall).
	if shortfall && a.IsMetric() && spec.Ratio == nil {
		if _, kind, thr, ok := Shortfall(threshold(spec), spec.ThresholdType); ok {
			f.ThresholdType, f.Threshold, f.Note = kind, thr, ShortfallNote
		}
	}
	if f.Message == "" && a.Namespace != home {
		f.Message = hyperdxName(home, a) + " threshold crossed."
	}
	if f.Interval == "" {
		f.Interval = "5m"
	}
	if f.ThresholdType == "" {
		f.ThresholdType = "above"
	}
	return f
}

// now is the status clock: the same clock the maintenance, warm-up and recovery rules read.
func now() string { return pyfmt.Isoformat(clock()) }

// throttle is the observation of a pass HyperDX refused for its rate limit (a 429), and false for
// any other error. The refusal is already reported to provider-runtime's governor (hyperdx.Client
// reports every response), which then holds HyperDX's key until the time it asked for. So the pass
// ends without an error: provider-runtime gates the Update this observation asks for, finds the
// key held and defers it, writing Synced=False/ReconcileDeferred with the deadline and requeueing
// after it with a nil error (provider-runtime v1.12.0 reconciler.go, the gate before Update, and
// deferReconcile in ratelimit.go). The status and Ready are left as they are, as a deferral leaves
// them: nothing was learnt.
func (e *external) throttle(ctx context.Context, a *v1alpha1.Alert, err error) (reconciler.ExternalObservation, bool) {
	wait, ok := httpx.Throttled(err)
	if !ok {
		return reconciler.ExternalObservation{}, false
	}
	e.plan = plan{throttled: err}
	trace.SpanFromContext(ctx).SetAttributes(attrThrottled.Bool(true))
	wait = min(wait, MaxThrottle)
	logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s: HyperDX is rate-limiting the provider (%d); the pass is deferred %s",
		hyperdxName(e.home, a), httpx.Code(err), wait))
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false,
		Diff: "deferred: HyperDX rate-limited the pass"}, true
}

// failed records a failed pass. A HyperDX HTTP error leaves the status as it was; any other error
// is phase Error.
func failed(a *v1alpha1.Alert, err error) error {
	if httpx.Code(err) == 0 {
		a.Status.Phase, a.Status.Error = v1alpha1.PhaseError, pyfmt.Cut(err.Error(), 300)
	}
	return err
}

// specDrift records a push that failed: the live alert does not match the Alert. The state is
// still mirrored, so a firing alert stays visible, and Ready stands: the live alert goes on being
// evaluated. Content that HyperDX refused is also said as a refusal.
func (e *external) specDrift(ctx context.Context, a *v1alpha1.Alert, err error) error {
	if why := contentRefusal(err); why != "" {
		e.sayRefused(ctx, a, why+" (the changed spec is not, or not fully, in force)")
	}
	a.Status.Phase, a.Status.Error = v1alpha1.PhaseSpecDrift, pyfmt.Cut(err.Error(), 300)
	logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s: spec push failed, phase=SpecDrift (%s)", hyperdxName(e.home, a), err))
	return err
}

// Observe finds the Alert's HyperDX alert, mirrors its state to the status and plans the push.
// The HyperDX alert is found by the status id, else by its name (HyperDXName), so a status that lost its id, or
// a create cut short, adopts its own alert instead of creating a second one. Observe therefore
// never reports it missing: that would arm provider-runtime's create handshake, under which an
// interrupted create blocks the Alert until a person clears an annotation. A missing alert is
// created by Update.
//
// A pass that finds the alert ALERT fires it, here, since it is the one step every pass runs.
//
// Its attributes go on provider-runtime's observe span (annotate).
func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	defer annotate(ctx, mg)
	obs, err := e.observe(ctx, mg)
	return obs, creatingAssessed(mg, err)
}

// neverSynced says the Alert has no HyperDX alert or dashboard on record: it has never been Ready.
func neverSynced(a *v1alpha1.Alert) bool {
	return a.Status.HyperdxAlertID == "" && a.Status.HyperdxDashboardID == ""
}

// markCreating gives an Alert that has never been Ready the condition Ready=False, Creating from its first pass, whatever the
// pass then does: HyperDX may rate-limit it (about 70 Alerts are created at once on a fresh install and an Alert waits for
// its turn), or fail before the alert is created. Without it the Alert has no usable Ready, and whatever reads it counts it
// as not evaluated, or as ready. An Alert that is Ready (True or False) is left as it is, so a deferral or a 429 never
// flips an Alert that already is Ready=True; an Alert that was synced before and reads NotObserved after an earlier error
// is not touched either: it was Ready once, and the pass has not found out it no longer is. Deletion is not touched.
func markCreating(a *v1alpha1.Alert) {
	if meta.WasDeleted(a) || !neverSynced(a) {
		return
	}
	if s := a.GetCondition(prv1.TypeReady).Status; s == metav1.ConditionTrue || s == metav1.ConditionFalse {
		return
	}
	a.SetConditions(prv1.Creating())
}

// creatingAssessed marks an error that ends a pass of an Alert that is still Creating as one that did not concern readiness
// (reconciler.ReadyAssessed): the runtime then leaves Ready=False, Creating instead of replacing it with NotObserved.
func creatingAssessed(mg resource.Managed, err error) error {
	a, ok := mg.(*v1alpha1.Alert)
	if err == nil || !ok || reconciler.IsReadyAssessed(err) || meta.WasDeleted(a) || !neverSynced(a) {
		return err
	}
	if c := a.GetCondition(prv1.TypeReady); c.Status == metav1.ConditionFalse && c.Reason == prv1.ReasonCreating {
		return reconciler.ReadyAssessed(err)
	}
	return err
}

func (e *external) observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	a, ok := mg.(*v1alpha1.Alert)
	if !ok {
		return reconciler.ExternalObservation{}, errNotAlert
	}
	if meta.WasDeleted(a) {
		a.SetConditions(prv1.Deleting())
		return reconciler.ExternalObservation{ResourceExists: a.Status.HyperdxAlertID != "" || a.Status.HyperdxDashboardID != ""}, nil
	}
	markCreating(a) // before anything can defer or fail the pass
	e.describe(a)
	if e.throttled != nil {
		obs, _ := e.throttle(ctx, a, e.throttled)
		return obs, nil
	}

	// A tautological threshold is refused, on an existing alert too: the comparison has one
	// possible outcome, so the alert cannot signal anything. The existing alert is not deleted:
	// refusing to keep pushing stops the damage.
	// It is written by Update: a status Observe sets is lost when provider-runtime then adds the
	// finalizer to a new Alert, which reloads the object.
	// Only a count is never negative, so the rule holds for counting alerts alone: an aggregated
	// value (a metric, or a value read from log rows) can be anything, and 'above 0' is a real
	// question.
	if !a.Aggregated() {
		if why := Tautology(threshold(a.Spec), a.Spec.ThresholdType); why != "" {
			return e.refuse(ctx, a, why), nil
		}
	}
	why, err := e.tile(ctx, a)
	if obs, ok := e.throttle(ctx, a, err); ok {
		return obs, nil
	}
	if err != nil {
		e.unreachable(ctx, a, err)
		return reconciler.ExternalObservation{}, failed(a, err)
	}
	if why != "" {
		if why == e.plan.missingMetric {
			return e.waitForMetric(ctx, a, why), nil
		}
		return e.refuse(ctx, a, why), nil
	}

	// The list the passes of this poll interval share: at most one interval old, and never older
	// than this process's last write to HyperDX's alerts or dashboards.
	live, cached, err := e.alerts.get(ctx, e.hdx)
	trace.SpanFromContext(ctx).SetAttributes(attrListCached.Bool(cached))
	if obs, ok := e.throttle(ctx, a, err); ok {
		return obs, nil
	}
	if err != nil {
		e.unreachable(ctx, a, err)
		return reconciler.ExternalObservation{}, failed(a, err)
	}
	byID := map[string]map[string]any{}
	for _, l := range live {
		byID[hyperdx.ID(l)] = l
	}
	if err := e.release(ctx, a, byID); err != nil {
		return reconciler.ExternalObservation{}, err
	}

	var alert map[string]any
	if id := a.Status.HyperdxAlertID; id != "" {
		alert = byID[id]
	}
	if alert == nil {
		for _, l := range live {
			if l["name"] == hyperdxName(e.home, a) && hyperdx.ID(l) != e.plan.deleteShared {
				alert = l
				break
			}
		}
	}
	if alert == nil {
		e.plan.create = true
		e.plan.taken = map[string]bool{}
		for _, l := range live {
			if t, ok := l["tileId"].(string); ok && hyperdx.ID(l) != e.plan.deleteShared {
				e.plan.taken[t] = true
			}
		}
		// Ready on every successful Observe (provider-runtime v1.8.0): Update creates it next. A spec
		// HyperDX has refused keeps saying so while the create is tried again.
		if !refusedByHyperDX(a) {
			a.SetConditions(prv1.Creating())
		}
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: e.plan.String()}, nil
	}

	st := "OK"
	if v, ok := alert["state"]; ok {
		st = ""
		if v != nil {
			st = pyfmt.Str(v)
		}
	}
	// Both ids come from the live alert: it is authoritative about which tile it reads, and a
	// status dashboard id paired with the live tile id describes a tile that is not on that
	// dashboard. The status is the fallback for an alert that carries no dashboard.
	e.plan.alertID = hyperdx.ID(alert)
	e.plan.dashboardID, _ = alert["dashboardId"].(string)
	e.plan.tileID, _ = alert["tileId"].(string)
	if e.plan.dashboardID == "" {
		e.plan.dashboardID = a.Status.HyperdxDashboardID
	}
	at := now()
	a.Status.StateSince = StateSince(a.Status, st, at)
	a.Status.OkSince = OkSince(a.Status, st, at)
	a.Status.StateObservedAt = ObservedAt(a.Status, st, at)
	a.Status.HyperdxAlertID = e.plan.alertID
	if d, _ := alert["dashboardId"].(string); d != "" {
		a.Status.HyperdxDashboardID = d
	}
	a.Status.State = st
	a.SetConditions(prv1.Available())
	// Whether HyperDX could run this Alert's query. A failed one leaves the state as it was, so an OK read here may be old;
	// the platform incident counts the Alerts that say so, except those a declared maintenance window explains.
	found := readEvaluation(a, alert, e.maint.at)
	e.noteEvaluation(ctx, a, notEvaluating(a))

	// The tile first: it decides what is evaluated, so pushing a threshold against a stale query
	// would briefly evaluate the new bound over the old one. A log alert compares its `where`; a
	// metric alert its whole select and source, since a new aggregation or metric is a new query.
	if e.plan.dashboardID != "" {
		if a.Aggregated() {
			live, liveSrc, found, err := e.hdx.TileSelect(ctx, e.plan.dashboardID)
			if err != nil {
				e.firings.start(ctx, a, e.rows, st, e.maint)
				if obs, ok := e.throttle(ctx, a, err); ok {
					return obs, nil
				}
				// Ready=Available above mirrors HyperDX's live state, read in this call; only the
				// tile read failed, so it stands (provider-runtime v1.8.0).
				return reconciler.ExternalObservation{}, reconciler.ReadyAssessed(e.specDrift(ctx, a, err))
			}
			e.plan.where = found && hyperdx.SelectDrift(live, liveSrc, e.tileSource, e.sel)
		} else {
			liveWhere, found, err := e.hdx.TileWhere(ctx, e.plan.dashboardID)
			if err != nil {
				e.firings.start(ctx, a, e.rows, st, e.maint)
				if obs, ok := e.throttle(ctx, a, err); ok {
					return obs, nil
				}
				return reconciler.ExternalObservation{}, reconciler.ReadyAssessed(e.specDrift(ctx, a, err))
			}
			e.plan.where = found && liveWhere != e.sel.Where
			// A tile that aggregated (an Alert switched back to counting), or that reads the other
			// source (an Alert switched between logs and traces), can hold the same `where`: it is
			// rewritten whole.
			if found && !e.plan.where {
				live, liveSrc, _, err := e.hdx.TileSelect(ctx, e.plan.dashboardID)
				// A tile with no aggFn is a count: only an explicit other function is a switch,
				// so a standard alert's tile is never rewritten on account of this check.
				if fn, ok := live.First()["aggFn"]; err == nil && ok && fn != nil && pyfmt.Str(fn) != "count" {
					e.plan.where = true
				}
				if err == nil && liveSrc != hyperdx.ID(e.tileSource) {
					e.plan.where = true
				}
			}
		}
	}
	e.plan.drift = hyperdx.AlertDrift(alert, hyperdxName(e.home, a), e.fields(a))

	e.firings.start(ctx, a, e.rows, st, e.maint)
	// An Alert that this pass will push to is not judged: its OK, or its failed query, is the one from before the push.
	if e.plan.deleteShared == "" && !e.plan.where && len(e.plan.drift) == 0 {
		e.firings.recover(ctx, a, liveState(alert), e.maint, e.evidence(a), e.specDigest(a))
		e.noteOwn(ctx, a, found)
	}
	if e.plan.deleteShared != "" || e.plan.where || len(e.plan.drift) > 0 {
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: e.plan.String()}, nil
	}
	// An empty error clears a SpecDrift's message once the spec matches.
	a.Status.Phase, a.Status.Error = v1alpha1.PhaseSynced, ""
	e.refusals.forget(a.UID)
	// A pass with a push reads the groups after it (Update), so a failed read never holds a push
	// back. The live state was read, so Ready stands on a failed one.
	if err := e.groups(ctx, a); err != nil {
		if obs, ok := e.throttle(ctx, a, err); ok {
			return obs, nil
		}
		return reconciler.ExternalObservation{}, reconciler.ReadyAssessed(err)
	}
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
}

// release leaves a HyperDX alert several Alerts claim to the Alert it is named after, if any. Any
// other claimant drops the id and creates its own alert in this pass; a shared alert named after
// none of them is deleted (by Update), so it stops evaluating one Alert's `where` for another.
// The claimants are the Alerts of every namespace, by their HyperDX names: one HyperDX alert serves
// one Alert, whichever namespace it is in.
func (e *external) release(ctx context.Context, a *v1alpha1.Alert, byID map[string]map[string]any) error {
	id := a.Status.HyperdxAlertID
	if id == "" {
		return nil
	}
	var all v1alpha1.AlertList
	if err := e.kube.List(ctx, &all); err != nil {
		return err
	}
	self := hyperdxName(e.home, a)
	claimants := []string{self}
	for i := range all.Items {
		o := &all.Items[i]
		if o.UID != a.UID && !meta.WasDeleted(o) && o.Status.HyperdxAlertID == id {
			claimants = append(claimants, hyperdxName(e.home, o))
		}
	}
	if len(claimants) < 2 {
		return nil
	}
	alertName, _ := byID[id]["name"].(string)
	owner := ""
	for _, n := range claimants {
		if n == alertName {
			owner = n
			break
		}
	}
	if owner == self {
		return nil
	}
	if owner == "" && byID[id] != nil {
		e.plan.deleteShared = id
		delete(byID, id)
	}
	a.Status.HyperdxAlertID, a.Status.Phase = "", v1alpha1.PhasePending
	logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s: released shared hyperdx %s", self, id))
	return nil
}

// Create is never called: Observe never reports the HyperDX alert missing (see Observe).
func (e *external) Create(ctx context.Context, mg resource.Managed) error {
	return nil
}

// Update deletes a shared alert, creates the dashboard and alert or pushes the spec onto them. Its
// attributes go on provider-runtime's update span, alert.action saying whether the pass creates
// them (annotate).
func (e *external) Update(ctx context.Context, mg resource.Managed) error {
	act := "update"
	if e.plan.create && e.plan.invalid == "" {
		act = "create"
	}
	defer annotate(ctx, mg, attrAction.String(act))
	return e.update(ctx, mg)
}

func (e *external) update(ctx context.Context, mg resource.Managed) error {
	a, ok := mg.(*v1alpha1.Alert)
	if !ok {
		return errNotAlert
	}
	e.describe(a)
	// Reached only without a governor to defer the pass (see throttle): the refusal is then this
	// pass's error, and nothing is pushed on a plan Observe never finished.
	if err := e.plan.throttled; err != nil {
		return err
	}
	if e.plan.waiting != "" {
		// Waiting for its Metric (see waitForMetric): nothing is pushed or deleted, and the line says
		// it once, when the wait starts, in words the refusal alert does not count.
		if a.Status.Phase != v1alpha1.PhasePending || a.Status.Error != "" {
			logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s: %s (it becomes Invalid if the Metric is still missing after %s)", hyperdxName(e.home, a), e.plan.waiting, MetricWait))
		}
		a.Status.Phase, a.Status.Error = v1alpha1.PhasePending, ""
		setWaiting(a, e.plan.waiting, e.plan.waitingAt)
		return nil
	}
	if why := e.plan.invalid; why != "" {
		a.Status.Phase, a.Status.Error = v1alpha1.PhaseInvalid, why
		setRefused(a, why)
		e.sayRefused(ctx, a, why)
		return nil
	}
	if id := e.plan.deleteShared; id != "" {
		if err := e.hdx.DeleteAlert(ctx, id); err != nil {
			return err
		}
	}
	if e.plan.create {
		if err := e.create(ctx, a); err != nil {
			return err
		}
	} else if err := e.push(ctx, a); err != nil {
		return err
	}
	return e.groups(ctx, a)
}

// create makes the dashboard tile, then an alert on it named after the Alert.
func (e *external) create(ctx context.Context, a *v1alpha1.Alert) error {
	dash, tile, err := e.hdx.EnsureTile(ctx, dashboardName(e.home, a), e.tileSource, e.sel, e.plan.taken)
	if err != nil {
		return e.notCreated(ctx, a, err)
	}
	res, err := e.hdx.EnsureAlert(ctx, hyperdxName(e.home, a), dash, tile, e.webhookID, e.fields(a))
	if err != nil {
		return e.notCreated(ctx, a, err)
	}
	st := pyfmt.Str(res["state"])
	a.Status.HyperdxAlertID, a.Status.HyperdxDashboardID = pyfmt.Str(res["id"]), dash
	// The anchor of the warm-up: the first time this Alert has a HyperDX alert, in the write that
	// records the id, and never moved after, a recreate included (the id is cleared and obtained
	// again, the anchor stays). To the second, as the API stores it, so the pass and the stored
	// value agree on the edge.
	if a.Status.FirstSyncedAt == nil {
		t := metav1.NewTime(e.maint.at.Truncate(time.Second))
		a.Status.FirstSyncedAt = &t
	}
	// A HyperDX alert made anew starts OK without having been evaluated: the time of its making is
	// where "evaluated since" starts (status.lastPushedAt), a recreate included.
	made := metav1.NewTime(e.maint.at.Truncate(time.Second))
	a.Status.LastPushedAt = &made
	at := now()
	a.Status.StateSince = StateSince(a.Status, st, at)
	a.Status.OkSince = OkSince(a.Status, st, at)
	a.Status.StateObservedAt = ObservedAt(a.Status, st, at)
	// An empty error clears a refusal (an Alert created before its Metric) or an earlier failure:
	// this pass's status write is the one that says the Alert is Synced.
	a.Status.State, a.Status.Phase, a.Status.Error = st, v1alpha1.PhaseSynced, ""
	e.refusals.forget(a.UID)
	a.SetConditions(prv1.Available())
	// The condition follows the anchor just set, in this same status write.
	e.describe(a)
	logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] synced Alert %s -> hyperdx %s (%s)", hyperdxName(e.home, a), a.Status.HyperdxAlertID, st))
	e.firings.start(ctx, a, e.rows, st, e.maint)
	return nil
}

// push puts the spec onto the live alert where they disagree. The spec spans two objects:
// threshold, thresholdType, interval, message and consecutiveWindows live on the alert; `where`,
// the select and groupBy on the dashboard tile.
// The alert's name is pushed too: it ties the HyperDX alert to its Alert.
func (e *external) push(ctx context.Context, a *v1alpha1.Alert) error {
	tile := e.plan.tileID
	if tile == "" {
		tile = "count"
	}
	var changed []string
	if e.plan.where {
		if err := e.hdx.UpdateTile(ctx, e.plan.dashboardID, dashboardName(e.home, a), e.tileSource, e.sel, tile); err != nil {
			return e.specDrift(ctx, a, err)
		}
		changed = append(changed, "where")
	}
	if len(e.plan.drift) > 0 {
		if _, err := e.hdx.UpdateAlert(ctx, e.plan.alertID, hyperdxName(e.home, a), e.plan.dashboardID, tile, e.webhookID, e.fields(a)); err != nil {
			return e.specDrift(ctx, a, err)
		}
		changed = append(changed, e.plan.drift...)
	}
	a.Status.Phase, a.Status.Error = v1alpha1.PhaseSynced, ""
	e.refusals.forget(a.UID)
	if len(changed) > 0 {
		// The state HyperDX holds may be the one from before the push: it is trusted again once an
		// evaluation that began after the push has passed (status.lastPushedAt, Alert.EvaluatedAfter).
		pushed := metav1.NewTime(e.maint.at.Truncate(time.Second))
		a.Status.LastPushedAt = &pushed
		logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s: pushed %s to hyperdx %s", hyperdxName(e.home, a), strings.Join(changed, ", "), e.plan.alertID))
	}
	return nil
}

// Delete removes the HyperDX alert and dashboard. While HyperDX does not delete them the Alert is
// kept, for a limited time (deletion.go), so a delete is never wedged on HyperDX. Its attributes go
// on provider-runtime's delete span (annotate).
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	a, ok := mg.(*v1alpha1.Alert)
	if !ok {
		return errNotAlert
	}
	defer annotate(ctx, mg)
	e.firings.forget(a.UID)
	e.eval.forget(a.UID)
	e.own.forget(a.UID)
	e.refusals.forget(a.UID)
	if err := e.remove(ctx, a); err != nil {
		return e.notRemoved(ctx, a, err)
	}
	e.deletions.done(a.UID)
	logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] finalized Alert %s (removed HyperDX alert+dashboard)", hyperdxName(e.home, a)))
	return nil
}

// firings hands an Alert's firings to the incident writer: one per poll interval while the
// HyperDX alert is ALERT. Reconciles the poll did not schedule (a spec edit, an error's retry)
// fire nothing, so an alert fires once a pass as it always has. An Alert of any namespace reaches
// the writer; a tenant's Incident opens in the tenant's namespace and its analysis is confined there.
type firings struct {
	home     string // the home namespace: the one whose incidents are analysed unconfined
	scope    scope  // which Alerts read their own namespace only: the provider's own reads of their rows follow it
	interval time.Duration
	fire     func(context.Context, incident.Alert, incident.Records)
	// fireAggregated hands the firing of an aggregated Alert with spec.opensIncident to the writer:
	// no rows, one incident per group in ALERT. nil opens nothing.
	fireAggregated func(context.Context, incident.Alert)
	// recovered closes the incidents of an Alert that has been OK for recoveredAfter (see recover);
	// nil, or a zero recoveredAfter, closes nothing.
	recovered      func(context.Context, incident.Recovered)
	recoveredAfter time.Duration
	ctx            context.Context
	hdx            func() *hyperdx.Client
	// turns is provider-runtime's rate-limit governor, which holds the Alerts' passes while HyperDX
	// refuses calls for its rate limit; a firing's read of its records waits with them (see inTurn).
	// nil waits for nothing.
	turns *ratelimit.Governor
	// wait waits d, and is false when ctx ended first; nil is a real timer.
	wait func(ctx context.Context, d time.Duration) bool
	log  logging.Logger
	// run runs a firing; off the reconcile, in its own goroutine.
	run func(func())
	// events records on an Alert the firing a MaintenanceWindow suppressed; nil records nothing.
	events prevent.Recorder

	mu   sync.Mutex
	last map[types.UID]time.Time
	// noOpen is the Alerts whose last list of incidents found none open (see Recovered.NoOpen): the
	// next pass that reads the Alert OK drops its series record.
	noOpen map[types.UID]bool
}

func (f *firings) markNoOpen(uid types.UID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noOpen == nil {
		f.noOpen = map[types.UID]bool{}
	}
	f.noOpen[uid] = true
}

func (f *firings) forgetNoOpen(uid types.UID) {
	f.mu.Lock()
	delete(f.noOpen, uid)
	f.mu.Unlock()
}

// takeNoOpen reports whether the mark was set, and clears it.
func (f *firings) takeNoOpen(uid types.UID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.noOpen[uid]
	delete(f.noOpen, uid)
	return was
}

// fire starts the incident writer on a firing, off the reconcile: a comparison takes seconds, a
// new incident's RCA minutes. Its records are the alert's `where` rows in source (its logs or its
// traces), one line per distinct record.
//
// ctx is the reconcile's, which ends with it: the firing runs under f.ctx, the process's, so the
// reconcile timeout never cuts an RCA short and a shutdown still stops it. Its incident.fire span
// is a new trace linked to the span ctx holds, provider-runtime's observe (or update, on the pass
// that creates the HyperDX alert), through tracing.Detach, not a child of a span that ends minutes
// before it.
func (f *firings) start(ctx context.Context, a *v1alpha1.Alert, source map[string]any, state string, m maintenance) {
	if state != "ALERT" {
		return
	}
	// Its lines are the span ctx carries: provider-runtime's observe, or update on a creating pass.
	log := logging.WithContext(f.log, ctx)
	// The gate is the OpensIncidents condition the status carries, so the two never disagree.
	c := a.OpensIncidents(f.home, m.at, m.windows)
	// A firing a declared window explains is recorded, with its own once-per-Alert-interval
	// bookkeeping (the status), and takes no slot of the once-per-poll gate below: the first firing
	// after the window must not wait for a slot that a suppressed one used.
	if c.Reason == v1alpha1.ReasonMaintenanceWindow {
		f.suppressed(log, a, m, c.Message)
		return
	}
	// A warming-up absence alert opens no incident yet. Like a window, it takes no slot of the
	// once-per-poll gate below, so the first firing after the span is not made to wait for one.
	// No status record is written for the firing: status.state, stateSince and the condition's
	// message already say that it fires and until when it opens nothing, and a record per firing
	// would be a status write per pass during the warm-up.
	if c.Reason == v1alpha1.ReasonWarmingUp {
		log.Info(fmt.Sprintf("[reconciler] Alert %s fired; %s", hyperdxName(f.home, a), c.Message))
		return
	}
	f.mu.Lock()
	if t, ok := f.last[a.UID]; ok && m.at.Sub(t) < f.interval {
		f.mu.Unlock()
		return
	}
	f.last[a.UID] = m.at
	f.mu.Unlock()
	if c.Status != metav1.ConditionTrue {
		switch c.Reason {
		// The incident writer compares and root-causes the RECORDS (log records or spans) an
		// alert counts. A metric has none, and an aggregated value is not a count (the prompt
		// would describe the wrong threshold), so an aggregated firing is the ALERT state mirrored
		// on the Alert, and HyperDX's notification through the webhook.
		case v1alpha1.ReasonAggregatedValue:
			log.Info(fmt.Sprintf("[reconciler] Alert %s fires on an aggregated value; no incident (incidents read counted log records)", hyperdxName(f.home, a)))
		case v1alpha1.ReasonPaused:
			log.Info(fmt.Sprintf("[reconciler] Alert %s is paused; firing skipped", hyperdxName(f.home, a)))
		default:
			log.Info(fmt.Sprintf("[reconciler] Alert %s opens no incident: %s", hyperdxName(f.home, a), c.Message))
		}
		return
	}
	alert := incident.Alert{Namespace: a.Namespace, References: a.References(f.home), HumanAnalysis: a.Labels[incident.LabelAnalysis] == incident.AnalysisHuman, RecordsAreContext: a.RecordsAreContext(), Alert: compare.Alert{
		Name: a.Name, DisplayName: a.Spec.DisplayName, Where: a.Spec.Where, Interval: a.Spec.Interval,
		Threshold: pyfmt.NumberStr(threshold(a.Spec)), ThresholdType: a.Spec.ThresholdType, Description: a.Spec.Description,
		Runbook: a.Spec.Runbook, Source: a.Spec.Source,
	}, Severity: a.Spec.Severity}
	if a.Aggregated() {
		// Opted in (the condition is True only then): no rows, so no comparison and no records
		// query; each group in ALERT is its own incident.
		if f.fireAggregated == nil {
			return
		}
		alert.Aggregated = aggregatedFiring(a)
		fireCtx := tracing.Detach(f.ctx, ctx)
		f.run(func() { f.fireAggregated(fireCtx, alert) })
		return
	}
	hdx, sourceID, group := f.hdx(), hyperdx.ID(source), compare.GroupOf(a.Spec.Source)
	records := func(ctx context.Context, where string, seconds int) ([]compare.Row, error) {
		// The same condition the HyperDX alert evaluates.
		scoped, why := f.scope.where(a.Namespace, where)
		if why != "" {
			return nil, &compare.NoVerdict{Reason: why}
		}
		var rows []compare.Row
		err := f.inTurn(ctx, hdx.RateLimitKey(), func(ctx context.Context, waited time.Duration) error {
			var err error
			// The window reaches back over the wait too: the records that fired the alert are as old.
			rows, err = hdx.RecordCounts(ctx, sourceID, scoped, seconds+int((waited+time.Second-1)/time.Second), group)
			return err
		})
		return rows, err
	}
	fireCtx := tracing.Detach(f.ctx, ctx)
	f.run(func() { f.fire(fireCtx, alert, records) })
}

// inTurn asks HyperDX a question that is not part of a pass, as the passes ask theirs: not while
// HyperDX refuses calls for its rate limit, and again after a refusal, once the time it named is
// over. The refusal is reported to the governor, so the passes wait for it too. It gives up with
// incident.ErrNoTurn, and the refusal when there was one, rather than wait longer than maxTurn; with
// incident.AtOnce it does not wait at all. ask is told how long it has waited.
//
// It reads the governor and takes no slot: the key has one, and a pass that found it taken would be
// deferred.
func (f *firings) inTurn(ctx context.Context, key string, ask func(ctx context.Context, waited time.Duration) error) error {
	if f.turns == nil {
		return ask(ctx, 0)
	}
	ctx = ratelimit.WithSink(ctx, f.turns)
	wait := f.wait
	if wait == nil {
		wait = sleep
	}
	var waited time.Duration
	longest, last := maxTurn, error(incident.ErrNoTurn)
	if incident.IsAtOnce(ctx) {
		longest = 0
	}
	for {
		hold := heldFor(f.turns, key)
		if hold <= 0 {
			err := ask(ctx, waited)
			if _, refused := httpx.Throttled(err); !refused {
				return err
			}
			last, hold = fmt.Errorf("%w: %w", incident.ErrNoTurn, err), max(heldFor(f.turns, key), time.Second)
		}
		if waited+hold > longest {
			return last
		}
		if !wait(ctx, hold) {
			return ctx.Err()
		}
		waited += hold
	}
}

// maxTurn is the longest inTurn waits: HyperDX's limit is per minute, so it covers two refusals.
const maxTurn = 3 * time.Minute

// heldFor is how long the governor still holds key, 0 when it does not. A little is added, so the
// next call comes after the time HyperDX named and not on it.
func heldFor(g *ratelimit.Governor, key string) time.Duration {
	for _, k := range g.Snapshot().Keys {
		if k.Key == key && k.SecondsToReset > 0 {
			return time.Duration(k.SecondsToReset*float64(time.Second)) + 50*time.Millisecond
		}
	}
	return 0
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// aggregatedFiring is what an aggregated Alert's firing carries: its rule and the groups status
// lists as ALERT (the previous pass's, judged one interval late).
func aggregatedFiring(a *v1alpha1.Alert) *incident.Aggregated {
	ag := &incident.Aggregated{Aggregation: a.Spec.Aggregation, GroupBy: a.Spec.GroupBy, Windows: a.Windows(),
		ThresholdMax: string(a.Spec.ThresholdMax), Truncated: int(a.Status.GroupsTruncated)}
	if a.Spec.MetricRef != nil {
		ag.Metric = a.Spec.MetricRef.Name
	}
	for _, g := range a.Status.Groups {
		ag.Groups = append(ag.Groups, incident.FiringGroup{Key: g.Group, Value: string(g.Value), Since: g.Since})
	}
	// An ungrouped Alert has no groups: its one series' value is status.value, the last completed
	// interval's (empty until a pass has read it), over the threshold since the state began.
	if len(a.Spec.GroupBy) == 0 && a.Status.Value != "" {
		ag.Groups = []incident.FiringGroup{{Value: string(a.Status.Value), Since: a.Status.StateSince}}
	}
	return ag
}

// liveState is the state the HyperDX alert reports, "" when it reports none: an absent state key
// reads as OK everywhere else in a pass, but a close is never judged on a state nobody read.
func liveState(alert map[string]any) string {
	v, ok := alert["state"]
	if !ok || v == nil {
		return ""
	}
	return pyfmt.Str(v)
}

// recover hands an Alert that is back to normal to the incident writer, off the reconcile: the
// writer closes the incidents of it that have no analysis (incident.Writer.CloseRecovered). The
// Alert is judged here, from what the pass already read, so nothing else is asked of HyperDX:
//   - the Alert declares that OK means recovered (observability.krateo.io/ok-means-recovered: "true");
//     without it nothing is closed, whatever the state and the time;
//   - the live state was read and is OK, and has been since status.stateSince, at least
//     recoveredAfter ago; an empty or unparseable stateSince is not recovered, and neither is a
//     PENDING or ALERT state (stateSince moves on every transition, so OK, ALERT, OK starts again);
//   - the Alert is not paused, in a maintenance window or warming up, and the windows could be read;
//   - the OK is the result of an evaluation: a HyperDX alert made anew, or pushed to, starts OK
//     without having been evaluated, so nothing closes before status.lastPushedAt plus
//     WarmupLength (Alert.EvaluatedAfter), and none at all for an Alert with no such time;
//   - data arrived: ev asks HyperDX, only once there is an incident that could close, whether every
//     piece of the recovery time has rows or points (see evidence.go). An OK that nobody measured
//     is not a recovery.
//
// A read that failed never gets here: Observe returns before.
func (f *firings) recover(ctx context.Context, a *v1alpha1.Alert, live string, m maintenance, ev *evidenceQuery, digest string) {
	if f.recovered == nil || f.recoveredAfter <= 0 || live != "OK" || a.Status.State != "OK" || m.unread != "" {
		return
	}
	// A state HyperDX could not refresh is no recovery: the OK may be the one from before its queries failed.
	if notEvaluating(a) {
		return
	}
	// OK is no proof of recovery for most alerts: only one that declares it (AnnotationOKMeansRecovered) is closed.
	if !a.OKMeansRecovered() {
		return
	}
	since, err := time.Parse(time.RFC3339, a.Status.StateSince)
	if err != nil || m.at.Sub(since) < f.recoveredAfter {
		return
	}
	switch a.OpensIncidents(f.home, m.at, m.windows).Reason {
	case v1alpha1.ReasonPaused, v1alpha1.ReasonMaintenanceWindow, v1alpha1.ReasonWarmingUp:
		return
	}
	if after, ok := a.EvaluatedAfter(); !ok || m.at.Before(after) {
		return
	}
	// The window is worked out here, from the Alert as this pass read it: the question runs later, off
	// the reconcile, and must not read an Alert a later pass is changing.
	from, at := evidenceFrom(a, since, m.at, f.recoveredAfter), m.at
	tracked := trackedOf(a)
	r := incident.Recovered{Namespace: a.Namespace, Name: a.Name, Since: since, At: m.at, Severity: a.Spec.Severity,
		Because: closedBecause(a, ev, from, at, since, len(tracked)),
		Evidence: func(ctx context.Context) error {
			if err := ev.checkSince(ctx, from, at, since); err != nil {
				return err
			}
			if ev != nil && ev.series != nil {
				return ev.series.checkSeries(ctx, from, at, since, tracked)
			}
			return nil
		}}
	if tracksSeries(a) {
		uid := a.UID
		r.Series, r.NoOpen = seriesProof(a, digest), func() { f.markNoOpen(uid) }
	}
	runCtx := tracing.Detach(f.ctx, ctx)
	f.run(func() { f.recovered(runCtx, r) })
}

// suppressed records a firing a MaintenanceWindow explained. message is the OpensIncidents
// message, which names the window after its fixed prefix.
//
// The record is written at most once per Alert interval: the status itself says when the last one
// was, so the passes in between, and a restart of the provider, write nothing, and a quiet pass
// leaves the status as it found it. A different window is recorded at once.
func (f *firings) suppressed(log logging.Logger, a *v1alpha1.Alert, m maintenance, message string) {
	window := strings.TrimPrefix(message, v1alpha1.MaintenanceMessagePrefix)
	if last := a.Status.LastSuppressed; last != nil && last.Window == window && m.at.Sub(last.At.Time) < a.IntervalDuration() {
		return
	}
	a.Status.LastSuppressed = &v1alpha1.Suppression{Window: window, At: metav1.NewTime(m.at)}
	log.Info(fmt.Sprintf("[reconciler] Alert %s fired; %s", hyperdxName(f.home, a), message))
	if f.events != nil {
		f.events.Event(a, prevent.Normal(v1alpha1.EventSuppressedForMaintenance, "Suppress", "fired; "+message))
	}
}

func (f *firings) forget(uid types.UID) {
	f.mu.Lock()
	delete(f.last, uid)
	f.mu.Unlock()
}
