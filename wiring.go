package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/krateo-platformops/provider-runtime/pkg/controller"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/controllers/alert"
	"github.com/krateo-platformops/alert-provider/internal/controllers/common/option"
	"github.com/krateo-platformops/alert-provider/internal/controllers/maintenancewindow"
	"github.com/krateo-platformops/alert-provider/internal/controllers/reanalysis"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
	"github.com/krateo-platformops/alert-provider/internal/webhook"
)

// controllerSet is what run hands the controllers; the tests build one over a real API server.
type controllerSet struct {
	Namespace string
	// Interval is the poll interval of the Alert passes.
	Interval time.Duration
	// HyperDX makes the HyperDX client; nil leaves the Alert controller (and the seeder) off.
	HyperDX                    func() *hyperdx.Client
	WebhookName, WebhookTarget string
	DefaultAlerts              string
	Writer                     *incident.Writer
	// Windows says the MaintenanceWindow kind is served and cached (cacheOptions got the same
	// answer). Without it no window is read, every Alert says so, and a watcher restarts the
	// process when the kind appears.
	Windows bool
	// Evaluating are the rules of the platform incident (NOT_EVALUATING_AFTER) and of the incident of one Alert whose query
	// keeps failing (ALERT_NOT_EVALUATING_AFTER); both zero leave only the condition.
	Evaluating alert.EvaluatingOptions
	// DeleteWait is how long a deleted Alert is kept while HyperDX does not delete its alert (DELETE_WAIT).
	DeleteWait time.Duration
	// PlatformNamespaces are further namespaces whose Alerts read the rows of every namespace (config.platformNamespaces).
	PlatformNamespaces []string
	// KindCheck is how often the watcher asks again for the kind while it is not served.
	KindCheck time.Duration
	Log       logging.Logger
}

// setupControllers adds every controller of the provider to the manager: the Alert controller
// and its seeder (when HyperDX is configured), the MaintenanceWindow controller, the kind
// watcher, and the reanalysis controller. run and the tests call this one function, so what a
// test exercises is what runs.
func setupControllers(ctx context.Context, mgr ctrl.Manager, c controllerSet) error {
	if c.HyperDX != nil {
		maxThrottle := alert.MaxThrottle
		controllerOptions := controller.Options{
			Logger:       c.Log,
			PollInterval: c.Interval,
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
			Namespace:          c.Namespace,
			PlatformNamespaces: c.PlatformNamespaces,
			HyperDX:            c.HyperDX,
			WebhookName:        c.WebhookName,
			WebhookTarget:      c.WebhookTarget,
			Writer:             c.Writer,
			FiringContext:      ctx,
			Windows:            c.Windows,
			Evaluating:         c.Evaluating,
			DeleteWait:         c.DeleteWait,
		}); err != nil {
			return fmt.Errorf("cannot set up the Alert controller: %w", err)
		}
		if err := mgr.Add(&alert.Seeder{Reader: mgr.GetAPIReader(), Client: mgr.GetClient(), Namespace: c.Namespace,
			Defaults: c.DefaultAlerts, Interval: c.Interval, Log: c.Log}); err != nil {
			return err
		}
	}

	if c.Windows {
		if err := maintenancewindow.Setup(mgr); err != nil {
			return fmt.Errorf("cannot set up the MaintenanceWindow controller: %w", err)
		}
	} else {
		w := &kindWatcher{serves: func() bool {
			return serves(mgr.GetConfig(), v1alpha1.SchemeGroupVersion.String(), v1alpha1.MaintenanceWindowKind)
		}, every: c.KindCheck, log: c.Log}
		if err := mgr.Add(w); err != nil {
			return err
		}
	}
	if err := reanalysis.Setup(mgr, reanalysis.Options{Writer: c.Writer, AnalysisContext: ctx, Log: c.Log}); err != nil {
		return fmt.Errorf("cannot set up the reanalysis controller: %w", err)
	}
	return nil
}

// startProvider is the only way the provider starts its manager: it sets up every controller
// (setupControllers), serves the webhook on addr, and runs the manager, until one of them ends.
// run calls it and nothing else starts the manager, and the tests call it, so what they run is
// what runs; TestRunStartsTheManagerOnlyThroughStartProvider holds run to that.
func startProvider(ctx context.Context, mgr ctrl.Manager, c controllerSet, addr string, log logging.Logger) error {
	if err := setupControllers(ctx, mgr, c); err != nil {
		return err
	}
	errs := make(chan error, 2)
	go func() { errs <- webhook.Serve(ctx, addr, log) }()
	go func() { errs <- mgr.Start(ctx) }()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return nil
	}
}

// errWindowKindAppeared stops the process on purpose: it started before the MaintenanceWindow
// kind was served, so it reads no window, and the cache and the controllers that read it are
// decided at start. The process restarts, and reads them. The Alerts say, until then, that they
// read none (the MaintenanceWindowsRead condition).
var errWindowKindAppeared = errors.New("the MaintenanceWindow kind is now served: exiting so that the restart reads maintenance windows")

// kindWatcher asks, every `every`, whether the MaintenanceWindow kind is served, while the
// provider is running without it, and stops the manager with errWindowKindAppeared when it is.
type kindWatcher struct {
	serves func() bool
	every  time.Duration
	log    logging.Logger
}

// Start runs until the context ends or the kind appears.
func (w *kindWatcher) Start(ctx context.Context) error {
	every := w.every
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if w.serves() {
				w.log.Info("[reconciler] " + errWindowKindAppeared.Error())
				return errWindowKindAppeared
			}
			w.log.Info("[reconciler] the MaintenanceWindow kind is still not served: no maintenance window is read, and no firing is suppressed (install the alert-provider-crds chart; the provider restarts by itself when it appears)")
		}
	}
}
