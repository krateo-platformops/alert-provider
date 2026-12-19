// Package maintenancewindow is the controller of MaintenanceWindow objects. It keeps a window's
// status current: status.phase (Scheduled, Active, Settling, Ended), status.declaredLate and the
// InEffect condition. It writes the status at the window's edges only, and asks to be woken at the
// next one; a pass that finds the status as it should be writes nothing.
//
// It does not decide which Alerts a window suppresses: the Alert controller reads the windows
// itself and applies the rule (v1alpha1.Suppressing). A window's phase is for the people who read it.
package maintenancewindow

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
)

// Slack is how long after an edge the controller wakes, so that a timer that fires a hair early
// still finds the edge behind it.
const Slack = time.Second

// Reconciler writes the status of MaintenanceWindows.
type Reconciler struct {
	Client client.Client
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Setup adds the controller to the manager. It reconciles on a window's creation, deletion and
// spec change, and by its own requeue at each edge; its status writes reconcile nothing.
func Setup(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("maintenancewindow").
		For(&v1alpha1.MaintenanceWindow{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(&Reconciler{Client: mgr.GetClient()})
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Reconcile brings the status to the window's phase at now, writing it only if it differs, and
// requeues for the next edge.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var w v1alpha1.MaintenanceWindow
	if err := r.Client.Get(ctx, req.NamespacedName, &w); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if w.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}
	now := r.now()
	want := w.DeepCopy()
	Describe(want, now)
	if !statusEqual(w.Status, want.Status) {
		if err := r.Client.Status().Update(ctx, want); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, fmt.Errorf("cannot write the status of window %s: %w", w.Name, err)
		}
	}
	if edge, ok := w.NextEdge(now); ok {
		return ctrl.Result{RequeueAfter: edge.Sub(now) + Slack}, nil
	}
	return ctrl.Result{}, nil
}

// Describe sets w's status to what it is at now: the phase, declaredLate and the InEffect
// condition, which keeps its lastTransitionTime while its status holds.
func Describe(w *v1alpha1.MaintenanceWindow, now time.Time) {
	phase := w.PhaseAt(now)
	w.Status.Phase = phase
	w.Status.DeclaredLate = w.WasDeclaredLate()
	c := metav1.Condition{Type: v1alpha1.ConditionInEffect, Reason: phase, LastTransitionTime: metav1.NewTime(now)}
	switch phase {
	case v1alpha1.WindowActive:
		c.Status, c.Message = metav1.ConditionTrue, "The window has started and has not ended."
	case v1alpha1.WindowSettling:
		c.Status, c.Message = metav1.ConditionTrue, "The window has ended; its settle period has not."
	case v1alpha1.WindowScheduled:
		c.Status, c.Message = metav1.ConditionFalse, "The window has not started."
	default:
		c.Status, c.Message = metav1.ConditionFalse, "The window and its settle period are over."
	}
	meta.SetStatusCondition(&w.Status.Conditions, c)
}

// statusEqual compares what a pass writes. The condition times are left out: an unchanged
// condition keeps its time.
func statusEqual(a, b v1alpha1.MaintenanceWindowStatus) bool {
	if a.Phase != b.Phase || a.DeclaredLate != b.DeclaredLate || len(a.Conditions) != len(b.Conditions) {
		return false
	}
	for i := range a.Conditions {
		x, y := a.Conditions[i], b.Conditions[i]
		if x.Type != y.Type || x.Status != y.Status || x.Reason != y.Reason || x.Message != y.Message {
			return false
		}
	}
	return true
}
