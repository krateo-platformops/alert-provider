package alert

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
)

// A deleted Alert is kept until HyperDX has deleted its alert and dashboard: an alert left there goes
// on notifying with no Alert that explains it. The wait has an end (deletions.wait), so an Alert is
// never kept for good by a HyperDX that is gone. An Alert let go that way writes one line,
// `[reconciler] Alert NAME let go, HyperDX may keep its alert: ...`, which an alert over the
// provider's log can count.

// ownTries is the least time this process has tried before it lets an Alert go, or the whole wait
// when that is shorter. The wait counts from the deletion, so a provider that was stopped for longer
// than the wait would else let the Alert go at its first call, which may come before HyperDX is up.
const ownTries = 5 * time.Minute

// deletions bounds how long deleted Alerts wait for HyperDX. The zero value lets an Alert go at the
// first failure.
type deletions struct {
	// wait is how long after its deletion an Alert is kept while HyperDX does not delete its alert.
	wait time.Duration
	// home is the provider's own namespace; kube reads it uncached. While that namespace is being
	// deleted nothing waits: the provider, and as a rule HyperDX, go with it, and an Alert kept by a
	// provider that is gone keeps the namespace.
	home string
	kube client.Reader

	mu sync.Mutex
	// first is when this process first failed to delete an Alert's HyperDX objects.
	first map[types.UID]time.Time
}

// failed records a failed deletion at the instant at, and says whether the Alert is kept and until
// when. The end stays the same from one pass to the next, so a message that names it does too.
func (d *deletions) failed(ctx context.Context, a *v1alpha1.Alert, at time.Time) (until time.Time, kept bool) {
	if d == nil || d.wait <= 0 || a.DeletionTimestamp == nil || d.leaving(ctx) {
		return time.Time{}, false
	}
	own := min(d.wait, ownTries)
	d.mu.Lock()
	defer d.mu.Unlock()
	first, ok := d.first[a.UID]
	if !ok {
		first = at
		if d.first == nil {
			d.first = map[types.UID]time.Time{}
		}
		// The entries of Alerts let go, or freed by hand, go here.
		for k, t := range d.first {
			if at.Sub(t) > 2*(d.wait+own) {
				delete(d.first, k)
			}
		}
		d.first[a.UID] = first
	}
	until = a.DeletionTimestamp.Add(d.wait)
	if e := first.Add(own); e.After(until) {
		until = e
	}
	return until, at.Before(until)
}

// done forgets an Alert whose HyperDX objects are deleted.
func (d *deletions) done(uid types.UID) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.first, uid)
}

// leaving says the provider's own namespace is being deleted. A namespace that cannot be read is
// taken as one that stays.
func (d *deletions) leaving(ctx context.Context) bool {
	if d.kube == nil || d.home == "" {
		return false
	}
	var ns corev1.Namespace
	return d.kube.Get(ctx, types.NamespacedName{Name: d.home}, &ns) == nil && ns.DeletionTimestamp != nil
}

// remove deletes the HyperDX alert, then its dashboard, and clears the id of each one that is gone;
// one HyperDX does not know (404) is gone. It stops at the first failure: the dashboard of an alert
// that is still there stays, and a HyperDX that does not answer costs a pass one timeout, not two.
func (e *external) remove(ctx context.Context, a *v1alpha1.Alert) error {
	for _, o := range []struct {
		id  *string
		del func(context.Context, string) error
	}{{&a.Status.HyperdxAlertID, e.hdx.DeleteAlert}, {&a.Status.HyperdxDashboardID, e.hdx.DeleteDashboard}} {
		if *o.id == "" {
			continue
		}
		if err := o.del(ctx, *o.id); err != nil && httpx.Code(err) != http.StatusNotFound {
			return e.answered(a, err)
		}
		*o.id = ""
	}
	return nil
}

// notRemoved decides on an Alert whose HyperDX objects are not deleted: the error keeps it, and
// provider-runtime tries again with growing pauses, up to a minute; nil lets it go.
func (e *external) notRemoved(ctx context.Context, a *v1alpha1.Alert, err error) error {
	if ctx.Err() != nil {
		return err // the pass was cut short, a provider that stops say: HyperDX refused nothing
	}
	if until, kept := e.deletions.failed(ctx, a, clock()); kept {
		return fmt.Errorf("HyperDX has not deleted the alert yet; the Alert is kept and this is tried again until %s: %w",
			until.UTC().Format(time.RFC3339), err)
	}
	logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s let go, HyperDX may keep its alert: alert %q, dashboard %q: %v",
		hyperdxName(e.home, a), a.Status.HyperdxAlertID, a.Status.HyperdxDashboardID, err))
	a.Status.HyperdxAlertID, a.Status.HyperdxDashboardID = "", ""
	return nil
}
