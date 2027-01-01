package alert

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	plconditions "github.com/krateo-platformops/plumbing/conditions"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
)

// An Alert is refused by the provider (its spec cannot work) or by HyperDX (it answers 400 or 422 to
// what the provider sends). Both write one line, `[reconciler] Alert NAME refused: WHY`, which an
// alert over the provider's log can count: at the first refusal, when the reason changes, and again
// every refusalRepeat while it stands.

// refusalRepeat is how often a standing refusal is said again: once a day. An hour less than one,
// so an alert that looks back 24 hours over the line does not turn OK between two of them.
const refusalRepeat = 23 * time.Hour

// hyperdxAnswered begins the reason of a refusal by HyperDX.
const hyperdxAnswered = "HyperDX answered "

// refusalLog is when each refused Alert was last said to be refused, and why. In memory: a restarted
// provider says each standing refusal once more. The zero value is ready to use.
type refusalLog struct {
	mu   sync.Mutex
	said map[types.UID]refusalLine
}

type refusalLine struct {
	why string
	at  time.Time
}

// due says whether the refusal is to be written now, and then counts it as written. Without a log
// (nil) every refusal is due.
func (r *refusalLog) due(uid types.UID, why string, at time.Time) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if l, ok := r.said[uid]; ok && l.why == why && at.Sub(l.at) < refusalRepeat {
		return false
	}
	if r.said == nil {
		r.said = map[types.UID]refusalLine{}
	}
	// An Alert deleted while refused may leave without a Delete: its entry goes here.
	for k, l := range r.said {
		if at.Sub(l.at) > 2*refusalRepeat {
			delete(r.said, k)
		}
	}
	r.said[uid] = refusalLine{why: why, at: at}
	return true
}

// forget drops an Alert that is no longer refused, so its next refusal is written at once.
func (r *refusalLog) forget(uid types.UID) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.said, uid)
}

// sayRefused writes the refusal's line when it is due.
func (e *external) sayRefused(ctx context.Context, a *v1alpha1.Alert, why string) {
	if e.refusals.due(a.UID, why, clock()) {
		logging.WithContext(e.log, ctx).Info(fmt.Sprintf("[reconciler] Alert %s refused: %s", hyperdxName(e.home, a), why))
	}
}

// contentRefusal is why HyperDX refused what it was sent, "" when err is anything else. Only 400 and
// 422 speak of the content: a login error, a rate limit, a timeout or a 5xx says nothing about the Alert.
// The reason names the field and the rule (hyperdx.Client).
func contentRefusal(err error) string {
	var se *httpx.StatusError
	if !errors.As(err, &se) || se.Throttled || (se.Code != http.StatusBadRequest && se.Code != http.StatusUnprocessableEntity) {
		return ""
	}
	why := fmt.Sprintf("%s%d", hyperdxAnswered, se.Code)
	if se.Body != "" {
		why += ": " + se.Body
	}
	return why
}

// refusedByHyperDX says the Alert reads refused by HyperDX for the spec it has now.
func refusedByHyperDX(a *v1alpha1.Alert) bool {
	c := a.GetCondition(prv1.TypeReady)
	return c.Status == metav1.ConditionFalse && c.Reason == plconditions.ReasonBlockedUntilSpecChange &&
		strings.HasPrefix(c.Message, hyperdxAnswered) && a.Status.ObservedGeneration == a.Generation
}

// notCreated records a create that failed. Content that HyperDX refused is a refusal: Ready, phase
// and error say why. The error is still returned, so the create is tried again: another HyperDX may
// accept it.
func (e *external) notCreated(ctx context.Context, a *v1alpha1.Alert, err error) error {
	why := contentRefusal(err)
	if why == "" {
		return failed(a, err)
	}
	a.Status.Phase, a.Status.Error = v1alpha1.PhaseInvalid, why
	setRefused(a, why)
	e.sayRefused(ctx, a, why)
	return err
}
