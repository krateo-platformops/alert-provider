package alert

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/tracing/tracingtest"
)

const letGoLine = "let go, HyperDX may keep its alert"

// deleting is a harness whose one Alert is synced and then deleted, with a wait of an hour, a clock
// the test moves, and HyperDX answering code to every DELETE (0 answers as HyperDX does).
func deleting(t *testing.T, code *int) (*harness, *time.Time, v1alpha1.AlertStatus) {
	t.Helper()
	h := newHarness(t, alertCR(k, "w", v1alpha1.AlertStatus{}))
	h.pass(1)
	st := h.status(k)
	h.conn.deletions = deletions{wait: time.Hour}
	h.api.Fail = func(method, _, _ string) int {
		if method == http.MethodDelete {
			return *code
		}
		return 0
	}
	if err := h.kube.Delete(ctx, h.get(k)); err != nil {
		t.Fatal(err)
	}
	now := h.get(k).DeletionTimestamp.Time
	setClock(t, &now)
	return h, &now, st
}

func has(l *tracingtest.Logs, sub string) bool { return strings.Contains(l.Raw(), sub) }

func (h *harness) gone() bool {
	return h.kube.Get(ctx, types.NamespacedName{Namespace: ns, Name: k}, &v1alpha1.Alert{}) != nil
}

// A deleted Alert stays while HyperDX does not delete its alert, whatever the answer, and goes when
// it does, with nothing left there and no line of an Alert let go.
// MUTATION: ignoring the error of the deletion fails this.
func TestADeletedAlertWaitsForHyperDX(t *testing.T) {
	for _, answer := range []int{500, 503, 401, 400, 429} {
		code := answer
		h, now, st := deleting(t, &code)
		logs := h.captureLogs()
		for range 5 {
			*now = now.Add(10 * time.Minute)
			h.pass(1)
			if h.gone() {
				t.Fatalf("%d: the Alert went with its HyperDX alert left behind", answer)
			}
		}
		if h.api.Get("dashboards", st.HyperdxDashboardID) == nil {
			t.Errorf("%d: the dashboard went before its alert", answer)
		}
		code = 0
		h.pass(2)
		if !h.gone() {
			t.Errorf("%d: the Alert is kept though HyperDX deletes again", answer)
		}
		if n := len(h.api.All("alerts")) + len(h.api.All("dashboards")); n != 0 {
			t.Errorf("%d: %d objects left in HyperDX", answer, n)
		}
		if has(logs, letGoLine) {
			t.Errorf("%d: an Alert HyperDX deleted is said to be let go", answer)
		}
	}
}

// After the wait the Alert goes, and one line names what may be left.
// MUTATION: a wait that never ends, or one without the line, fails this.
func TestADeletedAlertIsLetGoAfterTheWait(t *testing.T) {
	code := 503
	h, now, st := deleting(t, &code)
	logs := h.captureLogs()
	h.pass(1)
	*now = now.Add(59 * time.Minute)
	h.pass(1)
	if h.gone() || has(logs, letGoLine) {
		t.Fatal("the Alert was let go before the wait ended")
	}
	*now = now.Add(2 * time.Minute)
	h.pass(2)
	if !h.gone() {
		t.Fatal("the Alert is kept after the wait")
	}
	l := logs.One(letGoLine)
	for _, want := range []string{"[reconciler] Alert " + k + " let go", st.HyperdxAlertID, st.HyperdxDashboardID, "503"} {
		if !strings.Contains(l.Msg, want) {
			t.Errorf("the line %q does not name %q", l.Msg, want)
		}
	}
	if has(logs, "finalized Alert") {
		t.Error("an Alert that was let go is said to be finalized")
	}
}

// The wait counts from the deletion, so a restarted provider goes on with the same end; but it tries
// for ownTries itself before it lets go, also when the wait was over before it started.
// MUTATION: counting from the first failure alone, or from the deletion alone, fails this.
func TestARestartKeepsTheEndOfTheWait(t *testing.T) {
	code := 503
	h, now, _ := deleting(t, &code)
	h.pass(1)
	*now = now.Add(50 * time.Minute)
	h.conn.deletions = deletions{wait: time.Hour} // a restart
	h.pass(1)
	*now = now.Add(9 * time.Minute)
	h.pass(1)
	if h.gone() {
		t.Fatal("let go before the wait ended")
	}
	*now = now.Add(2 * time.Minute)
	h.pass(2)
	if !h.gone() {
		t.Error("a restart made the wait longer")
	}

	h, now, _ = deleting(t, &code)
	*now = now.Add(3 * time.Hour) // the provider was stopped meanwhile
	h.pass(1)
	*now = now.Add(ownTries - time.Second)
	h.pass(1)
	if h.gone() {
		t.Fatal("let go before this process tried for ownTries")
	}
	*now = now.Add(2 * time.Second)
	h.pass(2)
	if !h.gone() {
		t.Error("kept after ownTries")
	}
}

// An object HyperDX does not know is deleted: the Alert goes at once.
// MUTATION: taking a 404 for a failure fails this.
func TestAnAlertHyperDXDoesNotKnowIsDeletedAtOnce(t *testing.T) {
	code := 0
	h, _, st := deleting(t, &code)
	h.api.Delete("alerts", st.HyperdxAlertID)
	h.api.Delete("dashboards", st.HyperdxDashboardID)
	logs := h.captureLogs()
	h.pass(2)
	if !h.gone() || has(logs, letGoLine) {
		t.Errorf("gone %v, let go %v; want gone and not let go", h.gone(), has(logs, letGoLine))
	}
}

// What is deleted already is not asked for again when the dashboard fails.
func TestADeletionGoesOnWhereItStopped(t *testing.T) {
	code := 0
	h, _, st := deleting(t, &code)
	h.api.Fail = func(method, kind, _ string) int {
		if method == http.MethodDelete && kind == "dashboards" {
			return 500
		}
		return 0
	}
	h.pass(1)
	got := h.status(k)
	eq(t, "alert id", got.HyperdxAlertID, "")
	eq(t, "dashboard id", got.HyperdxDashboardID, st.HyperdxDashboardID)
	h.api.Fail = nil
	h.pass(2)
	if !h.gone() || len(h.api.All("dashboards")) != 0 {
		t.Error("the dashboard, or the Alert, is left")
	}
}

// While the provider's own namespace is being deleted nothing waits; while it is not, or cannot be
// read, the wait holds.
// MUTATION: leaving() that always says no, or yes on an error, fails this.
func TestNothingWaitsWhileTheProvidersNamespaceIsDeleted(t *testing.T) {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Finalizers: []string{"test/hold"}}}
	for _, c := range []struct {
		name          string
		there, leaves bool
	}{{"stays", true, false}, {"is being deleted", true, true}, {"cannot be read", false, false}} {
		code := 503
		h, _, _ := deleting(t, &code)
		b := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme)
		if c.there {
			b = b.WithObjects(namespace.DeepCopy())
		}
		reader := b.Build()
		if c.leaves {
			if err := reader.Delete(ctx, namespace.DeepCopy()); err != nil {
				t.Fatal(err)
			}
		}
		h.conn.deletions = deletions{wait: time.Hour, home: ns, kube: client.Reader(reader)}
		h.pass(2)
		if h.gone() != c.leaves {
			t.Errorf("the namespace %s: gone %v, want %v", c.name, h.gone(), c.leaves)
		}
	}
}

// A pass cut short, as by a provider that stops, lets nothing go, also without a wait.
// MUTATION: dropping the check of the context fails this.
func TestAPassCutShortLetsNothingGo(t *testing.T) {
	code := 0
	h, _, _ := deleting(t, &code)
	h.conn.deletions = deletions{}
	a := h.get(k)
	ext, err := h.conn.Connect(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if err := ext.Delete(stopped, a); err == nil || a.Status.HyperdxAlertID == "" {
		t.Errorf("err %v, alert id %q: a stopped pass let the Alert go", err, a.Status.HyperdxAlertID)
	}
}

// Through provider-runtime: an unreachable HyperDX leaves the Alert with Synced=False, the reason and
// the end of the wait, the same text on every pass, and a pass that asks to be tried again.
func TestAWaitingAlertSaysSo(t *testing.T) {
	code := 0
	h, now, _ := deleting(t, &code)
	h.conn.hdx = func() *hyperdx.Client { return hyperdx.New("http://127.0.0.1:1", "k") }
	r := h.runtime()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: k}}
	end := now.Add(time.Hour).UTC().Format(time.RFC3339)
	var first string
	for i := range 3 {
		if _, err := r.Reconcile(ctx, req); err == nil {
			t.Fatal("the pass ended without an error, so nothing tries again with growing pauses")
		}
		c := h.get(k).GetCondition(prv1.TypeSynced)
		eq(t, "synced", c.Status, metav1.ConditionFalse)
		if !strings.Contains(c.Message, "tried again until "+end) {
			t.Errorf("Synced says %q, want the end %s", c.Message, end)
		}
		if i == 0 {
			first = c.Message
		}
		eq(t, "message", c.Message, first)
		*now = now.Add(time.Minute)
	}
}
