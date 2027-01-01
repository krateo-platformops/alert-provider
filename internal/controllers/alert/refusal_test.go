package alert

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	plconditions "github.com/krateo-platformops/plumbing/conditions"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
)

// refusalPattern is how an alert over the provider's log finds the line on its field msg: every line a
// refusal writes must match it, and no line of a failure that is not a refusal may.
var refusalPattern = regexp.MustCompile(`^[[]reconciler[]] Alert [^:]+ refused: `)

const tooLong = `{"message":"Body validation failed: tiles.0.config.select.0.where: String must contain at most 10000 character(s)"}`

// refusalHarness runs provider-runtime's own reconciler with its lines captured too.
func refusalHarness(t *testing.T, now *time.Time, alerts ...*v1alpha1.Alert) (h *harness, pass func() error, raw func() string, refusals func() []string) {
	t.Helper()
	setClock(t, now)
	h = newHarness(t, alerts...)
	logs := h.captureLogs()
	pass = func() error {
		_, err := h.runtime(reconciler.WithLogger(logs.Logger)).Reconcile(ctx,
			reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: k}})
		return err
	}
	refusals = func() (out []string) {
		for _, l := range logs.Lines() {
			if refusalPattern.MatchString(l.Msg) {
				out = append(out, l.Msg)
			}
		}
		return out
	}
	return h, pass, logs.Raw, refusals
}

// firstLine is the first line, "" when there is none.
func firstLine(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[0]
}

// answer makes HyperDX answer code and body to every write of kind, "" for any.
func (h *harness) answer(code int, body, kind string) {
	h.api.FailBody = body
	h.api.Fail = func(method, k, _ string) int {
		if method == "GET" || k == "webhooks" || (kind != "" && k != kind) {
			return 0
		}
		return code
	}
}

func TestANewAlertHyperDXRefusesSaysSoEverywhereAndOnceADay(t *testing.T) {
	for _, code := range []int{400, 422} {
		for _, kind := range []string{"dashboards", "alerts"} {
			now := clockOn(10, 0, 0)
			h, pass, _, refusals := refusalHarness(t, &now, alertCR(k, "SeverityText = 'error'", v1alpha1.AlertStatus{}))
			h.answer(code, tooLong, kind)
			if err := pass(); err == nil {
				t.Fatal("the refused create must be an error, so it is tried again")
			}
			a := h.get(k)
			eq(t, "phase", a.Status.Phase, v1alpha1.PhaseInvalid)
			ready := a.GetCondition(prv1.TypeReady)
			eq(t, "ready", ready.Status, metav1.ConditionFalse)
			eq(t, "reason", ready.Reason, plconditions.ReasonBlockedUntilSpecChange)
			for what, text := range map[string]string{"error": a.Status.Error, "ready message": ready.Message} {
				if !strings.HasPrefix(text, "HyperDX answered 4") || !strings.Contains(text, "at most 10000 character(s)") {
					t.Errorf("%s: %q", what, text)
				}
			}
			eq(t, "synced", a.GetCondition(prv1.TypeSynced).Status, metav1.ConditionFalse)
			eq(t, "one line", len(refusals()), 1)

			// It stands: no second line within the day, and Ready does not move.
			for range 5 {
				now = now.Add(time.Hour)
				_ = pass()
			}
			eq(t, "still one line", len(refusals()), 1)
			eq(t, "ready does not move", h.get(k).GetCondition(prv1.TypeReady).LastTransitionTime.Unix(), ready.LastTransitionTime.Unix())
			// The next one comes before the first is 24 hours old, and there is one.
			now = clockOn(10, 0, 0).Add(refusalRepeat)
			_ = pass()
			now = now.Add(time.Hour)
			_ = pass()
			eq(t, "one more a day later", len(refusals()), 2)
		}
	}
	if refusalRepeat >= 24*time.Hour {
		t.Errorf("refusalRepeat %s: an alert over the last 24 hours turns OK between two lines", refusalRepeat)
	}
}

func TestACorrectedAlertBecomesReadyAndTheLineStops(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, pass, _, refusals := refusalHarness(t, &now, alertCR(k, "a long one", v1alpha1.AlertStatus{}))
	h.answer(400, tooLong, "")
	_ = pass()
	eq(t, "refused", h.status(k).Phase, v1alpha1.PhaseInvalid)

	h.api.Fail = nil
	h.edit(k, func(a *v1alpha1.Alert) { a.Spec.Where = "a short one" })
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	a := h.get(k)
	eq(t, "phase", a.Status.Phase, v1alpha1.PhaseSynced)
	eq(t, "error", a.Status.Error, "")
	eq(t, "ready", a.GetCondition(prv1.TypeReady).Status, metav1.ConditionTrue)
	eq(t, "synced", a.GetCondition(prv1.TypeSynced).Status, metav1.ConditionTrue)
	now = now.Add(3 * refusalRepeat)
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	eq(t, "no further line", len(refusals()), 1)

	// The same refusal again is a new one, and is said at once.
	h.answer(400, tooLong, "")
	h.edit(k, func(a *v1alpha1.Alert) { a.Spec.Where = "a long one" })
	_ = pass()
	eq(t, "said again", len(refusals()), 2)
}

func TestAChangeHyperDXRefusesIsSaidAndTheOldAlertStaysReady(t *testing.T) {
	now := clockOn(10, 0, 0)
	h, pass, _, refusals := refusalHarness(t, &now, alertCR(k, "a short one", v1alpha1.AlertStatus{}))
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	h.answer(400, tooLong, "")
	h.edit(k, func(a *v1alpha1.Alert) { a.Spec.Where = "a long one" })
	_ = pass()
	now = now.Add(time.Hour)
	_ = pass()
	a := h.get(k)
	eq(t, "phase", a.Status.Phase, v1alpha1.PhaseSpecDrift)
	eq(t, "ready", a.GetCondition(prv1.TypeReady).Status, metav1.ConditionTrue)
	eq(t, "one line", len(refusals()), 1)
	if l := firstLine(refusals()); !strings.Contains(l, "in force") {
		t.Errorf("the line does not say that the change is not in force: %q", l)
	}
	h.api.Fail = nil
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	eq(t, "phase after", h.status(k).Phase, v1alpha1.PhaseSynced)
	eq(t, "no further line", len(refusals()), 1)
}

// What says nothing about the Alert's content is no refusal, on a create and on a change.
func TestAnOutageARateLimitAndALoginErrorAreNoRefusal(t *testing.T) {
	for _, code := range []int{401, 403, 404, 408, 429, 500, 502, 503} {
		now := clockOn(10, 0, 0)
		h, pass, _, refusals := refusalHarness(t, &now, alertCR(k, "a short one", v1alpha1.AlertStatus{}))
		h.answer(code, "no", "")
		_ = pass()
		eq(t, "no line on a create", len(refusals()), 0)
		if p := h.status(k).Phase; p == v1alpha1.PhaseInvalid {
			t.Errorf("%d: phase %s", code, p)
		}
		h.api.Fail = nil
		if err := pass(); err != nil {
			t.Fatal(code, err)
		}
		h.answer(code, "no", "")
		h.edit(k, func(a *v1alpha1.Alert) { a.Spec.Where = "another one" })
		_ = pass()
		eq(t, "no line on a change", len(refusals()), 0)
	}
	// A timeout and a broken connection carry no status code at all.
	for _, err := range []error{errors.New("context deadline exceeded"), errors.New("connection refused: "), nil} {
		eq(t, "not a refusal", contentRefusal(err), "")
	}
	eq(t, "a 400 for the rate limit", contentRefusal(&httpx.StatusError{Code: 400, Throttled: true}), "")
	eq(t, "a 400 without a body", contentRefusal(&httpx.StatusError{Code: 400}), "HyperDX answered 400")
}

// The answer is cut, and the Alert's own condition is left out of it wherever it is written: the log, the status and the
// conditions, provider-runtime's own lines included.
func TestTheAnswerIsCutAndNeverRepeatsTheCondition(t *testing.T) {
	const where = `ServiceName = 'shop-number-four' AND Body LIKE '%"order"%'`
	for name, body := range map[string]string{
		"as written":   `bad where: ` + where,
		"in JSON":      `{"message":"bad where","received":"ServiceName = 'shop-number-four' AND Body LIKE '%\"order\"%'"}`,
		"a part of it": `{"message":"bad where near 'shop-number-four' AND Bo"}`,
	} {
		for _, change := range []bool{false, true} {
			now := clockOn(10, 0, 0)
			first := where
			if change {
				first = "x = 1"
			}
			h, pass, raw, refusals := refusalHarness(t, &now, alertCR(k, first, v1alpha1.AlertStatus{}))
			if change {
				if err := pass(); err != nil {
					t.Fatal(err)
				}
				h.edit(k, func(a *v1alpha1.Alert) { a.Spec.Where = where })
			}
			h.answer(400, body, "")
			err := pass()
			eq(t, name+": one line", len(refusals()), 1)
			a := h.get(k)
			// provider-runtime's error line is there, so its error field is among what is read.
			if !strings.Contains(raw(), "Cannot update external resource") {
				t.Errorf("%s: no error line of provider-runtime captured", name)
			}
			texts := []string{raw(), err.Error(), a.Status.Error}
			for _, c := range a.Status.Conditions {
				texts = append(texts, c.Message)
			}
			for _, s := range texts {
				if strings.Contains(s, "shop-number-four") {
					t.Errorf("%s: the condition is repeated: %q", name, s)
				}
			}
			if l := firstLine(refusals()); !strings.Contains(l, "bad where") {
				t.Errorf("%s: the reason is gone: %q", name, l)
			}
		}
	}
	e := &external{}
	long := e.answered(alertCR(k, "SeverityText = 'error'", v1alpha1.AlertStatus{}), &httpx.StatusError{Code: 400, Body: strings.Repeat("é", 2000)})
	var se *httpx.StatusError
	if !errors.As(long, &se) || len([]rune(se.Body)) != maxAnswer {
		t.Errorf("the answer is not cut to %d characters: %v", maxAnswer, long)
	}
	eq(t, "an answer that repeats nothing", withoutTexts(tooLong, "SeverityText = 'error'", "", "w"), tooLong)
}

// The provider's own refusal is said once a day too, and once more by a restarted provider.
func TestTheProvidersOwnRefusalIsSaidOnceADay(t *testing.T) {
	now := clockOn(10, 0, 0)
	a := alertCR(k, "SeverityText = 'error'", v1alpha1.AlertStatus{})
	a.Spec.Threshold, a.Spec.ThresholdType = "0", "above"
	h, pass, _, refusals := refusalHarness(t, &now, a)
	must := func() {
		t.Helper()
		if err := pass(); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		must()
		now = now.Add(time.Hour)
	}
	eq(t, "one line", len(refusals()), 1)
	now = clockOn(10, 0, 0).Add(refusalRepeat)
	must()
	must()
	eq(t, "one more a day later", len(refusals()), 2)
	h.conn.refusals = refusalLog{} // what a new process has
	must()
	must()
	eq(t, "one more after a restart", len(refusals()), 3)
	h.edit(k, func(a *v1alpha1.Alert) { a.Spec.Threshold = "2" })
	must()
	now = now.Add(3 * refusalRepeat)
	must()
	eq(t, "none once it is corrected", len(refusals()), 3)
	eq(t, "ready", h.get(k).GetCondition(prv1.TypeReady).Status, metav1.ConditionTrue)
}
