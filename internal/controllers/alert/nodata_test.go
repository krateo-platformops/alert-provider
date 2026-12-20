package alert

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx/hyperdxtest"
)

// diskFree is the rule that fired on every new child cluster: ClickHouse's free disk below 3 GiB.
const diskFree = "3221225472"

// hyperdxFires models HyperDX's checkAlerts over one window (tasks/checkAlerts/index.ts): a window
// with no rows is the value 0 compared with the threshold (zeroValueIsAlert), a window with rows
// compares the value the tile evaluates, which is the formula when there is one.
func hyperdxFires(spec v1alpha1.AlertSpec, hasData bool, value float64) bool {
	formula, kind, thr, ok := Shortfall(threshold(spec), spec.ThresholdType)
	evaluated, evalKind, evalThr := value, spec.ThresholdType, any(threshold(spec))
	if ok {
		if !hasData {
			evaluated = 0
		} else {
			t, _ := strconv.ParseFloat(string(threshold(spec)), 64)
			evaluated = t - value
			if strings.HasSuffix(formula, " + 1") {
				evaluated++
			}
		}
		evalKind, evalThr = kind, thr
	} else if !hasData {
		evaluated = 0
	}
	fires, _ := Exceeds(evaluated, evalKind, evalThr, nil)
	return fires
}

// The bug: a plain 'below' rule reads a window with no rows as 0 and fires.
func TestAPlainBelowRuleFiresOnAnEmptyWindow(t *testing.T) {
	fires, _ := Exceeds(0, "below", json.Number("3221225472"), nil)
	if !fires {
		t.Fatal("the premise is gone: a below rule no longer holds at 0, so there is no bug to fix")
	}
}

// Every below rule: an empty window is OK, a value under the threshold fires, one at or over it
// does not, and a metric really at 0 (a full disk) fires.
func TestABelowMetricRuleDoesNotFireOnAnEmptyWindow(t *testing.T) {
	for _, thr := range []string{diskFree, "1", "0.2", "100", "-5", "0.5"} {
		spec := v1alpha1.AlertSpec{Threshold: json.Number(thr), ThresholdType: "below"}
		tn, _ := strconv.ParseFloat(thr, 64)
		if hyperdxFires(spec, false, 0) {
			t.Errorf("below %s: fired on an empty window", thr)
		}
		if !hyperdxFires(spec, true, tn-1) {
			t.Errorf("below %s: did not fire at %v", thr, tn-1)
		}
		if tn > 0 && !hyperdxFires(spec, true, 0) {
			t.Errorf("below %s: a real 0 (a full disk) did not fire", thr)
		}
		if tn > 0 && !hyperdxFires(spec, true, tn/1000) {
			t.Errorf("below %s: a near-zero value did not fire", thr)
		}
		if hyperdxFires(spec, true, tn) {
			t.Errorf("below %s: fired at the threshold itself (value < threshold is strict)", thr)
		}
		if hyperdxFires(spec, true, tn+1) {
			t.Errorf("below %s: fired above the threshold", thr)
		}
	}
}

func TestABelowOrEqualMetricRuleDoesNotFireOnAnEmptyWindow(t *testing.T) {
	for _, thr := range []string{diskFree, "0", "1", "0.2", "-5"} {
		spec := v1alpha1.AlertSpec{Threshold: json.Number(thr), ThresholdType: "below_or_equal"}
		tn, _ := strconv.ParseFloat(thr, 64)
		if hyperdxFires(spec, false, 0) {
			t.Errorf("below_or_equal %s: fired on an empty window", thr)
		}
		if !hyperdxFires(spec, true, tn) {
			t.Errorf("below_or_equal %s: did not fire at the threshold", thr)
		}
		if !hyperdxFires(spec, true, tn-1) {
			t.Errorf("below_or_equal %s: did not fire under it", thr)
		}
		if hyperdxFires(spec, true, tn+1) {
			t.Errorf("below_or_equal %s: fired over it", thr)
		}
	}
}

// An 'above' rule reads an empty window as 0, which is not above a positive threshold: it needs no
// turning around, and is evaluated as written.
func TestAnAboveMetricRuleIsEvaluatedAsWritten(t *testing.T) {
	for _, kind := range []string{"", "above", "above_exclusive", "equal", "not_equal", "between", "not_between"} {
		if f, _, _, ok := Shortfall("5", kind); ok || f != "" {
			t.Errorf("%q was turned around: %q", kind, f)
		}
	}
	if fires, _ := Exceeds(0, "above", json.Number("5"), nil); fires {
		t.Error("an empty window fires an above rule")
	}
	if f, _, _, ok := Shortfall("not-a-number", "below"); ok || f != "" {
		t.Error("a threshold that is no number was turned around")
	}
}

func TestShortfallFormulas(t *testing.T) {
	for _, c := range []struct {
		thr, kind, formula, hdxKind string
		hdxThr                      int
	}{
		{diskFree, "below", "3221225472 - A", "above_exclusive", 0},
		{"0.2", "below", "0.2 - A", "above_exclusive", 0},
		{"-5", "below", "-5 - A", "above_exclusive", 0},
		{"1e9", "below", "1000000000 - A", "above_exclusive", 0},
		{"0", "below_or_equal", "0 - A + 1", "above", 1},
	} {
		f, kind, thr, ok := Shortfall(json.Number(c.thr), c.kind)
		if !ok || f != c.formula || kind != c.hdxKind || thr != c.hdxThr {
			t.Errorf("%s %s: got %q %s %d (%v), want %q %s %d", c.kind, c.thr, f, kind, thr, ok, c.formula, c.hdxKind, c.hdxThr)
		}
	}
}

func TestOnlyAnUnratioedMetricBelowRuleCarriesTheFormula(t *testing.T) {
	gauge := v1alpha1.MetricSpec{MetricName: "clickhouse.disk.available", Type: v1alpha1.MetricTypeGauge}
	sel, why := MetricSelect(v1alpha1.AlertSpec{Aggregation: "max", Threshold: json.Number(diskFree), ThresholdType: "below"}, gauge)
	if why != "" || sel.Formula != "3221225472 - A" {
		t.Errorf("below: formula %q (%s)", sel.Formula, why)
	}
	sel, _ = MetricSelect(v1alpha1.AlertSpec{Aggregation: "max", Threshold: "1", ThresholdType: "above"}, gauge)
	if sel.Formula != "" {
		t.Errorf("above: formula %q", sel.Formula)
	}
	// Grouped, a below rule has the formula too: each series is shortfall'd on its own.
	sel, _ = MetricSelect(v1alpha1.AlertSpec{Aggregation: "max", Threshold: "1", ThresholdType: "below", GroupBy: podKeys}, gauge)
	if sel.Formula != "1 - A" {
		t.Errorf("grouped below: formula %q", sel.Formula)
	}
	// A ratio has no value over an empty window already, and HyperDX takes a ratio or a formula.
	sum := v1alpha1.MetricSpec{MetricName: "calls", Type: v1alpha1.MetricTypeSum}
	sel, _ = MetricSelect(v1alpha1.AlertSpec{Aggregation: "sum", Threshold: "0", ThresholdType: "below_or_equal",
		Labels: map[string]string{"a": "b"}, Ratio: &v1alpha1.Ratio{Labels: map[string]string{"a": "c"}}}, sum)
	if sel.Formula != "" {
		t.Errorf("ratio: formula %q", sel.Formula)
	}
}

// --- through the reconciler, against the fake HyperDX ---

func diskAlert() *v1alpha1.Alert {
	a := metricAlertCR("disk-headroom", "clickhouse-disk-available", "max", nil)
	a.Spec.Interval, a.Spec.Threshold, a.Spec.ThresholdType = "5m", json.Number(diskFree), "below"
	return a
}

func TestABelowAlertIsPushedAsItsShortfall(t *testing.T) {
	h := newHarness(t, diskAlert())
	h.addMetric(metricCR("clickhouse-disk-available", v1alpha1.MetricSpec{MetricName: "clickhouse.disk.available", Type: v1alpha1.MetricTypeGauge}))
	h.pass(2)
	live := h.byName()["disk-headroom"]
	if live == nil {
		t.Fatal("no HyperDX alert")
	}
	tile := h.api.TileOf(live)
	eq(t, "formulas", tile["formulas"], []any{map[string]any{"expression": "3221225472 - A"}})
	eq(t, "thresholdType", live["thresholdType"], "above_exclusive")
	eq(t, "threshold", live["threshold"], float64(0))
	// The CR keeps what its author wrote.
	a := h.get("disk-headroom")
	eq(t, "spec type", a.Spec.ThresholdType, "below")
	eq(t, "spec threshold", string(a.Spec.Threshold), diskFree)

	h.api.ClearWrites()
	h.pass(3)
	eq(t, "converged", nonWebhookWrites(h.api), []hyperdxtest.Write{})
}

// An alert an older alert-provider pushed as a plain 'below' is rewritten in place on upgrade: the
// tile gets the formula, the alert its turned-around comparison, and then there is no drift.
func TestAPlainBelowAlertIsRewrittenInPlaceOnUpgrade(t *testing.T) {
	h := newHarness(t, diskAlert())
	h.addMetric(metricCR("clickhouse-disk-available", v1alpha1.MetricSpec{MetricName: "clickhouse.disk.available", Type: v1alpha1.MetricTypeGauge}))
	h.pass(2)
	before := h.byName()["disk-headroom"]
	st := h.status("disk-headroom")
	d := h.api.Get("dashboards", before["dashboardId"].(string))
	delete(d["tiles"].([]any)[0].(map[string]any)["config"].(map[string]any), "formulas")
	h.api.Put("dashboards", d)
	before["thresholdType"], before["threshold"] = "below", float64(3221225472)
	h.api.Put("alerts", before)

	h.api.ClearWrites()
	h.pass(1)
	live := h.byName()["disk-headroom"]
	eq(t, "formulas", h.api.TileOf(live)["formulas"], []any{map[string]any{"expression": "3221225472 - A"}})
	eq(t, "thresholdType", live["thresholdType"], "above_exclusive")
	eq(t, "same alert", live["id"], before["id"])
	eq(t, "same status alert", h.status("disk-headroom").HyperdxAlertID, st.HyperdxAlertID)

	h.api.ClearWrites()
	h.pass(3)
	eq(t, "converged", nonWebhookWrites(h.api), []hyperdxtest.Write{})
}

// An above alert is pushed as written, with no formula.
func TestAnAboveAlertCarriesNoFormula(t *testing.T) {
	a := diskAlert()
	a.Spec.ThresholdType, a.Spec.Threshold = "above", "6"
	h := newHarness(t, a)
	h.addMetric(metricCR("clickhouse-disk-available", v1alpha1.MetricSpec{MetricName: "clickhouse.disk.available", Type: v1alpha1.MetricTypeGauge}))
	h.pass(2)
	live := h.byName()["disk-headroom"]
	if _, ok := h.api.TileOf(live)["formulas"]; ok {
		t.Error("an above alert's tile carries a formula")
	}
	eq(t, "thresholdType", live["thresholdType"], "above")
	eq(t, "message", live["message"], "m")
}

// --- the HyperDX version decides whether the shortfall form is pushed ---

func diskHarness(t *testing.T, version string) *harness {
	t.Helper()
	h := newHarness(t, diskAlert())
	h.api.Version = version
	h.addMetric(metricCR("clickhouse-disk-available", v1alpha1.MetricSpec{MetricName: "clickhouse.disk.available", Type: v1alpha1.MetricTypeGauge}))
	return h
}

func (h *harness) emptyWindowSafe() (string, string) {
	c := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe)
	return string(c.Status), string(c.Reason)
}

// pushedAsWritten: the tile has no formula, and HyperDX holds the rule as the CR says it.
func pushedAsWritten(t *testing.T, h *harness) {
	t.Helper()
	live := h.byName()["disk-headroom"]
	if _, ok := h.api.TileOf(live)["formulas"]; ok {
		t.Error("the tile carries a formula")
	}
	eq(t, "thresholdType", live["thresholdType"], "below")
	eq(t, "threshold", live["threshold"], float64(3221225472))
	eq(t, "message", live["message"], "m")
}

func TestAnOldHyperDXGetsTheRuleAsWritten(t *testing.T) {
	for _, v := range []string{"2.35.0", "2.38.9", "1.9.0"} {
		h := diskHarness(t, v)
		h.pass(2)
		pushedAsWritten(t, h)
		status, reason := h.emptyWindowSafe()
		eq(t, v+" status", status, "False")
		eq(t, v+" reason", reason, "HyperDXTooOld")
		if m := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe).Message; !strings.Contains(m, v) || !strings.Contains(m, "may fire") {
			t.Errorf("the condition does not say the version and the limitation: %s", m)
		}
		h.api.ClearWrites()
		h.pass(3)
		eq(t, v+" converged", nonWebhookWrites(h.api), []hyperdxtest.Write{})
	}
}

func TestAnUnreadableHyperDXVersionFailsSafeToTheRuleAsWritten(t *testing.T) {
	for name, set := range map[string]func(*harness){
		"no version in the answer": func(h *harness) { h.api.NoVersion = true },
		"health refuses":           func(h *harness) { h.api.HealthFail = true },
		"not a version":            func(h *harness) { h.api.Version = "latest" },
	} {
		h := diskHarness(t, "")
		set(h)
		h.pass(2)
		pushedAsWritten(t, h)
		status, reason := h.emptyWindowSafe()
		eq(t, name+" status", status, "False")
		eq(t, name+" reason", reason, "HyperDXVersionUnknown")
	}
}

func TestANewHyperDXGetsTheShortfallAndTheConditionSaysSo(t *testing.T) {
	for _, v := range []string{"2.39.0", "2.39.1", "2.46.0", "3.0.0"} {
		h := diskHarness(t, v)
		h.pass(2)
		live := h.byName()["disk-headroom"]
		eq(t, v+" thresholdType", live["thresholdType"], "above_exclusive")
		status, reason := h.emptyWindowSafe()
		eq(t, v+" status", status, "True")
		eq(t, v+" reason", reason, "ShortfallEvaluated")
	}
}

// An Alert with nothing to turn around carries no condition.
func TestOnlyABelowMetricAlertCarriesTheCondition(t *testing.T) {
	a := diskAlert()
	a.Spec.ThresholdType, a.Spec.Threshold = "above", "6"
	h := newHarness(t, a)
	h.addMetric(metricCR("clickhouse-disk-available", v1alpha1.MetricSpec{MetricName: "clickhouse.disk.available", Type: v1alpha1.MetricTypeGauge}))
	h.pass(2)
	if c := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe); c.Reason != "" {
		t.Errorf("an above alert carries %s", c.Reason)
	}
}

// HyperDX upgraded under a running provider: once the version is read again, the old form is
// rewritten in place as the shortfall. A failed re-read keeps the version already known.
func TestAnUpgradedHyperDXIsRewrittenAndABlipKeepsTheVersion(t *testing.T) {
	h := diskHarness(t, "2.35.0")
	h.pass(2)
	pushedAsWritten(t, h)
	before := h.byName()["disk-headroom"]

	h.api.Version = "2.46.0"
	h.pass(1) // the version is cached: still read as 2.35.0
	pushedAsWritten(t, h)
	h.conn.verAt = time.Time{}
	h.pass(2)
	live := h.byName()["disk-headroom"]
	eq(t, "thresholdType", live["thresholdType"], "above_exclusive")
	eq(t, "same alert", live["id"], before["id"])

	h.api.HealthFail = true
	h.conn.verAt = time.Time{}
	h.api.ClearWrites()
	h.pass(2)
	eq(t, "blip: no writes", nonWebhookWrites(h.api), []hyperdxtest.Write{})
	eq(t, "blip: still the shortfall", h.byName()["disk-headroom"]["thresholdType"], "above_exclusive")
}

// pinEWS sets the EmptyWindowSafe transition time of the Alert to a fixed past instant, so that a
// re-stamp to now is visible.
func pinEWS(t *testing.T, h *harness) metav1.Time {
	t.Helper()
	past := metav1.NewTime(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	h.editStatus("disk-headroom", func(s *v1alpha1.AlertStatus) {
		for i := range s.Conditions {
			if s.Conditions[i].Type == v1alpha1.TypeEmptyWindowSafe {
				s.Conditions[i].LastTransitionTime = past
			}
		}
	})
	if got := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe).LastTransitionTime; !got.Equal(&past) {
		t.Fatal("the transition time was not pinned")
	}
	return past
}

// A pass that finds EmptyWindowSafe unchanged leaves its lastTransitionTime, and writes nothing to
// the status: the whole status stays as it was.
func TestEmptyWindowSafeKeepsItsTransitionTimeWhileUnchanged(t *testing.T) {
	for _, v := range []string{"2.46.0", "2.35.0"} {
		t.Run(v, func(t *testing.T) {
			h := diskHarness(t, v)
			h.pass(2)
			past := pinEWS(t, h)
			before := h.status("disk-headroom")
			h.pass(3)
			got := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe).LastTransitionTime
			if !got.Equal(&past) {
				t.Fatalf("the transition time moved from %v to %v", past, got)
			}
			if after := h.status("disk-headroom"); !reflect.DeepEqual(after, before) {
				t.Fatalf("a quiet pass changed the status:\n before %+v\n after  %+v", before, after)
			}
		})
	}
}

// A real change gets a new transition time, with the new status and reason.
func TestEmptyWindowSafeGetsANewTransitionTimeWhenItChanges(t *testing.T) {
	h := diskHarness(t, "")
	h.api.NoVersion = true
	h.pass(2)
	status, reason := h.emptyWindowSafe()
	eq(t, "control status", status, "False")
	eq(t, "control reason", reason, "HyperDXVersionUnknown")
	past := pinEWS(t, h)

	h.api.NoVersion = false
	h.api.Version = "2.46.0"
	h.conn.verAt = time.Time{}
	h.pass(2)
	status, reason = h.emptyWindowSafe()
	eq(t, "status", status, "True")
	eq(t, "reason", reason, "ShortfallEvaluated")
	if got := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe).LastTransitionTime; got.Equal(&past) || got.Before(&past) {
		t.Errorf("the transition time stayed at %v after a real change", got)
	}
}

// An Alert that stops qualifying loses the condition; one kept in place would be stale.
func TestEmptyWindowSafeGoesWhenTheAlertStopsQualifying(t *testing.T) {
	h := diskHarness(t, "2.46.0")
	h.pass(2)
	if c := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe); c.Reason == "" {
		t.Fatal("control: the below alert carries no condition")
	}
	h.edit("disk-headroom", func(a *v1alpha1.Alert) { a.Spec.ThresholdType, a.Spec.Threshold = "above", "6" })
	h.pass(2)
	if c := h.get("disk-headroom").Status.GetCondition(v1alpha1.TypeEmptyWindowSafe); c.Reason != "" {
		t.Errorf("an above alert keeps %s", c.Reason)
	}
}
