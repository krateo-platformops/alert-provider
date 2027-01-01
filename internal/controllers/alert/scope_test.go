package alert

import (
	"context"
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/sqlguard"
)

const scopedCond = "ResourceAttributes['k8s.namespace.name'] = 'team-a'"

func TestAnAlertAtHomeOrInAPlatformNamespaceIsNotScoped(t *testing.T) {
	s := newScope(ns, []string{"platform-extra", " ", ""})
	for _, in := range []string{ns, "platform-extra"} {
		for _, w := range []string{"ServiceName = 'x'", "a = (SELECT max(b) FROM c)", ""} {
			got, why := s.where(in, w)
			if got != w || why != "" {
				t.Errorf("%s %q: %q %q", in, w, got, why)
			}
		}
		eq(t, "generated", s.generated(in, "(a OR b)"), "(a OR b)")
		eq(t, "field", s.field(in, "value", "(SELECT 1)"), "")
	}
	eq(t, "the zero scope forces nothing", scope{}.forced(teamA), false)
}

// A plain row expression of an Alert outside the platform namespace works: the condition first, its text in brackets after it.
func TestAScopedPlainWhereGetsTheConditionInFront(t *testing.T) {
	s := newScope(ns, nil)
	got, why := s.where(teamA, "ServiceName = 'shop' AND SeverityText = 'error'")
	eq(t, "why", why, "")
	eq(t, "where", got, scopedCond+" AND (ServiceName = 'shop' AND SeverityText = 'error')")
	got, _ = s.where(teamA, "")
	eq(t, "empty", got, scopedCond)
	eq(t, "metric labels", s.generated(teamA, "(Attributes['a'] = 'b' OR ResourceAttributes['a'] = 'b')"),
		scopedCond+" AND ((Attributes['a'] = 'b' OR ResourceAttributes['a'] = 'b'))")
	eq(t, "metric without labels", s.generated(teamA, ""), scopedCond)
	// the namespace is a quoted literal
	eq(t, "quoted", ownRows("a'b"), `ResourceAttributes['k8s.namespace.name'] = 'a\'b'`)
}

// What is no plain row expression is refused with its sentence, and the text is neither returned nor quoted.
func TestAnotherTextOfAnAlertOutsideThePlatformIsRefused(t *testing.T) {
	s := newScope(ns, nil)
	for name, w := range map[string]string{
		"brackets that do not balance":  "a = 1) AND (b = 2",
		"a subquery":                    "a = (SELECT max(b) FROM c)",
		"a line comment":                "ServiceName = 'x' -- note",
		"a block comment":               "ServiceName = 'x' /* note */",
		"a hash comment":                "ServiceName = 'x' # note",
		"a function not on the list":    "myFunction(Body) = 'x'",
		"IN without a list of literals": "ServiceName IN names",
		"a semicolon":                   "ServiceName = 'x';",
	} {
		got, why := s.where(teamA, w)
		if got != "" || why == "" {
			t.Errorf("%s: %q %q", name, got, why)
		}
		if strings.Contains(why, w) {
			t.Errorf("%s: the refusal quotes the text", name)
		}
		if f := s.field(teamA, "value", w); f == "" || strings.Contains(f, w) {
			t.Errorf("%s: value %q", name, f)
		}
	}
	_, why := s.where(teamA, "a = 1) AND (b = 2")
	eq(t, "the sentence", why, refusal("where", sqlguard.ReasonBrackets))
}

// A refused tile is a refusal with its sentence: the Alert is not evaluated, and e.sel stays empty.
func TestARefusedWhereIsAnAlertThatIsNotEvaluated(t *testing.T) {
	e := &external{home: ns, scope: newScope(ns, nil), sources: []map[string]any{{"kind": hyperdx.KindLog, "id": "s"}}}
	a := tenantCR(teamA, "x", "a = 1) AND (b = 2")
	why, err := e.tile(context.Background(), a)
	if err != nil || why == "" {
		t.Fatalf("why %q err %v", why, err)
	}
	eq(t, "no select", e.sel.Where, "")
	// the value and the evidence text are checked too
	a = tenantCR(teamA, "x", "ServiceName = 'x'")
	a.Spec.EvidenceWhere = "x = (SELECT 1)"
	if why, _ := e.tile(context.Background(), a); why == "" || !strings.Contains(why, "evidenceWhere") {
		t.Errorf("evidenceWhere: %q", why)
	}
	a.Spec.EvidenceWhere, a.Spec.Value, a.Spec.Aggregation = "", "(SELECT 1)", "sum"
	if why, _ := e.tile(context.Background(), a); why == "" || !strings.Contains(why, "value") {
		t.Errorf("value: %q", why)
	}
}

// A plain Alert outside the platform namespace gets the condition, and an Alert at home is pushed as it is written.
func TestAScopedAlertIsScopedAndAHomeAlertIsUnchanged(t *testing.T) {
	e := &external{home: ns, scope: newScope(ns, nil), sources: []map[string]any{{"kind": hyperdx.KindLog, "id": "s"}}}
	for _, c := range []struct{ namespace, where, want string }{
		{teamA, "ServiceName = 'shop' AND SeverityText = 'error'", scopedCond + " AND (ServiceName = 'shop' AND SeverityText = 'error')"},
		{ns, "ServiceName = 'shop' AND SeverityText = 'error'", "ServiceName = 'shop' AND SeverityText = 'error'"},
		{ns, "a = (SELECT max(b) FROM c)", "a = (SELECT max(b) FROM c)"}, // the platform's own alerts use subqueries
	} {
		why, err := e.tile(context.Background(), tenantCR(c.namespace, "x", c.where))
		if err != nil || why != "" {
			t.Fatalf("%s %q: why %q err %v", c.namespace, c.where, why, err)
		}
		eq(t, c.namespace+" "+c.where, e.sel.Where, c.want)
	}
}

// What the provider reads for the comparison is the same condition.
func TestTheComparisonReadsTheSameCondition(t *testing.T) {
	f := &firings{home: ns, scope: newScope(ns, nil)}
	got, why := f.scope.where(teamA, "ServiceName = 'x'")
	eq(t, "why", why, "")
	eq(t, "where", got, scopedCond+" AND (ServiceName = 'x')")
}

// The metric name and the group keys of an Alert outside the platform namespaces have a form; the platform's own names and
// keys have it too.
func TestMetricNamesAndGroupKeysHaveAForm(t *testing.T) {
	s := newScope(ns, nil)
	for _, n := range []string{`a"b`, "a`b", `a\`, "a b", "a)", "a'b", "", "a\nb", "é", strings.Repeat("a", 257)} {
		if s.metricName(teamA, n) == "" {
			t.Errorf("metric name %q passes", n)
		}
	}
	for _, n := range []string{"k8s.container.ready", "traces.span.metrics.calls", "ClickHouseAsyncMetrics_FilesystemMainPathAvailableBytes", "agentgateway_xds_rejects_total", "a:b/c-d"} {
		if why := s.metricName(teamA, n); why != "" {
			t.Errorf("metric name %q: %s", n, why)
		}
	}
	for _, k := range []string{"Pod", "podName", "k8s", "K8s.pod", "k8s.", ".k8s", "a..b", "a.B", "k8s.pod name", "k8s.pod`x"} {
		if s.groupKeys(teamA, []string{k}) == "" {
			t.Errorf("group key %q passes", k)
		}
	}
	for _, k := range []string{"k8s.namespace.name", "k8s.pod.name", "k8s.persistentvolumeclaim.name", "k8s.container.name", "app.kubernetes.io/name", "service.name"} {
		if why := s.groupKeys(teamA, []string{k}); why != "" {
			t.Errorf("group key %q: %s", k, why)
		}
	}
	if s.metricName(ns, "a b") != "" || s.groupKeys(ns, []string{"podName"}) != "" {
		t.Error("a home Alert is checked")
	}
	if got := s.metricName(teamA, "a b"); strings.Contains(got, "a b") {
		t.Errorf("the refusal quotes the name: %s", got)
	}
}
