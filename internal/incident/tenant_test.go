package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/report"
)

const tenant = "team-a"

// scopedCase is a case whose agent confines: the tenant's calls arrive in scopedCalls.
type scopedCase struct {
	*writerCase
	scopedCalls []scopedCall
	confined    bool
	scopedAns   string
}

type scopedCall struct {
	prompt string
	scope  Scope
}

func newScopedCase(t *testing.T) *scopedCase {
	c := &scopedCase{writerCase: newCase(t), confined: true}
	c.w.scoped = func(_ context.Context, prompt, _ string, s Scope) (string, []report.ToolResult, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.scopedCalls = append(c.scopedCalls, scopedCall{prompt, s})
		return c.scopedAns, nil, nil
	}
	c.w.confines = func(context.Context) bool { return c.confined }
	c.scopedAns = answer(block(how))
	return c
}

func (c *scopedCase) fireTenant(refs map[string]string) {
	c.w.Fire(context.Background(), Alert{Namespace: tenant, References: refs, Alert: compare.Alert{
		Name: alertName, DisplayName: "not ready", Where: "Body LIKE '%x%'", Threshold: "1"}}, c.recordsOf)
}

// A tenant's Alert opens its Incident in the tenant's namespace, not the home one, carries the
// reference labels, and its analysis runs through the confined call, never the plain one.
func TestATenantAlertOpensItsIncidentInTheTenantNamespace(t *testing.T) {
	c := newScopedCase(t)
	refs := map[string]string{"krateo.io/composition-namespace": tenant, "krateo.io/composition-name": "shop",
		"krateo.io/composition-kind": "FireworksApp", "krateo.io/composition-group": "composition.krateo.io", "krateo.io/composition-resource": "fireworksapps",
		"krateo.io/service": "openstack"}
	c.fireTenant(refs)

	inc := c.kube.only(tenant)
	eq(t, "namespace", inc["metadata"].(map[string]any)["namespace"], tenant)
	eq(t, "alertRef", inc["spec"].(map[string]any)["alertRef"], map[string]any{"name": alertName, "namespace": tenant})
	labels := inc["metadata"].(map[string]any)["labels"].(map[string]any)
	for k, v := range refs {
		eq(t, k, labels[k], v)
	}
	eq(t, "alert label", labels[LabelAlert], alertName)
	eq(t, "state", st(inc)["state"], "Open")
	eq(t, "none in home", c.kube.count(), 1)
	eq(t, "plain rca calls", len(c.rca), 0)
	eq(t, "confined calls", len(c.scopedCalls), 1)
}

// The request of a tenant's analysis names its namespace and says so in words; its prompt is the
// incident's own, after the scope.
func TestATenantAnalysisRequestIsConfinedToTheNamespace(t *testing.T) {
	c := newScopedCase(t)
	c.w.cfg.TenantTools = []string{"get_events"}
	c.fireTenant(nil)
	got := c.scopedCalls[0]
	eq(t, "scope", got.scope, Scope{Namespace: tenant, Tools: []string{"get_events"}})
	if !strings.HasPrefix(got.prompt, "SCOPE: ") || !strings.Contains(got.prompt, "namespace "+tenant+" and nothing else") ||
		!strings.Contains(got.prompt, "has fired") {
		t.Errorf("prompt %q", got.prompt)
	}
	// the stored prompt is the unscoped one, so a reanalysis does not stack scopes
	stored := c.kube.only(tenant)["spec"].(map[string]any)["prompt"].(string)
	if strings.Contains(stored, "SCOPE:") {
		t.Errorf("stored prompt carries the scope: %q", stored)
	}
}

// What comes back is confined too: whatever the agent read outside the namespace is dropped from
// the stored analysis, and a howToFix that leaves the namespace is not stored.
// MUTATION: not calling report.Confine in evaluateConfined fails this.
func TestAnAnalyzedResourceOutsideTheNamespaceIsDropped(t *testing.T) {
	c := newScopedCase(t)
	b := block(how)
	b["analyzedResources"] = []any{
		map[string]any{"gvr": "apps/v1/deployments", "name": "web", "namespace": tenant, "whatWasRead": "spec"},
		map[string]any{"gvr": "apps/v1/deployments", "name": "web", "namespace": "team-b", "whatWasRead": "spec"},
		map[string]any{"gvr": "v1/nodes", "name": "node-1", "namespace": "", "whatWasRead": "status"},
	}
	b["sources"] = []any{
		map[string]any{"type": "object", "ref": "apps/v1/deployments/team-b/web", "excerpt": "Ready=False"},
		map[string]any{"type": "object", "ref": "apps/v1/deployments/team-a/web", "excerpt": "Ready=False"},
	}
	b["reasoningTrace"] = []any{map[string]any{"step": 1, "statement": "it is down", "evidenceRefs": []any{0, 1}}}
	c.scopedAns = answer(b)
	c.fireTenant(nil)

	s := st(c.kube.only(tenant))
	eq(t, "analyzedResources", s["analyzedResources"], []any{
		map[string]any{"gvr": "apps/v1/deployments", "name": "web", "namespace": tenant, "whatWasRead": "spec"}})
	srcs := s["sources"].([]any)
	eq(t, "sources", len(srcs), 1)
	eq(t, "kept source", srcs[0].(map[string]any)["ref"], "apps/v1/deployments/team-a/web")
	eq(t, "renumbered evidence", s["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"], []any{json.Number("0")})
	mc := fmt.Sprint(s["missingContext"])
	if !strings.Contains(mc, "outside namespace "+tenant) {
		t.Errorf("missingContext does not say what was left out: %s", mc)
	}
}

// A script that reads another namespace, or all of them, is refused: the answer goes back to the
// agent once, and the corrected one is stored.
func TestAScriptReadingAnotherNamespaceIsSentBack(t *testing.T) {
	c := newScopedCase(t)
	bad := map[string]any{"precondition": "#!/usr/bin/env bash\nkubectl get pods -n team-b\nexit 1\n", "apply": how["apply"], "verify": how["verify"]}
	answers := []string{answer(block(bad)), answer(block(how))}
	n := 0
	c.w.scoped = func(_ context.Context, prompt, _ string, s Scope) (string, []report.ToolResult, error) {
		c.scopedCalls = append(c.scopedCalls, scopedCall{prompt, s})
		n++
		return answers[n-1], nil, nil
	}
	c.fireTenant(nil)
	eq(t, "calls", n, 2)
	eq(t, "corrected prompt names the problem", strings.Contains(c.scopedCalls[1].prompt, "outside namespace "+tenant), true)
	eq(t, "stored precondition", st(c.kube.only(tenant))["howToFix"].(map[string]any)["precondition"], how["precondition"])
}

// An agent that cannot confine is never asked: the incident opens, for a person, with the reason.
func TestAnAgentThatCannotConfineGetsNoTenantFiring(t *testing.T) {
	c := newScopedCase(t)
	c.confined = false
	c.fireTenant(nil)
	eq(t, "confined calls", len(c.scopedCalls), 0)
	eq(t, "plain rca calls", len(c.rca), 0)
	eq(t, "compared", len(c.compared), 0)
	inc := c.kube.only(tenant)
	eq(t, "state", st(inc)["state"], "Open")
	cond, ok := condition(st(inc), ConditionAnalysisUnavailable)
	if !ok || cond["status"] != "True" || cond["reason"] != ReasonNotConfined {
		t.Errorf("condition %v", cond)
	}
	if st(inc)["howToFix"] != nil || st(inc)["analyzedResources"] != nil {
		t.Errorf("an analysis was stored: %v", st(inc))
	}
}

// An agent that answers without attesting the scope has its answer thrown away.
func TestAnAnswerThatDoesNotAttestTheScopeIsDiscarded(t *testing.T) {
	c := newScopedCase(t)
	c.w.scoped = func(context.Context, string, string, Scope) (string, []report.ToolResult, error) {
		return "", nil, fmt.Errorf("%w: unattested", ErrNotConfined)
	}
	c.fireTenant(nil)
	inc := c.kube.only(tenant)
	cond, _ := condition(st(inc), ConditionAnalysisUnavailable)
	eq(t, "reason", cond["reason"], ReasonNotConfined)
	eq(t, "state", st(inc)["state"], "Open")
	eq(t, "howToFix", st(inc)["howToFix"], nil)
}

// The home namespace is as it was: the plain call, the unscoped prompt, no confinement.
func TestTheHomeNamespaceAnalysisIsUnconfined(t *testing.T) {
	c := newScopedCase(t)
	b := block(how)
	b["analyzedResources"] = []any{map[string]any{"gvr": "v1/nodes", "name": "node-1", "namespace": "", "whatWasRead": "status"}}
	c.answer = answer(b)
	c.fire(fireOpt{})
	eq(t, "plain rca calls", len(c.rca), 1)
	eq(t, "confined calls", len(c.scopedCalls), 0)
	if strings.Contains(c.rca[0][0], "SCOPE:") {
		t.Errorf("home prompt is scoped: %q", c.rca[0][0])
	}
	eq(t, "analyzedResources kept", len(st(c.kube.only(ns))["analyzedResources"].([]any)), 1)
}

// An interrupted tenant incident is recovered: its analysis runs again, confined.
func TestAnInterruptedTenantIncidentIsRecoveredConfined(t *testing.T) {
	c := newScopedCase(t)
	c.kube.put(tenant, "cd-not-ready-1", alertName, seed{state: "Analyzing"})
	c.kube.mu.Lock()
	c.kube.incidents[tenant+"/cd-not-ready-1"]["spec"].(map[string]any)["prompt"] = "The HyperDX alert fired."
	c.kube.mu.Unlock()
	c.w.spawn = func(f func()) { f() }
	c.w.RecoverInterrupted(context.Background())
	eq(t, "confined calls", len(c.scopedCalls), 1)
	eq(t, "plain rca calls", len(c.rca), 0)
	eq(t, "state", st(c.kube.only(tenant))["state"], "Open")
}

// The wire: the request names the extension, carries the scope in the message metadata, and an
// answer is accepted only with the agent's attestation for exactly that namespace.
func TestTheScopedRequestOnTheWire(t *testing.T) {
	var req map[string]any
	var ext string
	attest := func(ns string) string {
		return fmt.Sprintf(`data: {"result":{"status":{"message":{"role":"agent","metadata":{%q:{"enforced":{"namespaces":[%q]}}},"parts":[{"kind":"text","text":"done"}]}}}}`+"\n", ScopeExtension, ns)
	}
	for _, c := range []struct {
		name   string
		stream string
		want   error
	}{
		{"attested", attest(tenant), nil},
		{"not attested", `data: {"result":{"status":{"message":{"role":"agent","parts":[{"kind":"text","text":"done"}]}}}}` + "\n", ErrNotConfined},
		{"attested for another namespace", attest("team-b"), ErrNotConfined},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ext = r.Header.Get("X-A2A-Extensions")
			_ = json.NewDecoder(r.Body).Decode(&req)
			fmt.Fprint(w, c.stream)
		}))
		a := &A2A{URL: srv.URL, Timeout: 5 * time.Second, JWT: func(context.Context) string { return "" }}
		text, _, err := a.AnalyzeScoped(context.Background(), "p", "ctx", Scope{Namespace: tenant, Tools: []string{"get_events"}})
		srv.Close()
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
		if c.want == nil && text != "done" {
			t.Errorf("%s: text %q", c.name, text)
		}
		eq(t, c.name+" header", ext, ScopeExtension)
		meta := req["params"].(map[string]any)["message"].(map[string]any)["metadata"].(map[string]any)[ScopeExtension]
		eq(t, c.name+" scope", meta, map[string]any{"namespaces": []any{tenant}, "allNamespaces": false,
			"clusterScoped": false, "tools": []any{"get_events"}})
	}
}

// The plain call sends no scope, as before.
func TestThePlainRequestCarriesNoScope(t *testing.T) {
	var req map[string]any
	var h http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header
		_ = json.NewDecoder(r.Body).Decode(&req)
		fmt.Fprint(w, `data: {"result":{"status":{"message":{"role":"agent","parts":[{"kind":"text","text":"done"}]}}}}`+"\n")
	}))
	defer srv.Close()
	a := &A2A{URL: srv.URL, Timeout: 5 * time.Second, JWT: func(context.Context) string { return "" }}
	if _, _, err := a.Analyze(context.Background(), "p", "ctx"); err != nil {
		t.Fatal(err)
	}
	msg := req["params"].(map[string]any)["message"].(map[string]any)
	if _, ok := msg["metadata"]; ok || h.Get("X-A2A-Extensions") != "" {
		t.Errorf("scope on the plain call: %v %v", msg, h)
	}
}

// The agent card decides whether an agent confines.
func TestTheAgentCardDecidesWhetherItConfines(t *testing.T) {
	for _, c := range []struct {
		name, card string
		status     int
		want       bool
	}{
		{"declared", fmt.Sprintf(`{"capabilities":{"extensions":[{"uri":%q}]}}`, ScopeExtension), 200, true},
		{"another extension", `{"capabilities":{"extensions":[{"uri":"https://example.com/x"}]}}`, 200, false},
		{"none", `{"capabilities":{}}`, 200, false},
		{"unreadable", `nope`, 200, false},
		{"missing", ``, 404, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/.well-known/agent-card.json") {
				t.Errorf("%s: path %s", c.name, r.URL.Path)
			}
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.card)
		}))
		a := &A2A{URL: srv.URL + "/api/a2a/ns/agent/", JWT: func(context.Context) string { return "" }}
		if got := a.Confines(context.Background()); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		srv.Close()
	}
}
