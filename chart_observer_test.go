package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

const observer = "krateo-alert-provider-observer"

// allows reports whether the rules grant verb on resource (a "pods/exec" is resource "pods",
// subresource "exec") in group, as Kubernetes' RBAC authorizer decides it for a request that names
// no object: "*" in a rule matches every group, verb and resource (subresources included),
// "*/exec" matches that subresource of any resource, "pods/*" any subresource of pods, and a rule
// with resourceNames is counted as matching, which is the strict reading for a check that
// something is never granted.
func allows(rules []rbacv1.PolicyRule, group, resource, verb string) bool {
	res, sub, _ := strings.Cut(resource, "/")
	for _, r := range rules {
		if !anyOf(r.APIGroups, func(g string) bool { return g == "*" || g == group }) ||
			!anyOf(r.Verbs, func(v string) bool { return v == "*" || v == verb }) {
			continue
		}
		if anyOf(r.Resources, func(x string) bool {
			switch {
			case x == "*", x == resource:
				return true
			case sub != "" && x == "*/"+sub, sub != "" && x == res+"/*":
				return true
			}
			return false
		}) {
			return true
		}
	}
	return false
}

func anyOf(l []string, f func(string) bool) bool {
	for _, s := range l {
		if f(s) {
			return true
		}
	}
	return false
}

func observerRules(t *testing.T, args ...string) []rbacv1.PolicyRule {
	t.Helper()
	roles, bindings, err := renderRBAC(t, args...)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	role, ok := roles[observer]
	if !ok {
		t.Fatal("the observer ClusterRole did not render")
	}
	b := bindings[observer]
	if b.RoleRef.Name != observer || len(b.Subjects) != 1 || b.Subjects[0].Kind != "Group" || b.Subjects[0].Name != "krateo:alert-provider" {
		t.Errorf("binding = %+v, want the Group krateo:alert-provider alone", b)
	}
	return role.Rules
}

// What a read must never reach in the core group, nor in a group the rules do not name. The
// resource "x/..." entries stand for the subresource of any resource.
var neverRead = []string{
	"secrets",
	"pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "pods/ephemeralcontainers",
	"nodes/proxy", "services/proxy", "serviceaccounts/token",
	"x/exec", "x/attach", "x/portforward", "x/proxy", "x/token", "x/console", "x/vnc",
}

// The matcher itself, so that a mutation of the chart cannot hide behind a matcher that misses.
func TestTheRBACMatcher(t *testing.T) {
	for _, c := range []struct {
		rule            rbacv1.PolicyRule
		group, res, vrb string
		want            bool
	}{
		{rbacv1.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"get"}}, "", "secrets", "get", true},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}, "", "pods/exec", "get", false},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods/*"}, Verbs: []string{"get"}}, "", "pods/exec", "get", true},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"*/proxy"}, Verbs: []string{"get"}}, "", "nodes/proxy", "get", true},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"*/proxy"}, Verbs: []string{"get"}}, "", "secrets", "get", false},
		{rbacv1.PolicyRule{APIGroups: []string{"apps"}, Resources: []string{"*"}, Verbs: []string{"get"}}, "", "secrets", "get", false},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"*"}}, "", "secrets", "list", true},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}, "", "secrets", "list", false},
		{rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"one"}, Verbs: []string{"get"}}, "", "secrets", "get", true},
	} {
		if got := allows([]rbacv1.PolicyRule{c.rule}, c.group, c.res, c.vrb); got != c.want {
			t.Errorf("allows(%+v, %q, %q, %q) = %v, want %v", c.rule, c.group, c.res, c.vrb, got, c.want)
		}
	}
}

// The groups the default list reads with resources "*", each audited for a kind that carries
// credentials and for a subresource that opens a session or a proxy (the integration test asks a
// real apiserver for the built-in ones). A group added to the default must be added here, after
// the same audit. composition.krateo.io is NOT here and not in the default: a tenant's kinds there
// (a SelfserviceKrateo, a Vcluster) can carry a password or a key in their spec.
var auditedGroups = map[string]bool{
	"apps": true, "batch": true, "autoscaling": true, "policy": true, "networking.k8s.io": true,
	"storage.k8s.io": true, "scheduling.k8s.io": true, "node.k8s.io": true,
	"discovery.k8s.io": true, "events.k8s.io": true, "coordination.k8s.io": true, "apiextensions.k8s.io": true,
	"apiregistration.k8s.io": true, "admissionregistration.k8s.io": true, "flowcontrol.apiserver.k8s.io": true,
	"resource.k8s.io": true, "metrics.k8s.io": true, "snapshot.storage.k8s.io": true, "gateway.networking.k8s.io": true,
	"observability.krateo.io": true, "core.krateo.io": true, "templates.krateo.io": true,
	"widgets.templates.krateo.io": true, "resourcetrees.krateo.io": true, "eventrouter.krateo.io": true,
	"events.agentiko.krateo.io": true, "cert-manager.io": true, "external-secrets.io": true,
	"kyverno.io": true, "policies.kyverno.io": true,
}

// The group of roles and bindings is read by kind, in a rule of its own.
const roleGroup = "rbac.authorization.k8s.io"

var roleKinds = []string{"roles", "rolebindings", "clusterroles", "clusterrolebindings"}

// No rule of the default observer role reaches a Secret, a session or a proxy in the core group
// or in any group it does not name; every group it reads in full is an audited one; it reads and
// nothing else; and it holds no non-resource URL (system:discovery gives discovery and version to
// every authenticated caller).
// MUTATION: a rule with apiGroups "*" and resources "*", secrets or pods/exec in the core rule, or
// a group nobody audited, fails this.
func TestTheObserverNeverReadsSecretsOrOpensASession(t *testing.T) {
	rules := observerRules(t)
	for _, g := range []string{"", "unlisted.example.io"} {
		for _, res := range neverRead {
			for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"} {
				if allows(rules, g, res, verb) {
					t.Errorf("the observer role grants %s on %q in group %q", verb, res, g)
				}
			}
		}
	}
	for i, r := range rules {
		if !reflect.DeepEqual(r.Verbs, []string{"get", "list", "watch"}) {
			t.Errorf("rule %d verbs = %v, want get, list, watch", i, r.Verbs)
		}
		if len(r.NonResourceURLs) > 0 {
			t.Errorf("rule %d grants non-resource URLs %v", i, r.NonResourceURLs)
		}
		if anyOf(r.APIGroups, func(g string) bool { return g == "*" }) {
			t.Errorf("rule %d names every API group", i)
		}
		if anyOf(r.APIGroups, func(g string) bool { return g == "" }) && anyOf(r.Resources, func(x string) bool { return strings.Contains(x, "*") }) {
			t.Errorf("rule %d has a wildcard resource in the core group: %v", i, r.Resources)
		}
		for _, g := range r.APIGroups {
			if g == roleGroup {
				if !reflect.DeepEqual(r.Resources, roleKinds) {
					t.Errorf("rule %d reads %v of %s, want %v", i, r.Resources, g, roleKinds)
				}
				continue
			}
			if g != "" && !auditedGroups[g] {
				t.Errorf("rule %d reads group %q in full, which no test has audited", i, g)
			}
		}
	}
}

// The kinds the agent's read tools reach (k8s_get_resources, k8s_describe_resource,
// k8s_get_pod_logs, k8s_get_resource_yaml, and the Krateo kinds its prompt names) stay readable,
// and the groups left out for what they carry stay unreadable.
// MUTATION: dropping a group from observer.apiGroups, or pods/log from the core rule, fails this.
func TestTheObserverReadsWhatTheToolsRead(t *testing.T) {
	rules := observerRules(t)
	for _, c := range [][2]string{
		{"", "pods"}, {"", "pods/log"}, {"", "pods/status"}, {"", "events"}, {"", "services"}, {"", "endpoints"},
		{"", "configmaps"}, {"", "nodes"}, {"", "namespaces"}, {"", "persistentvolumeclaims"}, {"", "serviceaccounts"},
		{"", "resourcequotas"},
		{"apps", "deployments"}, {"apps", "replicasets"}, {"apps", "statefulsets"}, {"apps", "daemonsets"},
		{"batch", "jobs"}, {"batch", "cronjobs"}, {"autoscaling", "horizontalpodautoscalers"},
		{"policy", "poddisruptionbudgets"}, {"networking.k8s.io", "networkpolicies"}, {"networking.k8s.io", "ingresses"},
		{roleGroup, "roles"}, {roleGroup, "rolebindings"}, {roleGroup, "clusterroles"}, {roleGroup, "clusterrolebindings"},
		{"storage.k8s.io", "storageclasses"}, {"discovery.k8s.io", "endpointslices"}, {"events.k8s.io", "events"},
		{"apiextensions.k8s.io", "customresourcedefinitions"}, {"metrics.k8s.io", "pods"},
		{"admissionregistration.k8s.io", "validatingwebhookconfigurations"},
		{"observability.krateo.io", "alerts"}, {"observability.krateo.io", "incidents"},
		{"core.krateo.io", "compositiondefinitions"},
		{"templates.krateo.io", "restactions"}, {"widgets.templates.krateo.io", "datagrids"},
		{"resourcetrees.krateo.io", "compositionreferences"},
		{"cert-manager.io", "certificates"}, {"external-secrets.io", "externalsecrets"},
	} {
		for _, verb := range []string{"get", "list", "watch"} {
			if !allows(rules, c[0], c[1], verb) {
				t.Errorf("the observer role does not grant %s on %q in group %q", verb, c[1], c[0])
			}
		}
	}
	for _, c := range [][2]string{
		{"generators.external-secrets.io", "passwords"}, {"generators.external-secrets.io", "clustergenerators"},
		{"krateo.io", "krateoplatformops"}, {"api.kagent.dev", "modelconfigs"}, {"agentgateway.dev", "agentgatewaybackends"},
		{"breakglass.krateo.io", "grants"}, {"certificates.k8s.io", "certificatesigningrequests"},
		{"composition.krateo.io", "fireworksapps"}, {"composition.krateo.io", "vclusters"},
		{"authentication.k8s.io", "tokenreviews"}, {"authorization.k8s.io", "subjectaccessreviews"},
	} {
		if allows(rules, c[0], c[1], "get") {
			t.Errorf("the observer role reads %q in group %q, which is left out on purpose", c[1], c[0])
		}
	}
}

// extraRules are appended as written, after the defaults, and grant what they say.
// MUTATION: dropping the extraRules block, or rendering it before the defaults, fails this.
func TestTheObserverExtraRulesAreAppended(t *testing.T) {
	base := observerRules(t)
	got := observerRules(t, "--set-json", `observer.extraRules=[{"apiGroups":["helm.example.io"],"resources":["releases"],"verbs":["get","list"]}]`)
	if len(got) != len(base)+1 {
		t.Fatalf("%d rules, want %d", len(got), len(base)+1)
	}
	if !reflect.DeepEqual(got[:len(base)], base) {
		t.Error("the default rules changed when extraRules was set")
	}
	want := rbacv1.PolicyRule{APIGroups: []string{"helm.example.io"}, Resources: []string{"releases"}, Verbs: []string{"get", "list"}}
	if !reflect.DeepEqual(got[len(base)], want) {
		t.Errorf("last rule = %+v, want %+v", got[len(base)], want)
	}
	if !allows(got, "helm.example.io", "releases", "list") || allows(got, "helm.example.io", "releases", "watch") {
		t.Error("the appended rule does not grant exactly get and list")
	}
}

// observer.apiGroups replaces the list as a whole; the core group's rule stays.
// MUTATION: merging the override into the default list fails this.
func TestTheObserverGroupsOverrideReplacesTheList(t *testing.T) {
	rules := observerRules(t, "--set-json", `observer.apiGroups=["apps","example.io"]`)
	if len(rules) != 4 {
		t.Fatalf("%d rules, want the core rule, the external-secrets kinds, the role kinds and one group rule", len(rules))
	}
	if !reflect.DeepEqual(rules[3].APIGroups, []string{"apps", "example.io"}) || !reflect.DeepEqual(rules[3].Resources, []string{"*"}) {
		t.Errorf("group rule = %+v", rules[3])
	}
	for _, c := range [][2]string{{"metrics.k8s.io", "pods"}, {"observability.krateo.io", "alerts"}, {"batch", "jobs"}} {
		if allows(rules, c[0], c[1], "get") {
			t.Errorf("%q in %q is still readable after the override", c[1], c[0])
		}
	}
	if !allows(rules, "", "pods/log", "get") || !allows(rules, "example.io", "things", "list") {
		t.Error("the core rule or the override's group is missing")
	}
	none := observerRules(t, "--set-json", `observer.apiGroups=[]`)
	if len(none) != 3 || none[0].APIGroups[0] != "" || none[1].APIGroups[0] != "external-secrets.io" || none[2].APIGroups[0] != roleGroup {
		t.Errorf("an empty list left %+v, want the core rule, the external-secrets kinds and the role kinds", none)
	}
}

// A sparse custom resource stays valid, a wildcard group and a stray key do not, and the schema
// carries no conditional, no nested required, no enum and no default under observer: it is
// installed as the CRD of a composition, whose sparse spec it must fit, and a default there
// would freeze the list in every instance.
func TestTheSchemaFitsASparseObserver(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--set-json", `observer={}`},
		{"--set-json", `observer.extraRules=[]`},
		{"--set-json", `observer.extraRules=[{"verbs":["get"],"nonResourceURLs":["/healthz"]}]`},
		{"--set-json", `observer.apiGroups=["apps"]`},
	} {
		if _, _, err := renderRBAC(t, args...); err != nil {
			t.Errorf("%v refused: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"--set-json", `observer.apiGroups=["*"]`},
		{"--set-json", `observer.apiGroups=["apps","apps"]`},
		{"--set-json", `observer.apiGroups=[""]`},
		{"--set-json", `observer.apiGroups="apps"`},
		{"--set-json", `observer.extraRules=[{"verbs":"get"}]`},
		{"--set-json", `observer.extraRules=[{"nonsense":["x"]}]`},
		{"--set-json", `observer.nonsense=true`},
	} {
		if _, _, err := renderRBAC(t, args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	raw, err := os.ReadFile(filepath.Join(chartDir, "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				switch k {
				case "if", "then", "else", "required", "enum", "default", "allOf", "anyOf", "oneOf", "not":
					t.Errorf("%s.%s: the observer schema must not use it", path, k)
				}
				walk(path+"."+k, c)
			}
		case []any:
			for _, c := range x {
				walk(path+"[]", c)
			}
		}
	}
	walk("observer", schema["properties"].(map[string]any)["observer"])
}

// extraRules cannot hand back by accident what the default role leaves out: while
// observer.allowSensitiveRules is false the render refuses an entry for what it COVERS under RBAC
// semantics, names the entry and what it covers, and says to set the switch.
// MUTATION: removing the guard include in the template, or "*/exec" from its session forms, fails this.
func TestTheObserverRefusesSensitiveExtraRules(t *testing.T) {
	for _, c := range []struct{ name, rules, covers string }{
		{"secrets", `[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]`, "covers secrets"},
		{"secrets subresources", `[{"apiGroups":[""],"resources":["secrets/*"],"verbs":["get"]}]`, "covers secrets"},
		{"every resource of every group", `[{"apiGroups":["*"],"resources":["*"],"verbs":["get"]}]`, "every API group"},
		{"every resource, core", `[{"apiGroups":[""],"resources":["*"],"verbs":["get"]}]`, "every resource of the core group"},
		{"star star, core", `[{"apiGroups":[""],"resources":["*/*"],"verbs":["get"]}]`, "covers secrets"},
		{"secrets in a mixed group list", `[{"apiGroups":["apps",""],"resources":["secrets"],"verbs":["get"]}]`, "covers secrets"},
		{"pods/exec", `[{"apiGroups":[""],"resources":["pods/exec"],"verbs":["get"]}]`, "session, proxy or token"},
		{"pods/attach", `[{"apiGroups":[""],"resources":["pods/attach"],"verbs":["get"]}]`, "session, proxy or token"},
		{"pods/portforward", `[{"apiGroups":[""],"resources":["pods/portforward"],"verbs":["get"]}]`, "session, proxy or token"},
		{"pods/proxy", `[{"apiGroups":[""],"resources":["pods/proxy"],"verbs":["get"]}]`, "session, proxy or token"},
		{"services/proxy", `[{"apiGroups":[""],"resources":["services/proxy"],"verbs":["get"]}]`, "session, proxy or token"},
		{"nodes/proxy", `[{"apiGroups":[""],"resources":["nodes/proxy"],"verbs":["get"]}]`, "session, proxy or token"},
		{"serviceaccounts/token", `[{"apiGroups":[""],"resources":["serviceaccounts/token"],"verbs":["get"]}]`, "session, proxy or token"},
		{"a wildcard resource with a subresource", `[{"apiGroups":[""],"resources":["*/exec"],"verbs":["get"]}]`, "session, proxy or token"},
		{"every subresource of pods", `[{"apiGroups":[""],"resources":["pods/*"],"verbs":["get"]}]`, "session, proxy or token"},
		{"wildcard group", `[{"apiGroups":["*"],"resources":["pods"],"verbs":["get"]}]`, "every API group"},
		{"wildcard verb", `[{"apiGroups":["x"],"resources":["y"],"verbs":["*"]}]`, `verb "*"`},
		{"a write verb", `[{"apiGroups":["x"],"resources":["y"],"verbs":["get","patch"]}]`, `verb "patch"`},
		{"every non-resource URL", `[{"nonResourceURLs":["*"],"verbs":["get"]}]`, "non-resource URL"},
		{"every non-resource URL, as a prefix", `[{"nonResourceURLs":["/*"],"verbs":["get"]}]`, "non-resource URL"},
		{"one URL among narrow ones", `[{"nonResourceURLs":["/healthz","/*"],"verbs":["get"]}]`, "non-resource URL"},
		{"resourceNames", `[{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["a"],"verbs":["get"]}]`, "resourceNames"},
		{"an empty rule", `[{}]`, "empty rule"},
		{"no verbs", `[{"apiGroups":["x"],"resources":["y"]}]`, "no verbs"},
		{"resources without groups", `[{"resources":["y"],"verbs":["get"]}]`, "no apiGroups"},
		{"the second entry only", `[{"apiGroups":["x"],"resources":["y"],"verbs":["get"]},{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]`, "extraRules[1]"},
	} {
		_, _, err := renderRBAC(t, "--set-json", "observer.extraRules="+c.rules)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		for _, want := range []string{"observer.extraRules refused", c.covers, "observer.allowSensitiveRules=true"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the message lacks %q: %v", c.name, want, err)
			}
		}
	}
}

// What a read-only extra rule needs is not refused, and the switch renders everything as written.
func TestTheObserverExtraRulesGuardAdmitsReadsAndTheSwitchLiftsIt(t *testing.T) {
	for _, rules := range []string{
		`[{"apiGroups":["helm.example.io"],"resources":["releases"],"verbs":["get","list","watch"]}]`,
		`[{"apiGroups":["argoproj.io"],"resources":["*"],"verbs":["get","list"]}]`,
		`[{"nonResourceURLs":["/healthz"],"verbs":["get"]}]`,
		`[{"nonResourceURLs":["/healthz/*"],"verbs":["get"]}]`,
		`[{"apiGroups":[""],"resources":["configmaps/status"],"verbs":["get"]}]`,
	} {
		if _, _, err := renderRBAC(t, "--set-json", "observer.extraRules="+rules); err != nil {
			t.Errorf("%s refused: %v", rules, err)
		}
	}
	got := observerRules(t, "--set", "observer.allowSensitiveRules=true", "--set-json",
		`observer.extraRules=[{"apiGroups":[""],"resources":["secrets"],"resourceNames":["a"],"verbs":["get","delete"]},{}]`)
	if !allows(got, "", "secrets", "delete") {
		t.Error("with the switch on, the rule was not rendered as written")
	}
	if _, _, err := renderRBAC(t, "--set-json", `observer.allowSensitiveRules="yes"`); err == nil {
		t.Error("a non-boolean switch was accepted")
	}
}

// A composition kind is read only when an installation names it, and a named kind is admitted by
// the extraRules guard without the sensitive switch. A wildcard over the group is NOT refused (the
// guard judges the core group, wildcard groups, sessions, writes and resourceNames, not one named
// group), so docs/configuration.md carries the warning instead.
// MUTATION: composition.krateo.io back in the default observer.apiGroups fails the first check.
func TestACompositionKindIsReadOnlyWhenNamed(t *testing.T) {
	if allows(observerRules(t), "composition.krateo.io", "selfservicekrateos", "get") {
		t.Error("the default role reads composition.krateo.io")
	}
	named := observerRules(t, "--set-json", `observer.extraRules=[{"apiGroups":["composition.krateo.io"],"resources":["fireworksapps"],"verbs":["get","list","watch"]}]`)
	if !allows(named, "composition.krateo.io", "fireworksapps", "list") {
		t.Error("a composition kind named in extraRules is not readable")
	}
	if allows(named, "composition.krateo.io", "vclusters", "get") {
		t.Error("naming one composition kind opened another")
	}
	all := observerRules(t, "--set-json", `observer.extraRules=[{"apiGroups":["composition.krateo.io"],"resources":["*"],"verbs":["get","list","watch"]}]`)
	if !allows(all, "composition.krateo.io", "vclusters", "get") {
		t.Error("an extraRules wildcard over composition.krateo.io was not rendered as written")
	}
}

// What the default role must never read, kind by kind. Whoever adds a group to observer.apiGroups, or
// a rule to the template, runs into this list: a group that holds one of these kinds fails it. The
// reasons: Secrets; the external-secrets stores (a provider block can carry a literal credential);
// every kind of composition.krateo.io (an older tenant's spec can hold a password or a key); and the
// groups left out of the list on purpose.
var neverReadableByDefault = []struct{ group, resource string }{
	{"", "secrets"},
	{"external-secrets.io", "secretstores"}, {"external-secrets.io", "clustersecretstores"},
	{"generators.external-secrets.io", "passwords"}, {"generators.external-secrets.io", "clustergenerators"},
	{"composition.krateo.io", "selfservicekrateos"}, {"composition.krateo.io", "vclusters"}, {"composition.krateo.io", "fireworksapps"},
	{"krateo.io", "krateoplatformops"},
	{"api.kagent.dev", "modelconfigs"}, {"api.kagent.dev", "agents"}, {"api.kagent.dev", "remotemcpservers"},
	{"agentgateway.dev", "agentgatewaybackends"},
	{"breakglass.krateo.io", "grants"},
	{"certificates.k8s.io", "certificatesigningrequests"},
}

func TestTheDefaultNeverReadsTheKindsLeftOut(t *testing.T) {
	rules := observerRules(t)
	for _, k := range neverReadableByDefault {
		for _, verb := range []string{"get", "list", "watch"} {
			if allows(rules, k.group, k.resource, verb) {
				t.Errorf("the default observer role grants %s on %q in group %q", verb, k.resource, k.group)
			}
		}
	}
	for _, c := range [][2]string{{"external-secrets.io", "externalsecrets"}, {"external-secrets.io", "clusterexternalsecrets"},
		{"external-secrets.io", "pushsecrets"}, {"external-secrets.io", "externalsecrets/status"}} {
		if !allows(rules, c[0], c[1], "get") {
			t.Errorf("the observer role no longer reads %q in group %q", c[1], c[0])
		}
	}
	// the setting that replaces the list cannot reach the stores either
	for _, args := range [][]string{{"--set-json", `observer.apiGroups=[]`}, {"--set-json", `observer.apiGroups=["apps"]`}} {
		r := observerRules(t, args...)
		if allows(r, "external-secrets.io", "secretstores", "get") || allows(r, "external-secrets.io", "clustersecretstores", "get") {
			t.Errorf("with %v the observer role reads a store", args)
		}
	}
}
