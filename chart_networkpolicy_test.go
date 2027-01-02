package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

// networkPolicies are the NetworkPolicies the chart renders.
func networkPolicies(t *testing.T, args ...string) []networkingv1.NetworkPolicy {
	t.Helper()
	var out []networkingv1.NetworkPolicy
	for _, doc := range renderDocs(t, args...) {
		if doc["kind"] != "NetworkPolicy" {
			continue
		}
		raw, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var p networkingv1.NetworkPolicy
		if err := yaml.UnmarshalStrict(raw, &p); err != nil {
			t.Fatalf("not a NetworkPolicy: %v\n%s", err, raw)
		}
		out = append(out, p)
	}
	return out
}

func TestTheNetworkPolicyIsOffByDefault(t *testing.T) {
	if p := networkPolicies(t); len(p) != 0 {
		t.Errorf("the default renders %d NetworkPolicies", len(p))
	}
}

// checkPolicy holds the one rule: the pods with labels in namespace, on ports.
func checkPolicy(t *testing.T, namespace string, labels map[string]string, ports []int32, args ...string) {
	t.Helper()
	all := networkPolicies(t, append([]string{"--set", "networkPolicy.enabled=true"}, args...)...)
	if len(all) != 1 {
		t.Fatalf("%d NetworkPolicies, want 1", len(all))
	}
	p := all[0]
	dep, _ := render(t, args...)
	if own := dep.Spec.Template.Labels; p.Namespace != dep.Namespace || !reflect.DeepEqual(p.Spec.PodSelector, metav1.LabelSelector{MatchLabels: own}) {
		t.Errorf("the policy selects %v in %s, the pod is %v in %s", p.Spec.PodSelector, p.Namespace, own, dep.Namespace)
	}
	if !reflect.DeepEqual(p.Spec.PolicyTypes, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}) || p.Spec.Egress != nil {
		t.Errorf("policy types %v, egress %v, want ingress only", p.Spec.PolicyTypes, p.Spec.Egress)
	}
	var want networkingv1.NetworkPolicyIngressRule
	want.From = []networkingv1.NetworkPolicyPeer{{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": namespace}},
		PodSelector:       &metav1.LabelSelector{MatchLabels: labels},
	}}
	tcp := corev1.ProtocolTCP
	for _, n := range ports {
		port := intstr.FromInt32(n)
		want.Ports = append(want.Ports, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port})
	}
	if !reflect.DeepEqual(p.Spec.Ingress, []networkingv1.NetworkPolicyIngressRule{want}) {
		got, _ := yaml.Marshal(p.Spec.Ingress)
		exp, _ := yaml.Marshal([]networkingv1.NetworkPolicyIngressRule{want})
		t.Errorf("ingress\n%s\nwant\n%s", got, exp)
	}
}

// HyperDX's app pod of the krateo-observability chart, which sends the notifications, has the label
// app: krateo-clickstack for every release name.
// MUTATION: another default label, or two elements under from, fails this.
func TestTheNetworkPolicyAdmitsHyperDX(t *testing.T) {
	app := map[string]string{"app": "krateo-clickstack"}
	checkPolicy(t, "krateo-system", app, []int32{8080})
	checkPolicy(t, "krateo-system", app, []int32{8080, 15008, 15001}, "--set", "networkPolicy.extraPorts={15008,15001}")
	checkPolicy(t, "monitoring", map[string]string{"app.kubernetes.io/name": "clickstack", "tier": "true"}, []int32{8080},
		"--set", "networkPolicy.hyperdx.namespace=monitoring",
		"--set-string", `networkPolicy.hyperdx.podLabels.app\.kubernetes\.io/name=clickstack`,
		"--set-string", "networkPolicy.hyperdx.podLabels.tier=true")
}

// The rules of extraIngress stand after the one for HyperDX's pods, as they are written.
// MUTATION: leaving extraIngress out of the template fails this.
func TestTheNetworkPolicyAddsTheExtraRules(t *testing.T) {
	values := filepath.Join(t.TempDir(), "values.yaml")
	const rules = `
- from:
    - ipBlock: {cidr: 192.0.2.0/24, except: [192.0.2.9/32]}
  ports:
    - {protocol: TCP, port: 8080}
- from:
    - namespaceSelector: {}
      podSelector:
        matchExpressions: [{key: made-up, operator: In, values: [proxy]}]
    - podSelector: {matchLabels: {made-up: proxy}}
  ports:
    - {protocol: TCP, port: 15000, endPort: 15010}
- from:
    - ipBlock: {cidr: "2001:db8::1/128"}
`
	if err := os.WriteFile(values, []byte("networkPolicy:\n  enabled: true\n  extraIngress:"+strings.ReplaceAll(rules, "\n", "\n    ")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var want []networkingv1.NetworkPolicyIngressRule
	if err := yaml.UnmarshalStrict([]byte(rules), &want); err != nil {
		t.Fatal(err)
	}
	plain, more := networkPolicies(t, "--set", "networkPolicy.enabled=true"), networkPolicies(t, "-f", values)
	if len(plain) != 1 || len(more) != 1 {
		t.Fatalf("%d and %d NetworkPolicies, want 1 and 1", len(plain), len(more))
	}
	plain[0].Spec.Ingress = append(plain[0].Spec.Ingress, want...)
	if !reflect.DeepEqual(more[0], plain[0]) {
		got, _ := yaml.Marshal(more[0].Spec)
		exp, _ := yaml.Marshal(plain[0].Spec)
		t.Errorf("with extraIngress\n%s\nwant\n%s", got, exp)
	}
}

// An empty list or label set is the default's: the rule for HyperDX's pods alone.
func TestTheNetworkPolicyWithEmptyValues(t *testing.T) {
	checkPolicy(t, "krateo-system", map[string]string{"app": "krateo-clickstack"}, []int32{8080},
		"--set", "networkPolicy.hyperdx.podLabels=null", "--set", "networkPolicy.extraPorts=null", "--set", "networkPolicy.extraIngress=null")
}

// The switch changes nothing else, so it does not restart the pod.
func TestTheNetworkPolicyLeavesTheDeploymentAlone(t *testing.T) {
	off, _ := render(t)
	on, _ := render(t, "--set", "networkPolicy.enabled=true", "--set", "networkPolicy.extraPorts={15008}",
		"--set", "networkPolicy.extraIngress[0].from[0].ipBlock.cidr=192.0.2.1/32")
	if !reflect.DeepEqual(off, on) {
		t.Error("the Deployment changes with networkPolicy")
	}
}

func TestTheSchemaRefusesAMalformedNetworkPolicy(t *testing.T) {
	for _, bad := range [][]string{
		{"--set-string", "networkPolicy.enabled=true"},
		{"--set", "networkPolicy.extraPorts={0}"},
		{"--set", "networkPolicy.extraPorts={65536}"},
		{"--set", "networkPolicy.extraPorts={http}"},
		{"--set", "networkPolicy.extraPorts={15008,15008}"},
		{"--set", "networkPolicy.hyperdx.namespace="},
		{"--set", "networkPolicy.hyperdx.namespace=Not_A_Name"},
		{"--set", "networkPolicy.hyperdx.podLabels.tier=true"},
		{"--set-string", "networkPolicy.hyperdx.podLabels.tier=a/b"},
		{"--set-string", "networkPolicy.hyperdx.podLabels.tier=a-"},
		{"--set", "networkPolicy.hyperdx.labels.app=a"},
		{"--set", "networkPolicy.extraIngress=a"},
		{"--set", "networkPolicy.extraIngress[0].ports[0].port=8080"},
		{"--set", "networkPolicy.extraIngress[0].from[0].ipblock.cidr=192.0.2.1/32"},
		{"--set", "networkPolicy.extraIngress[0].from[0].ipBlock.cidr=192.0.2.1/32", "--set", "networkPolicy.extraIngress[0].ports[0].port=http"},
		// what the schema cannot see is refused by the template, when the policy is on
		{"--set", "networkPolicy.enabled=true", "--set", "networkPolicy.hyperdx.namespace=null"},
		{"--set", "networkPolicy.enabled=true", "--set", "networkPolicy.hyperdx=null"},
		{"--set", "networkPolicy.enabled=true", "--set-string", "networkPolicy.hyperdx.podLabels.a b=c"},
		{"--set", "networkPolicy.from=a"},
	} {
		if _, _, _, err := renderNamespacedRBAC(t, "krateo-system", bad...); err == nil {
			t.Errorf("%s was accepted", strings.Join(bad, " "))
		}
	}
}
