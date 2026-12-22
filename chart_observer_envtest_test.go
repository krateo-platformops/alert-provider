//go:build integration

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestEnvtestTheObserverRoleAgainstARealAPIServer installs the rendered observer ClusterRole and
// its binding into a real apiserver and asks its RBAC authorizer, with a SubjectAccessReview as a
// member of krateo:alert-provider (and of system:authenticated, as every login is), what the
// analysis may do.
func TestEnvtestTheObserverRoleAgainstARealAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set: this test needs envtest's apiserver (make test-integration sets it)")
	}
	roles, bindings, err := renderRBAC(t)
	if err != nil {
		t.Fatal(err)
	}
	role, binding := roles[observer], bindings[observer]
	role.ResourceVersion, binding.ResourceVersion = "", ""

	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Create(ctx, &role); err != nil {
		t.Fatalf("the apiserver refused the role: %v", err)
	}
	if err := c.Create(ctx, &binding); err != nil {
		t.Fatalf("the apiserver refused the binding: %v", err)
	}

	allowed := func(verb, group, resource, sub, ns string) bool {
		t.Helper()
		sar := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
			User:   "krateo-alert-provider",
			Groups: []string{"krateo:alert-provider", "system:authenticated"},
			ResourceAttributes: &authzv1.ResourceAttributes{
				Verb: verb, Group: group, Resource: resource, Subresource: sub, Namespace: ns,
			},
		}}
		if err := c.Create(ctx, sar); err != nil {
			t.Fatalf("SubjectAccessReview: %v", err)
		}
		return sar.Status.Allowed
	}
	for _, d := range []struct {
		verb, group, resource, sub, ns string
		want                           bool
	}{
		{"get", "", "secrets", "", "krateo-system", false},
		{"list", "", "secrets", "", "", false},
		{"list", "", "secrets", "", "krateo-system", false},
		{"watch", "", "secrets", "", "", false},
		{"get", "", "pods", "exec", "krateo-system", false},
		{"create", "", "pods", "exec", "krateo-system", false},
		{"get", "", "pods", "attach", "krateo-system", false},
		{"get", "", "pods", "portforward", "krateo-system", false},
		{"get", "", "nodes", "proxy", "", false},
		{"get", "", "services", "proxy", "krateo-system", false},
		{"get", "", "pods", "proxy", "krateo-system", false},
		{"create", "", "serviceaccounts", "token", "krateo-system", false},
		{"get", "generators.external-secrets.io", "passwords", "", "krateo-system", false},
		{"list", "", "pods", "", "krateo-system", true},
		{"list", "", "pods", "", "", true},
		{"get", "", "pods", "log", "krateo-system", true},
		{"list", "", "events", "", "krateo-system", true},
		{"get", "", "nodes", "", "", true},
		{"list", "apps", "deployments", "", "krateo-system", true},
		{"list", "observability.krateo.io", "alerts", "", "krateo-system", true},
		{"list", "composition.krateo.io", "fireworksapps", "", "demo", false},
		{"get", "composition.krateo.io", "vclusters", "", "demo", false},
		{"list", "metrics.k8s.io", "pods", "", "krateo-system", true},
		{"delete", "", "pods", "", "krateo-system", false},
		{"patch", "apps", "deployments", "", "krateo-system", false},
	} {
		if got := allowed(d.verb, d.group, d.resource, d.sub, d.ns); got != d.want {
			t.Errorf("%s %s/%s %s in %q: allowed = %v, want %v", d.verb, d.group, d.resource, d.sub, d.ns, got, d.want)
		}
	}

	// Every resource and subresource this apiserver serves, in every group: the role may read
	// none that is a Secret, opens a session or reaches a proxy or a token, whatever the groups it
	// lists add in a later Kubernetes.
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, lists, err := dc.ServerGroupsAndResources()
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	forbiddenSub := map[string]bool{"exec": true, "attach": true, "portforward": true, "proxy": true, "token": true,
		"ephemeralcontainers": true, "eviction": true, "binding": true, "approval": true}
	served, readable := 0, 0
	for _, l := range lists {
		group := ""
		if i := strings.Index(l.GroupVersion, "/"); i >= 0 {
			group = l.GroupVersion[:i]
		}
		for _, r := range l.APIResources {
			res, sub, _ := strings.Cut(r.Name, "/")
			served++
			ok := allowed("get", group, res, sub, "krateo-system")
			if ok {
				readable++
			}
			if ok && (res == "secrets" || forbiddenSub[sub]) {
				t.Errorf("the observer role may get %s in group %q", r.Name, group)
			}
		}
	}
	if served < 100 || readable == 0 {
		t.Errorf("control: discovery gave %d resources, %d of them readable: too few to have audited anything", served, readable)
	}
	t.Logf("audited %d served resources and subresources, %d readable", served, readable)
}
