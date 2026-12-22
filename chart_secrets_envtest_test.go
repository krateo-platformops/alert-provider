//go:build integration

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/krateo-platformops/alert-provider/internal/bootstrap"
)

// TestEnvtestTheSecretRolesAgainstARealAPIServer installs the rendered Roles into a real apiserver
// and acts as each ServiceAccount (impersonated, so the RBAC authorizer decides every call): the
// pod reads its one key Secret and nothing else; the bootstrap Job fills the token Secret with the
// real WriteSecret and can do nothing else with any Secret. A third identity bound to the same
// Role with its resourceNames removed (the mutation) is shown to read a foreign Secret, so the
// refusals above are not vacuous.
func TestEnvtestTheSecretRolesAgainstARealAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set: this test needs envtest's apiserver (make test-integration sets it)")
	}
	roles, bindings, _, err := renderNamespacedRBAC(t, "krateo-system", "--set", "config.compareModelSecretName=model-key")
	if err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "krateo-system"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	rbac := admin.RbacV1()
	for _, name := range []string{podRole, bootstrapRole} {
		role, binding := roles[name], bindings[name]
		role.ResourceVersion, binding.ResourceVersion = "", ""
		if _, err := rbac.Roles("krateo-system").Create(ctx, &role, metav1.CreateOptions{}); err != nil {
			t.Fatalf("the apiserver refused the Role %s: %v", name, err)
		}
		if _, err := rbac.RoleBindings("krateo-system").Create(ctx, &binding, metav1.CreateOptions{}); err != nil {
			t.Fatalf("the apiserver refused the binding %s: %v", name, err)
		}
	}
	// The mutation: the pod's Role, its Secret rule stripped of resourceNames, bound to another identity.
	mutant := roles[podRole]
	mutant.Name, mutant.ResourceVersion = "mutant", ""
	mutant.Rules = append([]rbacv1.PolicyRule(nil), mutant.Rules...)
	for i := range mutant.Rules {
		if len(mutant.Rules[i].ResourceNames) > 0 {
			mutant.Rules[i].ResourceNames = nil
		}
	}
	if _, err := rbac.Roles("krateo-system").Create(ctx, &mutant, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := rbac.RoleBindings("krateo-system").Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "mutant", Namespace: "krateo-system"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "mutant"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "mutant", Namespace: "krateo-system"}},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	secrets := admin.CoreV1().Secrets("krateo-system")
	for name, data := range map[string]map[string][]byte{
		tokenSecret:       nil, // as the chart makes it: empty
		"model-key":       {"apiKey": []byte("AIza-model-key")},
		"foreign-key":     {"password": []byte("foreign")},
		"platform-secret": {"password": []byte("platform")},
	} {
		if _, err := secrets.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "krateo-system"}, Data: data}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	as := func(sa string) kubernetes.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:krateo-system:" + sa}
		k, err := kubernetes.NewForConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	forbidden := func(what string, err error) {
		t.Helper()
		if !apierrors.IsForbidden(err) {
			t.Errorf("%s: err = %v, want Forbidden", what, err)
		}
	}
	patch := []byte(`{"stringData":{"x":"y"}}`)

	// the pod
	pod := as(podRole).CoreV1().Secrets("krateo-system")
	if got, err := pod.Get(ctx, "model-key", metav1.GetOptions{}); err != nil || string(got.Data["apiKey"]) != "AIza-model-key" {
		t.Errorf("the pod cannot read its key Secret: %v", err)
	}
	for _, name := range []string{tokenSecret, "foreign-key", "platform-secret"} {
		_, err := pod.Get(ctx, name, metav1.GetOptions{})
		forbidden("pod get "+name, err)
	}
	_, err = pod.List(ctx, metav1.ListOptions{})
	forbidden("pod list", err)
	_, err = pod.List(ctx, metav1.ListOptions{FieldSelector: "metadata.name=model-key"})
	forbidden("pod list of the key Secret by name (the rule is get only)", err)
	_, err = pod.Patch(ctx, "model-key", types.MergePatchType, patch, metav1.PatchOptions{})
	forbidden("pod patch model-key", err)
	_, err = pod.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "new"}}, metav1.CreateOptions{})
	forbidden("pod create", err)
	forbidden("pod delete model-key", pod.Delete(ctx, "model-key", metav1.DeleteOptions{}))

	// the bootstrap Job, with the real WriteSecret
	job := as(bootstrapRole)
	if err := bootstrap.WriteSecret(ctx, job, bootstrap.Config{Namespace: "krateo-system", SecretName: tokenSecret}, "team-key", "user-key"); err != nil {
		t.Fatalf("WriteSecret as the bootstrap ServiceAccount: %v", err)
	}
	got, err := secrets.Get(ctx, tokenSecret, metav1.GetOptions{})
	if err != nil || string(got.Data["token"]) != "team-key" || string(got.Data["accessKey"]) != "user-key" {
		t.Errorf("the Secret after WriteSecret: %v %v", got, err)
	}
	js := job.CoreV1().Secrets("krateo-system")
	_, err = js.Get(ctx, tokenSecret, metav1.GetOptions{})
	forbidden("job get "+tokenSecret, err)
	_, err = js.List(ctx, metav1.ListOptions{})
	forbidden("job list", err)
	_, err = js.Update(ctx, got, metav1.UpdateOptions{})
	forbidden("job update "+tokenSecret, err)
	_, err = js.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "new"}}, metav1.CreateOptions{})
	forbidden("job create", err)
	forbidden("job delete "+tokenSecret, js.Delete(ctx, tokenSecret, metav1.DeleteOptions{}))
	for _, name := range []string{"model-key", "foreign-key", "platform-secret"} {
		_, err = js.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		forbidden("job patch "+name, err)
	}
	if err := bootstrap.WriteSecret(ctx, job, bootstrap.Config{Namespace: "krateo-system", SecretName: "foreign-key"}, "t", "a"); !apierrors.IsForbidden(err) {
		t.Errorf("WriteSecret on a foreign Secret: err = %v, want Forbidden", err)
	}
	// the token Secret gone: the Job says the chart makes it and creates nothing
	if err := secrets.Delete(ctx, tokenSecret, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.WriteSecret(ctx, job, bootstrap.Config{Namespace: "krateo-system", SecretName: tokenSecret}, "team-key", "user-key"); err == nil || !strings.Contains(err.Error(), "the chart creates it") {
		t.Errorf("WriteSecret without the Secret: err = %v", err)
	}
	if _, err := secrets.Get(ctx, tokenSecret, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the Job made the Secret: %v", err)
	}

	// the mutation: the same Role without resourceNames reads a foreign Secret
	if _, err := as("mutant").CoreV1().Secrets("krateo-system").Get(ctx, "foreign-key", metav1.GetOptions{}); err != nil {
		t.Errorf("control: the Role without resourceNames did not read a foreign Secret (%v), so the refusals above prove nothing", err)
	}
}

// TestEnvtestTheKindsLeftOutAreRefusedByDefault asks a real apiserver's RBAC authorizer, as a member
// of krateo:alert-provider, about every kind in neverReadableByDefault: none is readable, while the
// kinds the analysis needs still are (a control, so that a role that grants nothing does not pass).
func TestEnvtestTheKindsLeftOutAreRefusedByDefault(t *testing.T) {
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
	admin, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := admin.RbacV1().ClusterRoles().Create(ctx, &role, metav1.CreateOptions{}); err != nil {
		t.Fatalf("the apiserver refused the role: %v", err)
	}
	if _, err := admin.RbacV1().ClusterRoleBindings().Create(ctx, &binding, metav1.CreateOptions{}); err != nil {
		t.Fatalf("the apiserver refused the binding: %v", err)
	}
	allowed := func(verb, group, resource string) bool {
		t.Helper()
		sar, err := admin.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
			User: "krateo-alert-provider", Groups: []string{"krateo:alert-provider", "system:authenticated"},
			ResourceAttributes: &authzv1.ResourceAttributes{Verb: verb, Group: group, Resource: resource, Namespace: "krateo-system"},
		}}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("SubjectAccessReview: %v", err)
		}
		return sar.Status.Allowed
	}
	for _, k := range neverReadableByDefault {
		for _, verb := range []string{"get", "list", "watch"} {
			if allowed(verb, k.group, k.resource) {
				t.Errorf("the default observer role may %s %q in group %q", verb, k.resource, k.group)
			}
		}
	}
	for _, c := range [][2]string{{"", "pods"}, {"apps", "deployments"}, {"external-secrets.io", "externalsecrets"},
		{"external-secrets.io", "pushsecrets"}, {"templates.krateo.io", "restactions"}} {
		if !allowed("list", c[0], c[1]) {
			t.Errorf("control: the observer role cannot list %q in group %q", c[1], c[0])
		}
	}
}
