//go:build integration

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// modelConfigCRD is as much of kagent's ModelConfig as the comparison reads.
func modelConfigCRD() *apiextv1.CustomResourceDefinition {
	open := true
	return &apiextv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "modelconfigs.kagent.dev"},
		Spec: apiextv1.CustomResourceDefinitionSpec{
			Group: "kagent.dev", Scope: apiextv1.NamespaceScoped,
			Names: apiextv1.CustomResourceDefinitionNames{Plural: "modelconfigs", Singular: "modelconfig", Kind: "ModelConfig", ListKind: "ModelConfigList"},
			Versions: []apiextv1.CustomResourceDefinitionVersion{{Name: "v1alpha2", Served: true, Storage: true,
				Schema: &apiextv1.CustomResourceValidation{OpenAPIV3Schema: &apiextv1.JSONSchemaProps{Type: "object", XPreserveUnknownFields: &open}}}},
		},
	}
}

// TestEnvtestTheModelInAnotherNamespace compares as the pod's ServiceAccount, against a real
// apiserver that decides every read: with the chart's Role alone the model in the other namespace is
// out of reach and the reason says so; with a Role there that names the one ModelConfig and the one
// Secret the comparison answers, and no other object of that namespace is readable.
func TestEnvtestTheModelInAnotherNamespace(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set: this test needs envtest's apiserver (make test-integration sets it)")
	}
	const release, other = "krateo-system", "krateo-assistants"
	roles, bindings, _, err := renderNamespacedRBAC(t, release, "--set", "config.compareModelNamespace="+other)
	if err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{CRDs: []*apiextv1.CustomResourceDefinition{modelConfigCRD()}}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	create := func(objs ...client.Object) {
		t.Helper()
		for _, o := range objs {
			if err := admin.Create(ctx, o); err != nil {
				t.Fatalf("create %T %s/%s: %v", o, o.GetNamespace(), o.GetName(), err)
			}
		}
	}
	var auth []string
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": `{"match": 1, "reason": "r"}`}}}})
	}))
	t.Cleanup(llm.Close)
	model := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "kagent.dev/v1alpha2", "kind": "ModelConfig",
			"metadata": map[string]any{"name": name, "namespace": other},
			"spec": map[string]any{"provider": "OpenAI", "model": "m", "apiKeySecret": "model-key", "apiKeySecretKey": "apiKey",
				"openAI": map[string]any{"baseUrl": llm.URL}}}}
	}
	secret := func(name, value string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: other}, Data: map[string][]byte{"apiKey": []byte(value)}}
	}
	role, binding := roles[podRole], bindings[podRole]
	create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: release}}, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: other}},
		&role, &binding, model("gemini-flash"), model("another-model"), secret("model-key", "theirs"), secret("another-key", "unused"))

	c := rest.CopyConfig(cfg)
	c.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + release + ":" + podRole}
	pod, err := client.New(c, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMPARE_MODEL_NAMESPACE", other)
	comparer := newComparer(pod, release, 10*time.Second, nil)
	// eventually is one comparison; the authorizer sees a new Role after a moment, so it is tried until done says yes.
	eventually := func(what string, done func(match string, err error) bool) {
		t.Helper()
		var match string
		var err error
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			a, e := comparer.Compare(ctx, "p", []string{"incident-1"})
			if match, err = a.Match, e; done(match, err) {
				return
			}
		}
		t.Fatalf("%s: match %q, err %v", what, match, err)
	}
	says := func(text string) func(string, error) bool {
		return func(_ string, err error) bool { return err != nil && strings.Contains(err.Error(), text) }
	}
	eventually("without a Role there", says(`no access to ModelConfig "gemini-flash" in the namespace krateo-assistants`))

	there := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "readers", Namespace: other}, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{"kagent.dev"}, Resources: []string{"modelconfigs"}, ResourceNames: []string{"gemini-flash"}, Verbs: []string{"get"}}}}
	create(there, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "readers", Namespace: other},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "readers"},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: podRole, Namespace: release}}})
	eventually("with the ModelConfig alone", says(`no access to the key Secret "model-key" in the namespace krateo-assistants`))
	if len(auth) != 0 {
		t.Fatalf("the model was called %d times without the key", len(auth))
	}

	there.Rules = append(there.Rules, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"model-key"}, Verbs: []string{"get"}})
	if err := admin.Update(ctx, there); err != nil {
		t.Fatal(err)
	}
	eventually("with both", func(match string, err error) bool { return err == nil && match == "incident-1" })
	if len(auth) != 1 || auth[0] != "Bearer theirs" {
		t.Errorf("the model was called with %q, want the key of the Secret there, once", auth)
	}

	forbidden := func(what string, err error) {
		t.Helper()
		if !apierrors.IsForbidden(err) {
			t.Errorf("%s: err = %v, want Forbidden", what, err)
		}
	}
	forbidden("another Secret there", pod.Get(ctx, client.ObjectKey{Namespace: other, Name: "another-key"}, &corev1.Secret{}))
	forbidden("the list of Secrets there", pod.List(ctx, &corev1.SecretList{}, client.InNamespace(other)))
	forbidden("another ModelConfig there", pod.Get(ctx, client.ObjectKey{Namespace: other, Name: "another-model"}, model("x")))
	forbidden("a ModelConfig in the release namespace", pod.Get(ctx, client.ObjectKey{Namespace: release, Name: "gemini-flash"}, model("x")))
}
