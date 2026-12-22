package bootstrap

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// The Job's only write is a patch of a Secret the chart made empty. It never creates one, because
// its Role has no `create`.
// MUTATION: a Create in WriteSecret fails the verbs check.
func TestWriteSecretOnlyPatchesTheSecretTheChartMade(t *testing.T) {
	kube := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "hyperdx-api-token", Namespace: "krateo-system"}})
	cfg := Config{Namespace: "krateo-system", SecretName: "hyperdx-api-token"}
	if err := WriteSecret(context.Background(), kube, cfg, "team-key", "user-key"); err != nil {
		t.Fatalf("WriteSecret: %v", err)
	}
	for _, a := range kube.Actions() {
		if a.GetVerb() != "patch" || a.GetResource().Resource != "secrets" {
			t.Errorf("action %s on %s: the Job may only patch secrets", a.GetVerb(), a.GetResource().Resource)
		}
	}
	got, err := kube.CoreV1().Secrets("krateo-system").Get(context.Background(), "hyperdx-api-token", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.StringData["token"] != "team-key" || got.StringData["accessKey"] != "user-key" {
		t.Errorf("the patch did not carry both keys: %v", got.StringData)
	}
}

// A Secret that is not there is an error that says what to do, and nothing is created.
func TestWriteSecretWithoutTheSecretSaysTheChartCreatesIt(t *testing.T) {
	kube := fake.NewClientset()
	cfg := Config{Namespace: "krateo-system", SecretName: "hyperdx-api-token"}
	err := WriteSecret(context.Background(), kube, cfg, "team-key", "")
	if err == nil || !strings.Contains(err.Error(), "the chart creates it") {
		t.Fatalf("err = %v, want one that says the chart creates the Secret", err)
	}
	for _, a := range kube.Actions() {
		if a.GetVerb() == "create" {
			t.Errorf("WriteSecret tried to create the Secret")
		}
	}
}
