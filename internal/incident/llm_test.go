package incident

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

var names = []string{"a", "b"}

type completion struct {
	url, auth string
	body      map[string]any
}

// llmCase is a Comparer over a fake apiserver holding spec as the ModelConfig, and a fake
// chat-completions endpoint answering with content, or with status.
func llmCase(t *testing.T, spec func(url string) map[string]any, status int, content string, objs ...runtime.Object) (*Comparer, *[]completion) {
	t.Helper()
	return llmCaseIn(t, ns, spec, status, content, objs...)
}

// llmCaseIn is llmCase with the ModelConfig in the namespace in, and only there.
func llmCaseIn(t *testing.T, in string, spec func(url string) map[string]any, status int, content string, objs ...runtime.Object) (*Comparer, *[]completion) {
	t.Helper()
	var got []completion
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, completion{r.URL.String(), r.Header.Get("Authorization"), body})
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": content}}}})
	}))
	t.Cleanup(srv.Close)
	mc := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "kagent.dev/v1alpha2", "kind": "ModelConfig",
		"metadata": map[string]any{"name": "gemini-flash", "namespace": in}, "spec": spec(srv.URL)}}
	reader := fake.NewClientBuilder().WithRuntimeObjects(append(objs, mc)...).Build()
	return &Comparer{Reader: reader, Namespace: in, ModelConfig: "gemini-flash", Timeout: time.Second,
		JWT: func(context.Context) string { return "service-jwt" }}, &got
}

func gateway(url string) map[string]any {
	return map[string]any{"provider": "OpenAI", "model": "gemini-3.8-flash", "apiKeyPassthrough": true,
		"openAI": map[string]any{"baseUrl": url + "/llm/v1/"}}
}

func TestOneChatCompletionOnTheModelConfigWithTheServiceJWT(t *testing.T) {
	c, got := llmCase(t, gateway, 0, `{"match": 1, "reason": "r"}`)
	answer, err := c.Compare(context.Background(), "p", names)
	eq(t, "verdict", []any{answer.Match, answer.Reason, err}, []any{"a", "r", nil})
	g := (*got)[0]
	eq(t, "url", g.url, "/llm/v1/chat/completions")
	eq(t, "auth", g.auth, "Bearer service-jwt")
	eq(t, "body", g.body, map[string]any{"model": "gemini-3.8-flash", "messages": []any{
		map[string]any{"role": "system", "content": compare.System}, map[string]any{"role": "user", "content": "p"}}})
}

func TestAGeminiModelConfigUsesItsKeySecret(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: ns}, Data: map[string][]byte{"apiKey": []byte("AIza-key")}}
	c, _ := llmCase(t, func(string) map[string]any {
		return map[string]any{"provider": "Gemini", "model": "m", "apiKeySecret": "k", "apiKeySecretKey": "apiKey"}
	}, 0, "", secret)
	url, model, key, err := c.endpoint(context.Background())
	eq(t, "endpoint", []any{url, model, key, err}, []any{GeminiOpenAIURL, "m", "AIza-key", nil})
}

func TestAnUnsupportedProviderIsNoVerdict(t *testing.T) {
	c, got := llmCase(t, func(string) map[string]any { return map[string]any{"provider": "GeminiVertexAI", "model": "m"} }, 0, `{"match": 1}`)
	_, err := c.Compare(context.Background(), "p", names)
	if !compare.IsNoVerdict(err) || !strings.Contains(err.Error(), "GeminiVertexAI") {
		t.Fatalf("err %v", err)
	}
	eq(t, "calls", len(*got), 0)
}

func TestA429IsNoVerdictRateLimited(t *testing.T) {
	c, _ := llmCase(t, gateway, http.StatusTooManyRequests, "")
	_, err := c.Compare(context.Background(), "p", names)
	if !compare.IsNoVerdict(err) || err.Error() != "rate-limited" {
		t.Fatalf("err %v", err)
	}
}

func TestAnyOtherFailureIsNoVerdict(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusBadRequest} {
		c, _ := llmCase(t, gateway, status, "")
		_, err := c.Compare(context.Background(), "p", names)
		if !compare.IsNoVerdict(err) || !strings.HasPrefix(err.Error(), "the call failed") {
			t.Fatalf("%d: err %v", status, err)
		}
	}
	c, _ := llmCase(t, func(string) map[string]any { return gateway("http://127.0.0.1:1") }, 0, "")
	if _, err := c.Compare(context.Background(), "p", names); !compare.IsNoVerdict(err) || !strings.HasPrefix(err.Error(), "the call failed") {
		t.Fatalf("unreachable: err %v", err)
	}
}

func TestAnAnswerWithoutAVerdictIsNoVerdict(t *testing.T) {
	c, _ := llmCase(t, gateway, 0, "I think they are the same.")
	if _, err := c.Compare(context.Background(), "p", names); !compare.IsNoVerdict(err) {
		t.Fatalf("err %v", err)
	}
}

// secretDenied is a Reader whose Role does not cover Secrets: a get of one is Forbidden, as the
// apiserver answers when config.compareModelSecretName is empty or names another Secret.
type secretDenied struct{ client.Reader }

func (r secretDenied) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok {
		return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, key.Name, errors.New("no rule covers it"))
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// A ModelConfig that names a key Secret the Role does not cover is no verdict with a reason that
// names the Secret and the value to set, never a bare 403.
// MUTATION: returning the Forbidden error as it came fails the reason check.
func TestAKeySecretTheRoleDoesNotCoverSaysSoAndNamesTheValue(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: ns}, Data: map[string][]byte{"apiKey": []byte("AIza-key")}}
	c, _ := llmCase(t, func(string) map[string]any {
		return map[string]any{"provider": "Gemini", "model": "m", "apiKeySecret": "k", "apiKeySecretKey": "apiKey"}
	}, 0, "", secret)
	c.Reader = secretDenied{c.Reader}
	_, err := c.Compare(context.Background(), "p", names)
	if !compare.IsNoVerdict(err) {
		t.Fatalf("err = %v, want no verdict", err)
	}
	for _, want := range []string{"no access to the key Secret", `"k"`, "config.compareModelSecretName"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("reason %q lacks %q", err.Error(), want)
		}
	}
}

// assistants is a namespace that is not the provider's own.
const assistants = "krateo-assistants"

func keyed(url string) map[string]any {
	return map[string]any{"provider": "OpenAI", "model": "m", "apiKeySecret": "k", "apiKeySecretKey": "apiKey",
		"openAI": map[string]any{"baseUrl": url}}
}

func keyIn(namespace, value string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: namespace}, Data: map[string][]byte{"apiKey": []byte(value)}}
}

// The ModelConfig and its key Secret are read in the comparison model's namespace, and a Secret of
// the same name in the provider's own namespace is not the one used. The same objects with the
// provider's own namespace set: not found, and the reason names where it looked.
// MUTATION: reading the Secret, or the ModelConfig, anywhere but in Namespace fails this.
func TestTheModelAndItsKeyAreReadInTheirNamespace(t *testing.T) {
	c, got := llmCaseIn(t, assistants, keyed, 0, `{"match": 2, "reason": "r"}`, keyIn(assistants, "theirs"), keyIn(ns, "ours"))
	c.Elsewhere = true
	answer, err := c.Compare(context.Background(), "p", names)
	if err != nil || answer.Match != "b" || len(*got) != 1 {
		t.Fatalf("match %q, err %v, %d calls, want b with one call", answer.Match, err, len(*got))
	}
	if auth := (*got)[0].auth; auth != "Bearer theirs" {
		t.Errorf("the call carried %q, want the key of the Secret beside the ModelConfig", auth)
	}

	c.Namespace, c.Elsewhere = ns, false
	_, err = c.Compare(context.Background(), "p", names)
	if !compare.IsNoVerdict(err) || !strings.HasPrefix(err.Error(), "the call failed: ModelConfig "+ns+"/gemini-flash: ") || !strings.HasSuffix(err.Error(), "not found") {
		t.Fatalf("err = %v, want the call failed: ModelConfig %s/gemini-flash: ... not found", err, ns)
	}
	eq(t, "calls after it", len(*got), 1)

	c, _ = llmCaseIn(t, assistants, keyed, 0, "", keyIn(ns, "ours"))
	c.Elsewhere = true
	if _, err = c.Compare(context.Background(), "p", names); err == nil || !strings.HasPrefix(err.Error(), "the call failed: the key Secret "+assistants+"/k: ") {
		t.Fatalf("err = %v, want the key Secret %s/k not found", err, assistants)
	}
}

// modelDenied is a Reader that may not read ModelConfigs.
type modelDenied struct{ client.Reader }

func (r modelDenied) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "kagent.dev", Resource: "modelconfigs"}, key.Name, errors.New("no rule covers it"))
}

// Without the right in the other namespace the reason names the object, the namespace and the right,
// and never the value that has no effect there.
// MUTATION: the text of the release namespace, or the Forbidden error as it came, fails this.
func TestAMissingRightInTheOtherNamespaceIsNamed(t *testing.T) {
	c, _ := llmCaseIn(t, assistants, keyed, 0, "", keyIn(assistants, "theirs"))
	c.Elsewhere = true
	all := c.Reader
	for _, tc := range []struct {
		reader client.Reader
		want   string
	}{
		{modelDenied{all}, `the call failed: no access to ModelConfig "gemini-flash" in the namespace krateo-assistants: a Role there must grant the provider get on it`},
		{secretDenied{all}, `the call failed: no access to the key Secret "k" in the namespace krateo-assistants: a Role there must grant the provider get on it`},
	} {
		c.Reader = tc.reader
		if _, err := c.Compare(context.Background(), "p", names); !compare.IsNoVerdict(err) || err.Error() != tc.want {
			t.Errorf("err = %v, want %s", err, tc.want)
		}
	}
}

// A passthrough ModelConfig needs no Secret: the same denying Reader changes nothing.
func TestAPassthroughModelConfigReadsNoSecret(t *testing.T) {
	c, got := llmCase(t, gateway, 0, `{"match": 1, "reason": "r"}`)
	c.Reader = secretDenied{c.Reader}
	if _, err := c.Compare(context.Background(), "p", names); err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(*got) != 1 {
		t.Fatalf("completions = %d, want 1", len(*got))
	}
}
