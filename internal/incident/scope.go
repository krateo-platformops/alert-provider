package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/report"
)

// ScopeExtension is the A2A extension the analysis agent must declare, in its agent card, and
// honour, for the analysis of a tenant namespace's incident. Its contract, which the provider
// holds the agent to:
//
//   - The request (message/stream) names the extension in X-A2A-Extensions and carries, in
//     params.message.metadata[ScopeExtension], {"namespaces": [ns], "allNamespaces": false,
//     "clusterScoped": false} and, when configured, "tools": the only tools the agent may call.
//   - The agent then reads objects, events, logs and metrics of those namespaces only, with
//     credentials that cannot read others, and says so: a message of its answer carries
//     metadata[ScopeExtension] = {"enforced": {"namespaces": [ns]}}.
//
// An agent that does not declare it is never sent a tenant's firing, and an answer that does not
// attest it is discarded. The incident then opens without an analysis (AnalysisUnavailable,
// reason AnalysisNotConfined).
const ScopeExtension = "https://krateo.io/a2a/extensions/namespace-scope/v1"

// ErrNotConfined is the analysis the agent did not confine, or could not be shown to.
var ErrNotConfined = errors.New("the analysis cannot be confined to the namespace")

// Scope is what one analysis may read.
type Scope struct {
	Namespace string
	// Tools, when not empty, are the only tools the agent may call.
	Tools []string
}

func (s Scope) request() map[string]any {
	m := map[string]any{"namespaces": []string{s.Namespace}, "allNamespaces": false, "clusterScoped": false}
	if len(s.Tools) > 0 {
		m["tools"] = s.Tools
	}
	return m
}

// attests says a message of the answer carries the agent's attestation for exactly s's namespace.
// An attestation for any other namespaces is an error: the answer is not accepted.
func (s Scope) attests(places ...map[string]any) (bool, error) {
	ok := false
	for _, p := range places {
		meta, _ := p["metadata"].(map[string]any)
		ext, _ := meta[ScopeExtension].(map[string]any)
		enforced, _ := ext["enforced"].(map[string]any)
		if enforced == nil {
			continue
		}
		list, _ := enforced["namespaces"].([]any)
		if len(list) != 1 || list[0] != s.Namespace {
			return false, fmt.Errorf("%w: the agent enforced %v, not namespace %s", ErrNotConfined, list, s.Namespace)
		}
		ok = true
	}
	return ok, nil
}

// ConfinedPrompt is the prompt of a tenant's analysis: ns's confinement stated in words, then the
// prompt. It states the rule to the model too, but the rule is enforced elsewhere (see
// ScopeExtension and report.Confine); the words are not what keeps another namespace out.
func ConfinedPrompt(prompt, ns string) string {
	return "SCOPE: this incident belongs to a tenant. You may read namespace " + ns + " and nothing else: no other " +
		"namespace, no cluster-scoped object, no platform component. Name only objects of " + ns + " in your answer, " +
		"and write scripts that touch only " + ns + ".\n\n" + prompt
}

// AnalyzeScoped is Analyze for a tenant's incident: the request is confined to scope (see
// ScopeExtension), and an answer that does not attest it fails with ErrNotConfined.
func (a *A2A) AnalyzeScoped(ctx context.Context, prompt, contextID string, scope Scope) (string, []report.ToolResult, error) {
	return a.stream(ctx, prompt, contextID, &scope)
}

const (
	cardTTL         = 5 * time.Minute
	cardMissingTTL  = time.Minute
	cardPath        = "/.well-known/agent-card.json"
	cardReadTimeout = 15 * time.Second
)

// Confines says the agent declares ScopeExtension in its agent card. The answer is kept for five
// minutes, one minute when it is no, and a card that cannot be read is no.
func (a *A2A) Confines(ctx context.Context) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ttl := cardTTL
	if !a.card {
		ttl = cardMissingTTL
	}
	if !a.cardAt.IsZero() && time.Since(a.cardAt) < ttl {
		return a.card
	}
	a.card, a.cardAt = a.readCard(ctx), time.Now()
	return a.card
}

func (a *A2A) readCard(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, cardReadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.URL, "/")+cardPath, nil)
	if err != nil {
		return false
	}
	if a.JWT != nil {
		if jwt := a.JWT(ctx); jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
	}
	resp, err := a2aHTTP().Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if httpx.Check(resp) != nil {
		return false
	}
	var card struct {
		Capabilities struct {
			Extensions []struct {
				URI string `json:"uri"`
			} `json:"extensions"`
		} `json:"capabilities"`
	}
	if json.NewDecoder(resp.Body).Decode(&card) != nil {
		return false
	}
	return slices.ContainsFunc(card.Capabilities.Extensions, func(e struct {
		URI string `json:"uri"`
	}) bool {
		return e.URI == ScopeExtension
	})
}
