package report

// The lockstep between docs/rca-answer.schema.json and the sanitizers in report.go and policy.go.
// The schema is the contract a downstream router validates RCA answers against; these tests fail
// when either side changes without the other:
//
//   - TestSanitizedOutputValidates: what Parse keeps, on every golden input and on targeted ones,
//     validates against the schema.
//   - TestSchemaAndSanitizerAgreeOnEveryEnumAndLimit: for each enum, cap and length in the schema,
//     a value just inside it is kept as given and valid, and one just outside it is changed or
//     dropped by the sanitizer and invalid.
//   - TestSchemaPropertiesAreTheFieldsTheSanitizerReads: the property set of every object equals
//     the field list the sanitizer reads, taken from the source by go/ast.
//   - TestTheConsumersClassificationMatchesTheSanitizer: the classification ALGORITHM a consumer runs
//     (see the schema's description) gives, for every violation of every boundary case and of every
//     golden input's chosen block, the class of what the sanitizer did to that value.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/krateo-platformops/alert-provider/internal/golden"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

const (
	schemaPath = "../../docs/rca-answer.schema.json"
	schemaID   = "https://raw.githubusercontent.com/krateo-platformops/alert-provider/main/docs/rca-answer.schema.json"
)

// jsonValue is v as the validator reads JSON: marshalled and decoded again.
func jsonValue(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// compileSchema compiles the schema, or the subschema at the JSON pointer fragment.
func compileSchema(t *testing.T, fragment string) *jsonschema.Schema {
	t.Helper()
	f, err := os.Open(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource(schemaID, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(schemaID + fragment)
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

func schemaDoc(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// at walks a decoded schema by keys.
func at(t *testing.T, v any, path ...string) map[string]any {
	t.Helper()
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("schema: %v is not an object at %q", path, k)
		}
		if v, ok = m[k]; !ok {
			t.Fatalf("schema: no %q in %v", k, path)
		}
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("schema: %v is not an object", path)
	}
	return m
}

// answerText is the agent's answer text for one structured block.
func answerText(t *testing.T, answer map[string]any) string {
	t.Helper()
	b, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	return "## Analysis\nprose\n\n```json\n" + string(b) + "\n```"
}

// forSchema is what Parse kept, as the schema sees an answer: the policy's "evidence" key is the
// writer's, not the agent's, and the parser stores a script stripped with one trailing newline,
// which is not part of the script the agent wrote.
func forSchema(v2 map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range v2 {
		if k != "evidence" {
			out[k] = v
		}
	}
	if fix, ok := out["howToFix"].(map[string]any); ok {
		cp := map[string]any{}
		for k, v := range fix {
			if sc, ok := v.(string); ok && k != howToFixAction {
				v = strings.TrimSuffix(sc, "\n")
			}
			cp[k] = v
		}
		out["howToFix"] = cp
	}
	return out
}

func TestSanitizedOutputValidates(t *testing.T) {
	sch := compileSchema(t, "")
	retrieval := compileSchema(t, "#/properties/retrieval/items")
	check := func(name, text string, ledger []ToolResult) {
		t.Helper()
		_, v2 := Parse(text, ledger)
		if err := sch.Validate(jsonValue(t, forSchema(v2))); err != nil {
			t.Errorf("%s: kept fields do not validate: %v\ntext %q", name, err, text)
		}
		ev, _ := v2["evidence"].(map[string]any)
		entries, _ := ev["retrieval"].([]map[string]any)
		for i, e := range entries {
			if err := retrieval.Validate(jsonValue(t, e)); err != nil {
				t.Errorf("%s: evidence.retrieval[%d] does not validate: %v", name, i, err)
			}
		}
	}
	for i, c := range golden.Load(t, "testdata/parse.json.gz") {
		text, _ := c["text"].(string)
		var ledger []ToolResult
		if l, ok := c["ledger"].([]any); ok {
			for _, e := range l {
				m := e.(map[string]any)
				name, _ := m["name"].(string)
				payload, _ := m["payload"].(string)
				failed, _ := m["failed"].(bool)
				ledger = append(ledger, ToolResult{Name: name, Payload: payload, Failed: failed})
			}
		}
		check(fmt.Sprintf("golden %d", i), text, ledger)
	}
	// Targeted: a complete answer, and one under a denied read (the policy caps confidence and
	// writes evidence.retrieval).
	full := fullAnswer()
	check("full", answerText(t, full), nil)
	check("full, denied read", answerText(t, full), []ToolResult{{Name: "k8s_get", Payload: `Forbidden: User "system:serviceaccount:krateo-system:krateo-alert-provider" cannot list pods`, Failed: true}})
	declared := fullAnswer()
	declared["retrieval"] = []any{
		map[string]any{"source": "k8s", "scope": "pods in shop", "outcome": "denied", "detail": "Forbidden: cannot list pods"},
		map[string]any{"source": "logs", "scope": "otel logs", "outcome": "empty"},
	}
	check("declared retrieval", answerText(t, declared), nil)
}

// fullAnswer is an answer that uses every field of the schema and that Parse keeps as given.
func fullAnswer() map[string]any {
	return map[string]any{
		"analyzedResources": []any{map[string]any{"gvr": "apps/v1/deployments", "name": "web", "namespace": "shop", "whatWasRead": "spec and status"}},
		"sources": []any{
			map[string]any{"type": "object", "ref": "apps/v1/deployments/shop/web", "excerpt": "OOMKilled"},
			map[string]any{"type": "events", "ref": "events for pod web", "excerpt": "BackOff"},
		},
		"missingContext": []any{"no metrics"},
		"assumptions":    []any{"the limit is the cause"},
		"reasoningTrace": []any{
			map[string]any{"step": 1, "statement": "the pod was OOMKilled", "evidenceRefs": []any{0, 1}},
			map[string]any{"step": 2, "statement": "the limit is 128Mi", "evidenceRefs": []any{0}},
		},
		"rootCause": map[string]any{
			"statement": "web is OOMKilled at its 128Mi limit.", "confidence": "0.85", "category": "capacity", "owner": "customer",
			"ownerEvidence": []any{map[string]any{"kind": "config", "ref": "apps/Deployment/shop/web", "note": "the limit is the customer's value"}},
		},
		"howToFix": map[string]any{
			"precondition": "#!/usr/bin/env bash\nexit 1",
			"apply":        "#!/usr/bin/env bash\nkubectl set resources deployments.apps web -n shop --limits=memory=512Mi",
			"verify":       "#!/usr/bin/env bash\nexit 0",
			"rollback":     "#!/usr/bin/env bash\nkubectl set resources deployments.apps web -n shop --limits=memory=128Mi",
			"applyAction": map[string]any{"verb": "patch", "apiVersion": "apps/v1", "resource": "deployments", "namespace": "shop", "name": "web",
				"payload": map[string]any{"spec": map[string]any{"replicas": 2}}},
		},
	}
}

// deep copies an answer through JSON, so a case's mutation leaves the base alone.
func deep(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func rep(s string, n int) string { return strings.Repeat(s, n) }

func many(n int, item func(i int) any) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = item(i)
	}
	return out
}

// sameJSON says a and b are the same JSON value.
func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// diffCase changes the full answer and says whether the sanitizer keeps what the case changed, as
// given (keep), which the schema must agree with: valid exactly when kept as given.
type diffCase struct {
	name string
	key  string // the top-level key the case changes: the part of the answer compared
	mut  func(a map[string]any)
	keep bool
	// same says the kept value is the given one; default: the same JSON.
	same func(given, kept any) bool
}

func (c diffCase) run(t *testing.T, sch *jsonschema.Schema) {
	t.Helper()
	a := deep(t, fullAnswer())
	c.mut(a)
	_, v2 := Parse(answerText(t, a), nil)
	kept := forSchema(v2)[c.key]
	same := c.same
	if same == nil {
		same = sameJSON
	}
	sanitizerKeeps := kept != nil && same(jsonRound(t, a[c.key]), jsonRound(t, kept))
	if sanitizerKeeps != c.keep {
		t.Errorf("sanitizer keeps %s as given: %v, want %v\n given %v\n kept  %v", c.key, sanitizerKeeps, c.keep, a[c.key], kept)
	}
	err := sch.Validate(jsonValue(t, a))
	if (err == nil) != c.keep {
		t.Errorf("schema validates the answer: %v, want %v (err %v)", err == nil, c.keep, err)
	}
}

func jsonRound(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// sameConfidence is the given confidence and the kept decimal string being the same number.
func sameConfidence(given, kept any) bool {
	gr, ok := given.(map[string]any)
	kr, ok2 := kept.(map[string]any)
	if !ok || !ok2 {
		return false
	}
	var g float64
	switch x := gr["confidence"].(type) {
	case float64:
		g = x
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil {
			return false
		}
		g = f
	default:
		return false
	}
	ks, _ := kr["confidence"].(string)
	k, err := strconv.ParseFloat(ks, 64)
	return err == nil && k == g
}

// withRC changes the full answer's rootCause.
func withRC(mut func(rc map[string]any)) func(a map[string]any) {
	return func(a map[string]any) { mut(a["rootCause"].(map[string]any)) }
}

func howToFixOf(mut func(h map[string]any)) func(a map[string]any) {
	return func(a map[string]any) { mut(a["howToFix"].(map[string]any)) }
}

func actionOf(mut func(x map[string]any)) func(a map[string]any) {
	return howToFixOf(func(h map[string]any) { mut(h["applyAction"].(map[string]any)) })
}

func TestSchemaAndSanitizerAgreeOnEveryEnumAndLimit(t *testing.T) {
	sch := compileSchema(t, "")
	ev := func(n int, note string) []any {
		return many(n, func(i int) any {
			return map[string]any{"kind": "log", "ref": fmt.Sprintf("v1/Pod/shop/p%d", i), "note": note}
		})
	}
	cases := []diffCase{
		{name: "the full answer", key: "rootCause", mut: func(map[string]any) {}, keep: true},

		// rootCause: enums
		{name: "category in the enum", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["category"] = "network" })},
		{name: "category outside the enum becomes other", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["category"] = "weather" })},
		{name: "category in another case is lowercased", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["category"] = "Config" })},
		{name: "owner in the enum", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["owner"] = "krateo" })},
		{name: "owner outside the enum becomes unknown", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["owner"] = "martian" })},
		// rootCause: confidence
		{name: "confidence 0 as a number", key: "rootCause", keep: true, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = 0 })},
		{name: "confidence 1 as a number", key: "rootCause", keep: true, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = 1 })},
		{name: "confidence 0.5 as a number", key: "rootCause", keep: true, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = 0.5 })},
		{name: "confidence as a decimal string", key: "rootCause", keep: true, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = "0.50" })},
		{name: "confidence .5 as a string", key: "rootCause", keep: true, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = ".5" })},
		{name: "confidence above 1 is clamped", key: "rootCause", keep: false, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = 1.5 })},
		{name: "confidence below 0 is clamped", key: "rootCause", keep: false, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = -0.1 })},
		{name: "confidence string above 1 is clamped", key: "rootCause", keep: false, same: sameConfidence, mut: withRC(func(r map[string]any) { r["confidence"] = "1.5" })},
		{name: "confidence that is no number is dropped", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["confidence"] = "high" })},
		{name: "confidence as a percentage is dropped", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["confidence"] = "85%" })},
		// rootCause: strings
		{name: "statement at 4096", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["statement"] = rep("a", 4096) })},
		{name: "statement over 4096 is cut", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["statement"] = rep("a", 4097) })},
		{name: "statement as a number is coerced", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["statement"] = 12 })},
		// ownerEvidence
		{name: "ownerEvidence at 8 items", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["ownerEvidence"] = ev(8, "n") })},
		{name: "ownerEvidence over 8 items is cut", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["ownerEvidence"] = ev(9, "n") })},
		{name: "ownerEvidence kind component", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["kind"] = "component" })},
		{name: "ownerEvidence kind trace", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["kind"] = "trace" })},
		{name: "ownerEvidence kind outside the enum drops the item", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["kind"] = "bogus" })},
		{name: "ownerEvidence ref at 512", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["ref"] = rep("r", 512) })},
		{name: "ownerEvidence ref at 512 multi-byte characters", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["ref"] = rep("é", 512) })},
		{name: "ownerEvidence ref over 512 drops the item", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["ref"] = rep("r", 513) })},
		{name: "ownerEvidence ref empty drops the item", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["ref"] = "" })},
		{name: "ownerEvidence note at 300", key: "rootCause", keep: true, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["note"] = rep("n", 300) })},
		{name: "ownerEvidence note over 300 is cut", key: "rootCause", keep: false, mut: withRC(func(r map[string]any) { r["ownerEvidence"].([]any)[0].(map[string]any)["note"] = rep("n", 301) })},

		// sources
		{name: "source type logs", key: "sources", keep: true, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["type"] = "logs" }},
		{name: "source type metrics", key: "sources", keep: true, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["type"] = "metrics" }},
		{name: "source type outside the enum becomes object", key: "sources", keep: false, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["type"] = "pods" }},
		{name: "source type in another case becomes object", key: "sources", keep: false, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["type"] = "Logs" }},
		{name: "64 sources", key: "sources", keep: true, mut: func(a map[string]any) {
			a["sources"] = many(64, func(i int) any { return map[string]any{"type": "logs", "ref": fmt.Sprint("r", i)} })
			a["reasoningTrace"] = []any{}
		}},
		{name: "65 sources", key: "sources", keep: false, mut: func(a map[string]any) {
			a["sources"] = many(65, func(i int) any { return map[string]any{"type": "logs", "ref": fmt.Sprint("r", i)} })
			a["reasoningTrace"] = []any{}
		}},
		{name: "source ref at 4096", key: "sources", keep: true, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["ref"] = rep("r", 4096) }},
		{name: "source ref over 4096 is cut", key: "sources", keep: false, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["ref"] = rep("r", 4097) }},
		{name: "source excerpt over 4096 is cut", key: "sources", keep: false, mut: func(a map[string]any) { a["sources"].([]any)[0].(map[string]any)["excerpt"] = rep("e", 4097) }},

		// lists
		{name: "64 analyzedResources", key: "analyzedResources", keep: true, mut: func(a map[string]any) {
			a["analyzedResources"] = many(64, func(i int) any { return map[string]any{"name": fmt.Sprint("n", i)} })
		}},
		{name: "65 analyzedResources", key: "analyzedResources", keep: false, mut: func(a map[string]any) {
			a["analyzedResources"] = many(65, func(i int) any { return map[string]any{"name": fmt.Sprint("n", i)} })
		}},
		{name: "analyzedResources gvr over 4096 is cut", key: "analyzedResources", keep: false, mut: func(a map[string]any) {
			a["analyzedResources"].([]any)[0].(map[string]any)["gvr"] = rep("g", 4097)
		}},
		{name: "64 missingContext", key: "missingContext", keep: true, mut: func(a map[string]any) { a["missingContext"] = many(64, func(i int) any { return fmt.Sprint("m", i) }) }},
		{name: "65 missingContext", key: "missingContext", keep: false, mut: func(a map[string]any) { a["missingContext"] = many(65, func(i int) any { return fmt.Sprint("m", i) }) }},
		{name: "an empty missingContext item is dropped", key: "missingContext", keep: false, mut: func(a map[string]any) { a["missingContext"] = []any{"a", ""} }},
		{name: "64 assumptions", key: "assumptions", keep: true, mut: func(a map[string]any) { a["assumptions"] = many(64, func(i int) any { return fmt.Sprint("m", i) }) }},
		{name: "65 assumptions", key: "assumptions", keep: false, mut: func(a map[string]any) { a["assumptions"] = many(65, func(i int) any { return fmt.Sprint("m", i) }) }},
		{name: "a non-string assumption is dropped", key: "assumptions", keep: false, mut: func(a map[string]any) { a["assumptions"] = []any{"a", map[string]any{"x": 1}} }},
		{name: "64 reasoningTrace steps", key: "reasoningTrace", keep: true, mut: func(a map[string]any) {
			a["reasoningTrace"] = many(64, func(i int) any { return map[string]any{"step": i + 1, "statement": "s", "evidenceRefs": []any{0}} })
		}},
		{name: "65 reasoningTrace steps", key: "reasoningTrace", keep: false, mut: func(a map[string]any) {
			a["reasoningTrace"] = many(65, func(i int) any { return map[string]any{"step": i + 1, "statement": "s", "evidenceRefs": []any{0}} })
		}},
		{name: "32 evidenceRefs", key: "reasoningTrace", keep: true, mut: func(a map[string]any) {
			a["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"] = many(32, func(int) any { return 0 })
		}},
		{name: "33 evidenceRefs", key: "reasoningTrace", keep: false, mut: func(a map[string]any) {
			a["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"] = many(33, func(int) any { return 0 })
		}},
		{name: "a negative evidenceRef is dropped", key: "reasoningTrace", keep: false, mut: func(a map[string]any) {
			a["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"] = []any{-1}
		}},
		{name: "a fractional evidenceRef is dropped", key: "reasoningTrace", keep: false, mut: func(a map[string]any) {
			a["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"] = []any{1.5}
		}},
		{name: "a string evidenceRef is dropped", key: "reasoningTrace", keep: false, mut: func(a map[string]any) {
			a["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"] = []any{"0"}
		}},

		// howToFix
		{name: "a script at 16384", key: "howToFix", keep: true, mut: howToFixOf(func(h map[string]any) { h["apply"] = rep("a", 16384) })},
		{name: "a script over 16384 drops howToFix", key: "howToFix", keep: false, mut: howToFixOf(func(h map[string]any) { h["apply"] = rep("a", 16385) })},
		{name: "an empty script drops howToFix", key: "howToFix", keep: false, mut: howToFixOf(func(h map[string]any) { h["verify"] = "" })},
		{name: "a missing precondition drops howToFix", key: "howToFix", keep: false, mut: howToFixOf(func(h map[string]any) { delete(h, "precondition") })},
		{name: "no rollback is fine", key: "howToFix", keep: true, mut: howToFixOf(func(h map[string]any) { delete(h, "rollback") })},
		{name: "a rollback over 16384 is left out", key: "howToFix", keep: false, mut: howToFixOf(func(h map[string]any) { h["rollback"] = rep("a", 16385) })},
		{name: "no applyAction is fine", key: "howToFix", keep: true, mut: howToFixOf(func(h map[string]any) { delete(h, "applyAction") })},

		// applyAction
		{name: "verb create", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) {
			x["verb"] = "create"
			x["payload"] = map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "shop"}}
		})},
		{name: "verb delete", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["verb"] = "delete"; delete(x, "payload") })},
		{name: "verb outside the enum leaves applyAction out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["verb"] = "put" })},
		{name: "verb in another case leaves applyAction out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["verb"] = "Patch" })},
		{name: "a delete with a payload is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["verb"] = "delete" })},
		{name: "a delete of namespaces is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) {
			x["verb"] = "delete"
			x["resource"] = "namespaces"
			delete(x, "payload")
		})},
		{name: "a delete of nodes is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) {
			x["verb"] = "delete"
			x["resource"] = "nodes"
			delete(x, "namespace")
			delete(x, "payload")
		})},
		{name: "a delete of customresourcedefinitions is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) {
			x["verb"] = "delete"
			x["resource"] = "customresourcedefinitions"
			delete(x, "payload")
		})},
		{name: "a patch without a payload is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { delete(x, "payload") })},
		{name: "a patch with an empty payload is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["payload"] = map[string]any{} })},
		// the conditional's boundaries: a delete takes at most an empty payload, anything else at least one key
		{name: "a delete with an empty payload is kept, without it", key: "howToFix", keep: true, same: sameWithoutEmptyPayload,
			mut: actionOf(func(x map[string]any) { x["verb"] = "delete"; x["payload"] = map[string]any{} })},
		{name: "a delete with a one-key payload is left out", key: "howToFix", keep: false,
			mut: actionOf(func(x map[string]any) { x["verb"] = "delete"; x["payload"] = map[string]any{"a": 1} })},
		{name: "a patch with a one-key payload", key: "howToFix", keep: true,
			mut: actionOf(func(x map[string]any) { x["payload"] = map[string]any{"a": 1} })},
		{name: "a create with an empty payload is left out", key: "howToFix", keep: false,
			mut: actionOf(func(x map[string]any) { x["verb"] = "create"; x["payload"] = map[string]any{} })},
		{name: "a patch whose payload is a list is left out", key: "howToFix", keep: false,
			mut: actionOf(func(x map[string]any) { x["payload"] = []any{"a"} })},
		{name: "a delete whose payload is a string is left out", key: "howToFix", keep: false,
			mut: actionOf(func(x map[string]any) { x["verb"] = "delete"; x["payload"] = "x" })},
		{name: "a dashed composition apiVersion", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["apiVersion"] = "composition.krateo.io/v1-12-36" })},
		{name: "apiVersion v1", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["apiVersion"] = "v1" })},
		{name: "apiVersion at 128", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["apiVersion"] = rep("a", 125) + "/v1" })},
		{name: "apiVersion over 128 is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["apiVersion"] = rep("a", 126) + "/v1" })},
		{name: "apiVersion off the pattern is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["apiVersion"] = "apps/V1" })},
		{name: "resource at 63", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["resource"] = rep("a", 63) })},
		{name: "resource over 63 is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["resource"] = rep("a", 64) })},
		{name: "resource off the pattern is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["resource"] = "Deployments" })},
		{name: "name at 253", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["name"] = rep("a", 253) })},
		{name: "name over 253 is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["name"] = rep("a", 254) })},
		{name: "name off the pattern is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["name"] = "Web" })},
		{name: "namespace at 63", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { x["namespace"] = rep("a", 63) })},
		{name: "namespace over 63 is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["namespace"] = rep("a", 64) })},
		{name: "namespace off the pattern is left out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { x["namespace"] = "Shop" })},
		{name: "a cluster-scoped target has no namespace", key: "howToFix", keep: true, mut: actionOf(func(x map[string]any) { delete(x, "namespace") })},
		{name: "a missing name leaves applyAction out", key: "howToFix", keep: false, mut: actionOf(func(x map[string]any) { delete(x, "name") })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { c.run(t, sch) })
	}
}

// The retrieval ledger is not stored as given, so its enums are checked on declaredRetrieval.
func TestSchemaAndSanitizerAgreeOnTheRetrievalEnums(t *testing.T) {
	sch := compileSchema(t, "#/properties/retrieval/items")
	for _, c := range []struct {
		name  string
		item  map[string]any
		field string
		keep  bool
	}{
		{"source k8s", map[string]any{"source": "k8s"}, "source", true},
		{"source other", map[string]any{"source": "other"}, "source", true},
		{"source repo", map[string]any{"source": "repo"}, "source", true},
		{"source outside the enum is derived", map[string]any{"source": "kubernetes", "scope": "pods"}, "source", false},
		{"outcome denied", map[string]any{"outcome": "denied"}, "outcome", true},
		{"outcome errored", map[string]any{"outcome": "errored"}, "outcome", true},
		{"outcome empty", map[string]any{"outcome": "empty"}, "outcome", true},
		{"outcome outside the enum is derived", map[string]any{"outcome": "forbidden", "detail": "Forbidden: cannot list pods"}, "outcome", false},
		{"outcome in another case", map[string]any{"outcome": "DENIED"}, "outcome", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := declaredRetrieval([]any{c.item})
			if len(got) != 1 {
				t.Fatalf("declaredRetrieval kept %d entries", len(got))
			}
			kept := got[0].Source
			if c.field == "outcome" {
				kept = got[0].Outcome
			}
			given, _ := c.item[c.field].(string)
			// A case difference is lowercased, not changed: the match is case-insensitive.
			sanitizerKeeps := kept == strings.ToLower(given)
			if sanitizerKeeps != c.keep {
				t.Errorf("sanitizer keeps %s %q: %v (kept %q), want %v", c.field, given, sanitizerKeeps, kept, c.keep)
			}
			valid := sch.Validate(jsonValue(t, c.item)) == nil
			wantValid := c.keep && given == strings.ToLower(given)
			if valid != wantValid {
				t.Errorf("schema validates %v: %v, want %v", c.item, valid, wantValid)
			}
		})
	}
	t.Run("64 entries", func(t *testing.T) {
		for n, want := range map[int]int{64: 64, 65: 64} {
			l := many(n, func(i int) any { return map[string]any{"scope": fmt.Sprint("s", i)} })
			if got := len(declaredRetrieval(l)); got != want {
				t.Errorf("%d declared entries: %d kept, want %d", n, got, want)
			}
			a := map[string]any{"retrieval": l}
			if valid := compileSchema(t, "").Validate(jsonValue(t, a)) == nil; valid != (n <= 64) {
				t.Errorf("%d retrieval items: schema valid %v", n, valid)
			}
		}
	})
}

// What the schema is deliberately silent about, or says in another shape: the sanitizer changes
// the value, and the schema still validates it (or the reverse). Each is stated in the schema's
// descriptions; this pins the behavior so the description stays true.
func TestWhatTheSchemaCannotExpress(t *testing.T) {
	sch := compileSchema(t, "")
	parse := func(mut func(a map[string]any)) map[string]any {
		a := deep(t, fullAnswer())
		mut(a)
		if err := sch.Validate(jsonValue(t, a)); err != nil {
			t.Fatalf("the schema should validate this answer: %v", err)
		}
		_, v2 := Parse(answerText(t, a), nil)
		return v2
	}
	t.Run("an evidenceRef past the sources is dropped", func(t *testing.T) {
		v2 := parse(func(a map[string]any) {
			a["reasoningTrace"].([]any)[0].(map[string]any)["evidenceRefs"] = []any{0, 7}
		})
		step := v2["reasoningTrace"].([]map[string]any)[0]
		if !reflect.DeepEqual(step["evidenceRefs"], []int{0}) {
			t.Errorf("evidenceRefs %v", step["evidenceRefs"])
		}
	})
	t.Run("steps are renumbered", func(t *testing.T) {
		v2 := parse(func(a map[string]any) { a["reasoningTrace"].([]any)[0].(map[string]any)["step"] = 9 })
		if step := v2["reasoningTrace"].([]map[string]any)[0]["step"]; step != 1 {
			t.Errorf("step %v", step)
		}
	})
	t.Run("a script as a list of lines is joined", func(t *testing.T) {
		v2 := parse(func(a map[string]any) {
			a["howToFix"].(map[string]any)["apply"] = []any{"#!/usr/bin/env bash", "exit 0"}
		})
		if got := v2["howToFix"].(map[string]any)["apply"]; got != "#!/usr/bin/env bash\nexit 0\n" {
			t.Errorf("apply %q", got)
		}
	})
	t.Run("a missing source type is written as object", func(t *testing.T) {
		v2 := parse(func(a map[string]any) { delete(a["sources"].([]any)[0].(map[string]any), "type") })
		if got := v2["sources"].([]map[string]any)[0]["type"]; got != "object" {
			t.Errorf("type %v", got)
		}
	})
	t.Run("an empty payload on a delete is left out", func(t *testing.T) {
		v2 := parse(func(a map[string]any) {
			x := a["howToFix"].(map[string]any)["applyAction"].(map[string]any)
			x["verb"] = "delete"
			x["payload"] = map[string]any{}
		})
		if _, ok := v2["howToFix"].(map[string]any)["applyAction"].(map[string]any)["payload"]; ok {
			t.Error("payload kept")
		}
	})
	t.Run("an empty namespace is left out", func(t *testing.T) {
		v2 := parse(func(a map[string]any) {
			a["howToFix"].(map[string]any)["applyAction"].(map[string]any)["namespace"] = ""
		})
		if _, ok := v2["howToFix"].(map[string]any)["applyAction"].(map[string]any)["namespace"]; ok {
			t.Error("namespace kept")
		}
	})
	t.Run("a create whose payload does not match the target is left out", func(t *testing.T) {
		v2 := parse(func(a map[string]any) {
			x := a["howToFix"].(map[string]any)["applyAction"].(map[string]any)
			x["verb"] = "create"
			x["payload"] = map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "other"}}
		})
		if _, ok := v2["howToFix"].(map[string]any)["applyAction"]; ok {
			t.Error("applyAction kept")
		}
	})
	t.Run("a payload over 16384 characters is left out", func(t *testing.T) {
		v2 := parse(func(a map[string]any) {
			a["howToFix"].(map[string]any)["applyAction"].(map[string]any)["payload"] = map[string]any{"data": rep("x", 16400)}
		})
		if _, ok := v2["howToFix"].(map[string]any)["applyAction"]; ok {
			t.Error("applyAction kept")
		}
	})
	t.Run("a script that does not parse as bash drops howToFix after the writer's check, not here", func(t *testing.T) {
		// The script checks live in the writer; the parser keeps it. The schema says so.
		v2 := parse(func(a map[string]any) { a["howToFix"].(map[string]any)["apply"] = "if then fi (" })
		if v2["howToFix"] == nil {
			t.Error("howToFix dropped by the parser")
		}
	})
}

// A non-finite confidence, as a number or a string in any case, is dropped like any unusable
// value, so the schema's [0,1] holds for what the sanitizer keeps.
func TestANonFiniteConfidenceIsDroppedAndTheRestValidates(t *testing.T) {
	for _, c := range []string{"nan", "NaN", "NAN", " nan ", "inf", "-inf", "Infinity", "-Infinity", "+inf"} {
		a := deep(t, fullAnswer())
		a["rootCause"].(map[string]any)["confidence"] = c
		_, v2 := Parse(answerText(t, a), nil)
		kept := forSchema(v2)
		if v, ok := kept["rootCause"].(map[string]any)["confidence"]; ok {
			t.Errorf("confidence %q kept as %v", c, v)
		}
		if err := compileSchema(t, "").Validate(jsonValue(t, kept)); err != nil {
			t.Errorf("confidence %q: kept answer does not validate: %v", c, err)
		}
	}
}

func TestTheBlockMustBeFencedAndTheLastQualifyingBlockWins(t *testing.T) {
	stmt := func(s string) string { return `{"rootCause": {"statement": "` + s + `"}}` }
	for _, c := range []struct {
		name, text, want string
	}{
		{"json fence", "p\n```json\n" + stmt("a") + "\n```", "a"},
		{"bare fence", "p\n```\n" + stmt("a") + "\n```", "a"},
		{"bare JSON in the prose", "p\n" + stmt("a"), ""},
		{"another language", "p\n```yaml\n" + stmt("a") + "\n```", ""},
		{"the last block wins", "```json\n" + stmt("a") + "\n```\nmid\n```json\n" + stmt("b") + "\n```", "b"},
		{"the last block that names a key wins", "```json\n" + stmt("a") + "\n```\n```json\n{\"x\": 1}\n```", "a"},
		{"a block that sanitizes to nothing is skipped", "```json\n" + stmt("a") + "\n```\n```json\n{\"rootCause\": 1}\n```", "a"},
		{"no key is mandatory", "```json\n{\"missingContext\": [\"x\"]}\n```", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, v2 := Parse(c.text, nil)
			rc, _ := v2["rootCause"].(map[string]any)
			got, _ := rc["statement"].(string)
			if got != c.want {
				t.Errorf("rootCause.statement %q, want %q (fields %v)", got, c.want, v2)
			}
		})
	}
}

func TestTheSchemaDescriptionStatesTheExtractionRules(t *testing.T) {
	doc := schemaDoc(t)
	d, _ := doc["description"].(string)
	for _, want := range []string{"```json", "bare ``` fence", "bare JSON", "not parsed", "LAST", "No key is mandatory", "DEGRADED, NOT REJECTED"} {
		if !strings.Contains(d, want) {
			t.Errorf("the schema description does not say %q", want)
		}
	}
	if doc["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema %v", doc["$schema"])
	}
	if _, ok := doc["required"]; ok {
		t.Error("the top level has required keys: no key is mandatory")
	}
}

// Every property says what the parser does with an invalid value.
func TestEveryPropertyHasADescription(t *testing.T) {
	var walk func(path string, v any)
	walk = func(path string, v any) {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		if props, ok := m["properties"].(map[string]any); ok {
			for k, p := range props {
				pm, _ := p.(map[string]any)
				if d, _ := pm["description"].(string); len(d) < 10 {
					t.Errorf("%s.%s has no description", path, k)
				}
				walk(path+"."+k, p)
			}
		}
		if it, ok := m["items"]; ok {
			walk(path+"[]", it)
		}
		for _, k := range []string{"allOf", "anyOf", "oneOf"} {
			if l, ok := m[k].([]any); ok {
				for _, x := range l {
					walk(path, x)
				}
			}
		}
	}
	walk("", schemaDoc(t))
}

// --- Structure: the schema's property sets are the sanitizer's field lists ---

func strs(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if str, ok := e.(string); ok { // a null in an enum is not a string
				out = append(out, str)
			}
		}
	case []string:
		out = append(out, x...)
	}
	sort.Strings(out)
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func union(sets ...[]string) []string {
	m := map[string]bool{}
	for _, s := range sets {
		for _, k := range s {
			m[k] = true
		}
	}
	return sortedSet(m)
}

// reads are the field names a function of the package reads: string-literal keys indexed on one of
// the given variables ("" is an index on a type assertion), and the literal field arguments of its
// obj and objList calls, and the first literal of a composite literal (a table row).
type reads struct{ index, calls, rows map[string]bool }

func readsOf(t *testing.T, fn string, bases ...string) reads {
	t.Helper()
	fset := token.NewFileSet()
	r := reads{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	found := false
	for _, file := range []string{"report.go", "policy.go"} {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Name.Name != fn || fd.Recv != nil {
				continue
			}
			found = true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.IndexExpr:
					lit, ok := x.Index.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						return true
					}
					name := ""
					switch b := x.X.(type) {
					case *ast.Ident:
						name = b.Name
					case *ast.TypeAssertExpr:
					default:
						return true
					}
					for _, want := range bases {
						if want == name {
							r.index[unquote(t, lit)] = true
						}
					}
				case *ast.CallExpr:
					id, ok := x.Fun.(*ast.Ident)
					if !ok || (id.Name != "obj" && id.Name != "objList") {
						return true
					}
					for _, a := range x.Args[1:] {
						if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							r.calls[unquote(t, lit)] = true
						}
					}
				case *ast.CompositeLit:
					if len(x.Elts) > 0 {
						if lit, ok := x.Elts[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							r.rows[unquote(t, lit)] = true
						}
					}
				}
				return true
			})
		}
	}
	if !found {
		t.Fatalf("func %s not found in report.go or policy.go: update this test with the rename", fn)
	}
	return r
}

func unquote(t *testing.T, lit *ast.BasicLit) string {
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// propsOf are the property names of the schema object at path.
func propsOf(t *testing.T, doc map[string]any, path ...string) []string {
	t.Helper()
	return keysOf(at(t, doc, append(path, "properties")...))
}

func TestSchemaPropertiesAreTheFieldsTheSanitizerReads(t *testing.T) {
	doc := schemaDoc(t)
	// ParseFix reads the block's fields itself (retrieval) and through blockFields (all the others).
	pf, bf := readsOf(t, "ParseFix", "data"), readsOf(t, "blockFields", "data")
	// ignoredByTheParser are the schema properties the sanitizer does not read: the prompt asks
	// for them and the parser recomputes them.
	ignored := []string{"step"}
	cases := []struct {
		name   string
		schema []string
		reads  []string
	}{
		{"top level", propsOf(t, doc), union(sortedSet(pf.index), sortedSet(bf.index))},
		{"analyzedResources[]", propsOf(t, doc, "properties", "analyzedResources", "items"), union(sortedSet(pf.calls), sortedSet(bf.calls))},
		{"sources[]", propsOf(t, doc, "properties", "sources", "items"),
			union(sortedSet(readsOf(t, "sources", "").index), sortedSet(readsOf(t, "sources").calls))},
		{"retrieval[]", propsOf(t, doc, "properties", "retrieval", "items"),
			union(sortedSet(readsOf(t, "declaredRetrieval", "m").index), sortedSet(readsOf(t, "declaredRetrieval").calls))},
		{"reasoningTrace[]", withoutAny(propsOf(t, doc, "properties", "reasoningTrace", "items"), ignored),
			sortedSet(readsOf(t, "trace", "m").index)},
		{"rootCause", propsOf(t, doc, "properties", "rootCause"),
			union(sortedSet(readsOf(t, "rootCause", "m").index), sortedSet(readsOf(t, "rootCause").calls))},
		{"rootCause.ownerEvidence[]", propsOf(t, doc, "properties", "rootCause", "properties", "ownerEvidence", "items"),
			sortedSet(readsOf(t, "ownerEvidence", "m").index)},
		{"howToFix", propsOf(t, doc, "properties", "howToFix"),
			union(sortedSet(readsOf(t, "howToFix", "m").index), howToFixScripts, []string{howToFixRollback, howToFixAction})},
		{"howToFix.applyAction", propsOf(t, doc, "properties", "howToFix", "properties", "applyAction"),
			union(sortedSet(readsOf(t, "applyAction", "m").index), sortedSet(readsOf(t, "applyAction").rows))},
	}
	for _, c := range cases {
		if len(c.reads) == 0 {
			t.Errorf("%s: no fields found in the sanitizer: the test's source scan is stale", c.name)
		}
		if !reflect.DeepEqual(c.schema, c.reads) {
			t.Errorf("%s: schema properties %v, sanitizer reads %v", c.name, c.schema, c.reads)
		}
	}
	// The step is the one property the parser ignores: it must still be there, and ignored.
	if got := propsOf(t, doc, "properties", "reasoningTrace", "items"); !reflect.DeepEqual(got, union(ignored, []string{"statement", "evidenceRefs"})) {
		t.Errorf("reasoningTrace[] properties %v", got)
	}
	// The parser's status keys, plus the retrieval ledger, are the top-level keys.
	if want := union(StatusKeys, []string{"retrieval"}); !reflect.DeepEqual(propsOf(t, doc), want) {
		t.Errorf("top level %v, want StatusKeys + retrieval %v", propsOf(t, doc), want)
	}
	// And every required list is the sanitizer's.
	if got := strs(at(t, doc, "properties", "howToFix")["required"]); !reflect.DeepEqual(got, union(howToFixScripts)) {
		t.Errorf("howToFix required %v, want %v", got, howToFixScripts)
	}
	if got := strs(at(t, doc, "properties", "howToFix", "properties", "applyAction")["required"]); !reflect.DeepEqual(got, []string{"apiVersion", "name", "resource", "verb"}) {
		t.Errorf("applyAction required %v", got)
	}
}

func withoutAny(l, drop []string) []string {
	var out []string
	for _, x := range l {
		if !contains(drop, x) {
			out = append(out, x)
		}
	}
	return out
}

// The enums, caps and patterns in the schema are the sanitizer's variables, not copies of them.
func TestSchemaConstantsAreTheSanitizersConstants(t *testing.T) {
	doc := schemaDoc(t)
	enum := func(path ...string) []string { return strs(at(t, doc, path...)["enum"]) }
	sorted := func(l []string) []string { l = append([]string(nil), l...); sort.Strings(l); return l }
	num := func(m map[string]any, k string) int {
		f, ok := m[k].(float64)
		if !ok {
			t.Fatalf("no number %q in %v", k, m)
		}
		return int(f)
	}
	rc := []string{"properties", "rootCause", "properties"}
	hf := []string{"properties", "howToFix", "properties"}
	act := append(append([]string(nil), hf...), "applyAction", "properties")
	eq := func(name string, got, want any) {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: schema %v, sanitizer %v", name, got, want)
		}
	}
	eq("sources[].type", enum("properties", "sources", "items", "properties", "type"), sorted(sourceTypes))
	eq("retrieval[].source", enum("properties", "retrieval", "items", "properties", "source"), sorted(evidenceClasses))
	eq("retrieval[].outcome", enum("properties", "retrieval", "items", "properties", "outcome"), sorted(retrievalOutcomes))
	eq("rootCause.category", enum(append(append([]string(nil), rc...), "category")...), sorted(categories))
	eq("rootCause.owner", enum(append(append([]string(nil), rc...), "owner")...), sorted(owners))
	oe := append(append([]string(nil), rc...), "ownerEvidence")
	eq("ownerEvidence[].kind", enum(append(append([]string(nil), oe...), "items", "properties", "kind")...), sorted(ownerEvidenceKinds))
	eq("applyAction.verb", enum(append(append([]string(nil), act...), "verb")...), sorted(actionVerbs))
	allOf := at(t, doc, act[:len(act)-1]...)["allOf"].([]any)
	never := strs(at(t, allOf[0], "then", "properties", "resource", "not")["enum"])
	eq("never deleted", never, sorted(actionNeverDelete))

	eq("ownerEvidence maxItems", num(at(t, doc, oe...), "maxItems"), ownerEvidenceMax)
	// the string branch of an anyOf: the other branch is the number the parser writes as a string
	stringBranch := func(path ...string) map[string]any {
		return at(t, doc, path...)["anyOf"].([]any)[0].(map[string]any)
	}
	eq("ownerEvidence ref maxLength", num(stringBranch(append(append([]string(nil), oe...), "items", "properties", "ref")...), "maxLength"), ownerEvidenceRefMax)
	eq("ownerEvidence ref minLength", num(stringBranch(append(append([]string(nil), oe...), "items", "properties", "ref")...), "minLength"), 1)
	eq("ownerEvidence note maxLength", num(stringBranch(append(append([]string(nil), oe...), "items", "properties", "note")...), "maxLength"), ownerEvidenceNoteMax)
	scriptStr := at(t, doc, "$defs", "script")["oneOf"].([]any)[0].(map[string]any)
	eq("script maxLength", num(scriptStr, "maxLength"), scriptMaxChars)
	// The patterns are the sanitizer's regexps, character for character.
	pattern := func(path ...string) string { p, _ := at(t, doc, path...)["pattern"].(string); return p }
	eq("apiVersion pattern", pattern(append(append([]string(nil), act...), "apiVersion")...), apiVersionRE.String())
	eq("resource pattern", pattern(append(append([]string(nil), act...), "resource")...), resourceRE.String())
	eq("name pattern", pattern(append(append([]string(nil), act...), "name")...), nameRE.String())
	ns := at(t, doc, append(append([]string(nil), act...), "namespace")...)["anyOf"].([]any)[2].(map[string]any)
	eq("namespace pattern", ns["pattern"], resourceRE.String())
	eq("apiVersion maxLength", num(at(t, doc, append(append([]string(nil), act...), "apiVersion")...), "maxLength"), 128)
	eq("resource maxLength", num(at(t, doc, append(append([]string(nil), act...), "resource")...), "maxLength"), 63)
	eq("name maxLength", num(at(t, doc, append(append([]string(nil), act...), "name")...), "maxLength"), 253)
	eq("namespace maxLength", num(ns, "maxLength"), 63)
}

// The parser behaviors the schema description states beyond field shapes. Golden coverage of
// testdata/parse.json.gz, counted when this was written: an indented fence 1 case, a boolean
// statement 64, a numeric statement 70, several json blocks 38, a fence line with text after its
// language tag none; the 64-item read cut and a ```json title=x line are pinned here.
func TestParserBehaviorsTheSchemaDescriptionStates(t *testing.T) {
	good := `{"rootCause": {"statement": "good"}}`
	statement := func(text string) string {
		_, v2 := Parse(text, nil)
		rc, _ := v2["rootCause"].(map[string]any)
		s, _ := rc["statement"].(string)
		return s
	}
	t.Run("a fence line starts at column 0", func(t *testing.T) {
		if got := statement("p\n  ```json\n" + good + "\n  ```"); got != "" {
			t.Errorf("an indented fence was parsed: %q", got)
		}
		if got := statement("p\n```json\n" + good + "\n```"); got != "good" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("a language tag with extra text is not a fence line and shifts the pairing", func(t *testing.T) {
		if got := statement("p\n```json title=x\n" + good + "\n```"); got != "" {
			t.Errorf("an opener with extra text was parsed: %q", got)
		}
		// The first line is no fence, the second ``` opens "mid" and the next opener closes it:
		// the real block that follows is lost.
		text := "```json title=x\n" + good + "\n```\nmid\n```json\n" + good + "\n```"
		if got := statement(text); got != "" {
			t.Errorf("the block after a shifted pairing was parsed: %q", got)
		}
		if got := statement("p\n```json   \n" + good + "\n```"); got != "good" {
			t.Errorf("trailing spaces after the tag are allowed: %q", got)
		}
	})
	t.Run("a numeric statement counts and a boolean does not", func(t *testing.T) {
		if got := statement("```json\n" + `{"rootCause": {"statement": 42}}` + "\n```"); got != "42" {
			t.Errorf("numeric statement %q", got)
		}
		_, v2 := Parse("```json\n"+`{"rootCause": {"statement": true}, "assumptions": ["a"]}`+"\n```", nil)
		if v2["rootCause"] != nil || v2["assumptions"] == nil {
			t.Errorf("a boolean statement: fields %v", v2)
		}
	})
	t.Run("a list reads 64 items before discarding unusable ones", func(t *testing.T) {
		for _, c := range []struct {
			junk int
			want bool
		}{{63, true}, {64, false}} {
			items := many(c.junk, func(int) any { return "" })
			items = append(items, "late")
			b, _ := json.Marshal(map[string]any{"assumptions": items, "missingContext": []any{"m"}})
			_, v2 := Parse("```json\n"+string(b)+"\n```", nil)
			if got := v2["assumptions"] != nil; got != c.want {
				t.Errorf("%d unusable items then a usable one: kept %v, want %v", c.junk, got, c.want)
			}
		}
		for _, c := range []struct {
			junk int
			want bool
		}{{31, true}, {32, false}} {
			refs := many(c.junk, func(int) any { return -1 })
			refs = append(refs, 0)
			a := map[string]any{
				"sources":        []any{map[string]any{"ref": "r"}},
				"reasoningTrace": []any{map[string]any{"statement": "s", "evidenceRefs": refs}},
			}
			_, v2 := Parse(answerText(t, a), nil)
			got := len(v2["reasoningTrace"].([]map[string]any)[0]["evidenceRefs"].([]int)) == 1
			if got != c.want {
				t.Errorf("%d unusable evidenceRefs then a good one: kept %v, want %v", c.junk, got, c.want)
			}
		}
		// ownerEvidence is the exception: it reads every item, and keeps the first 8 usable.
		items := many(20, func(int) any { return map[string]any{"kind": "bogus", "ref": "x"} })
		items = append(items, many(9, func(i int) any { return map[string]any{"kind": "log", "ref": fmt.Sprint("r", i)} })...)
		a := map[string]any{"rootCause": map[string]any{"statement": "s", "owner": "krateo", "ownerEvidence": items}}
		_, v2 := Parse(answerText(t, a), nil)
		if n := len(v2["rootCause"].(map[string]any)["ownerEvidence"].([]map[string]any)); n != 8 {
			t.Errorf("ownerEvidence kept %d, want the first 8 usable", n)
		}
	})
	t.Run("howToFix is all three scripts or nothing", func(t *testing.T) {
		for _, missing := range howToFixScripts {
			a := deep(t, fullAnswer())
			delete(a["howToFix"].(map[string]any), missing)
			_, v2 := Parse(answerText(t, a), nil)
			if v2["howToFix"] != nil {
				t.Errorf("howToFix kept without %s: rollback and applyAction do not stand alone", missing)
			}
			if err := compileSchema(t, "").Validate(jsonValue(t, a)); err == nil {
				t.Errorf("the schema accepts a howToFix without %s", missing)
			}
		}
	})
	t.Run("the last usable candidate wins, not the last block", func(t *testing.T) {
		text := "```json\n" + good + "\n```\n```json\n{\"rootCause\": true}\n```\n```json\n[1]\n```\n```json\n{\"nokey\": 1}\n```\n```json\nnot json\n```"
		if got := statement(text); got != "good" {
			t.Errorf("got %q", got)
		}
	})
}

// --- x-on-invalid and x-on-wrong-type: what the parser does with a bad value, machine-readable ---
//
// Two keywords, because one marker cannot say both what happens to a value of the right type that
// breaks the node's limit (x-on-invalid) and what happens to a value of the wrong type
// (x-on-wrong-type). The tests below hold both to the sanitizer, on every subschema.

// constraintKeys are the keywords that make a node something a sanitizer can reject or alter. A
// type is not one: a wrong type is x-on-wrong-type's business.
var constraintKeys = []string{"enum", "const", "maxLength", "minLength", "maxItems", "minItems", "minimum", "maximum",
	"exclusiveMinimum", "exclusiveMaximum", "multipleOf", "uniqueItems", "minProperties", "maxProperties", "pattern", "required"}

var markerClasses = []string{"drop", "coerce", "fallback", "drop-parent"}

// subschema is one subschema of the schema, by its path ("rootCause.owner", "sources[].type",
// "howToFix.applyAction.allOf[0].then.payload") and the JSON pointer of it.
type subschema struct {
	path, pointer string
	node          map[string]any
	// kind: "slot" (a property, list item or additionalProperties value: where a value sits), "if",
	// "then", "else", "branch" (an allOf, anyOf, oneOf or not subschema) or "def" ($defs).
	kind string
	// primary: a slot reached through properties and items alone, never through a combinator or a
	// conditional: the one declaration of that value, where the parser's reading of it is stated.
	primary bool
	// inIf: at or under an "if", a predicate that constrains nothing. inDefs: at or under $defs,
	// which the slots that $ref them carry the markers for.
	inIf, inDefs bool
	// comb: for a branch, the combinator it is under ("allOf", "anyOf", "oneOf", "not").
	comb string
}

// ownMarker says the node is a branch of an anyOf or oneOf, outside any predicate: the one place a
// marker sits on a node that is no slot, so that the consumer's algorithm can give a branch its own
// class, which takes precedence over the slot's. It carries x-on-invalid and nothing else, and
// the subschemas below it (an allOf of the branch) may carry one too.
func (s subschema) ownMarker() bool { return !s.inIf && s.kind == "branch" && s.comb != "not" }

func (s subschema) isSlot() bool { return s.kind == "slot" }

// holdsConstraint says a marker belongs on the node: a slot, or the then or else of a conditional
// (whose constraint, such as a required payload, is no slot's own).
func (s subschema) holdsConstraint() bool {
	return s.kind == "slot" || s.kind == "then" || s.kind == "else"
}

func joinPath(path, seg string) string {
	if path == "" {
		return strings.TrimPrefix(seg, ".")
	}
	return path + seg
}

// subschemas is EVERY subschema of the document, root excluded, sorted by path: properties,
// patternProperties, items, prefixItems, additionalProperties, if/then/else, allOf, anyOf, oneOf,
// not and $defs. A $ref is not walked into: its target is a $defs entry, walked as one.
func subschemas(root map[string]any) []subschema {
	var out []subschema
	var walk func(s subschema)
	walk = func(s subschema) {
		if s.pointer != "#" {
			out = append(out, s)
		}
		comb := ""
		sub := func(seg, ptr string, v any, kind string, primary bool) {
			m, ok := v.(map[string]any)
			if !ok {
				return
			}
			c := ""
			if kind == "branch" {
				c = comb
			}
			walk(subschema{path: joinPath(s.path, seg), pointer: s.pointer + "/" + ptr, node: m, kind: kind,
				primary: primary, inIf: s.inIf || kind == "if", inDefs: s.inDefs || kind == "def", comb: c})
		}
		for _, k := range keysOf(m2(s.node["properties"])) {
			sub("."+k, "properties/"+k, s.node["properties"].(map[string]any)[k], "slot", s.primary)
		}
		for _, k := range keysOf(m2(s.node["patternProperties"])) {
			sub(".<"+k+">", "patternProperties/"+k, s.node["patternProperties"].(map[string]any)[k], "slot", false)
		}
		sub("[]", "items", s.node["items"], "slot", s.primary)
		if l, ok := s.node["prefixItems"].([]any); ok {
			for i, x := range l {
				sub(fmt.Sprintf("[%d]", i), fmt.Sprintf("prefixItems/%d", i), x, "slot", s.primary)
			}
		}
		sub(".<additionalProperties>", "additionalProperties", s.node["additionalProperties"], "slot", s.primary)
		for _, k := range []string{"if", "then", "else"} {
			sub("."+k, k, s.node[k], k, false)
		}
		for _, k := range []string{"allOf", "anyOf", "oneOf"} {
			if l, ok := s.node[k].([]any); ok {
				comb = k
				for i, x := range l {
					sub(fmt.Sprintf(".%s[%d]", k, i), fmt.Sprintf("%s/%d", k, i), x, "branch", false)
				}
			}
		}
		comb = "not"
		sub(".not", "not", s.node["not"], "branch", false)
		for _, k := range keysOf(m2(s.node["$defs"])) {
			sub(".$defs."+k, "$defs/"+k, s.node["$defs"].(map[string]any)[k], "def", false)
		}
	}
	walk(subschema{pointer: "#", node: root, primary: true})
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// m2 is v as an object, or an empty one.
func m2(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// constrained says the node, or what it refs or its anyOf, oneOf, allOf and not subschemas say,
// carries one of constraintKeys. Nested properties and items, and a conditional's then and else,
// are nodes of their own.
func constrained(root, n map[string]any) bool {
	for _, k := range constraintKeys {
		if _, ok := n[k]; ok {
			return true
		}
	}
	if ref, ok := n["$ref"].(string); ok {
		if def, ok := m2(root["$defs"])[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any); ok && constrained(root, def) {
			return true
		}
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		if l, ok := n[k].([]any); ok {
			for _, x := range l {
				if m, ok := x.(map[string]any); ok && constrained(root, m) {
					return true
				}
			}
		}
	}
	if m, ok := n["not"].(map[string]any); ok && constrained(root, m) {
		return true
	}
	return false
}

// markerProblems is what is wrong with the document's markers, one line per problem:
//   - a constrained slot, or a constrained then or else, without x-on-invalid, wherever it sits;
//   - a primary slot (a value the parser reads) without x-on-wrong-type;
//   - a marker anywhere else (under an if, under $defs, on a not, x-on-wrong-type on a slot that
//     is not the value's primary declaration, or on a branch; a branch of an anyOf, oneOf or
//     allOf may carry x-on-invalid alone, its own class for what fails in it);
//   - a class outside markerClasses, a fallback class without x-fallback, x-fallback without one,
//     or x-fallback outside the node's enum.
func markerProblems(root map[string]any) []string {
	var out []string
	add := func(s subschema, format string, args ...any) {
		out = append(out, s.path+": "+fmt.Sprintf(format, args...))
	}
	for _, s := range subschemas(root) {
		inv, hasInv := s.node["x-on-invalid"]
		wt, hasWT := s.node["x-on-wrong-type"]
		fb, hasFB := s.node["x-fallback"]
		if !hasInv && !hasWT && !hasFB && !(s.holdsConstraint() && !s.inIf && !s.inDefs) {
			continue
		}
		if s.ownMarker() && hasInv && !hasWT && !hasFB && (s.comb == "anyOf" || s.comb == "oneOf" || s.comb == "allOf") {
			// A branch's own marker: only its class is checked (below, by the classifier test).
			if cls, _ := inv.(string); !contains(markerClasses, cls) {
				add(s, "x-on-invalid %q is none of %v", cls, markerClasses)
			}
			continue
		}
		switch {
		case s.inIf || s.inDefs:
			if hasInv || hasWT || hasFB {
				add(s, "carries a marker under an if or $defs, where no value sits")
			}
			continue
		case hasInv && !s.holdsConstraint():
			add(s, "x-on-invalid on a node that is no slot, then or else")
		case hasWT && !s.primary:
			add(s, "x-on-wrong-type on a node that is not the value's primary declaration")
		}
		if s.holdsConstraint() && constrained(root, s.node) && !hasInv {
			add(s, "is constrained and has no x-on-invalid")
		}
		if s.primary && !hasWT {
			add(s, "is read by the parser and has no x-on-wrong-type")
		}
		usesFallback := false
		for _, m := range []struct {
			key string
			v   any
			has bool
		}{{"x-on-invalid", inv, hasInv}, {"x-on-wrong-type", wt, hasWT}} {
			if !m.has {
				continue
			}
			cls, _ := m.v.(string)
			if !contains(markerClasses, cls) {
				add(s, "%s %q is none of %v", m.key, cls, markerClasses)
			}
			usesFallback = usesFallback || cls == "fallback"
		}
		switch {
		case usesFallback && !hasFB:
			add(s, "fallback without x-fallback")
		case !usesFallback && hasFB:
			add(s, "x-fallback without a fallback class")
		case hasFB:
			if enum := strs(s.node["enum"]); enum != nil && !contains(enum, fb.(string)) {
				add(s, "x-fallback %q is not in its enum %v", fb, enum)
			}
		}
	}
	sort.Strings(out)
	return out
}

// at looks a value up in decoded JSON by map keys (string) and list indices (int).
func lookup(v any, path ...any) (any, bool) {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = m[k]; !ok {
				return nil, false
			}
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil, false
			}
			v = l[k]
		}
	}
	return v, true
}

func setAt(t *testing.T, a map[string]any, val any, path ...any) {
	t.Helper()
	parent, ok := lookup(a, path[:len(path)-1]...)
	if !ok {
		t.Fatalf("no parent at %v", path)
	}
	switch k := path[len(path)-1].(type) {
	case string:
		parent.(map[string]any)[k] = val
	case int:
		parent.([]any)[k] = val
	}
}

// probe gives a value that is bad in one way (out of its limit, or of the wrong type) for the node
// at path, and where the value sits in the answer and in what Parse keeps. The class the schema
// states is then checked against what the sanitizer did:
//
//	drop:        gone(kept) holds (the value or item is removed), and the rest is kept
//	coerce:      the value is still there, differs from the one given and validates against the node
//	fallback:    the value is the node's x-fallback
//	drop-parent: gone(kept) holds for the containing object, and the rest is kept
type probe struct {
	bad  func(a map[string]any) // makes the value bad
	at   []any                  // the value's place in the answer and in the kept output
	gone func(kept map[string]any) bool
	rest []any // a place in the output that must survive
	// parse replaces Parse where the field is not stored as given (the retrieval ledger).
	parse func(a map[string]any) map[string]any
}

// nodeCase is a node's two probes: invalid (a value of the right type outside the limit; nil where
// the node has no limit) and wrong (a value of the wrong type).
type nodeCase struct {
	invalid *probe
	wrong   probe
}

func (p probe) run(t *testing.T, s subschema, cls, fb string) {
	t.Helper()
	a := deep(t, fullAnswer())
	p.bad(a)
	given, _ := lookup(jsonRound(t, a), p.at...)
	var out map[string]any
	if p.parse != nil {
		out = p.parse(a)
	} else {
		_, v2 := Parse(answerText(t, a), nil)
		out = jsonRound(t, forSchema(v2)).(map[string]any)
	}
	kept, present := lookup(out, p.at...)
	if p.rest != nil {
		if _, ok := lookup(out, p.rest...); !ok {
			t.Errorf("the rest of the answer (%v) was not kept: %v", p.rest, out)
		}
	}
	switch cls {
	case "drop", "drop-parent":
		if p.gone == nil {
			t.Fatalf("the case has no gone check for %s", cls)
		}
		if !p.gone(out) {
			t.Errorf("%s: the sanitizer did not drop (given %v)\n kept %v", cls, given, kept)
		}
	case "coerce":
		if !present || sameJSON(given, kept) {
			t.Errorf("coerce: the value must be kept and changed; given %v, kept %v (present %v)", given, kept, present)
		} else if err := compileSchema(t, s.pointer).Validate(jsonValue(t, kept)); err != nil {
			t.Errorf("coerce: the converted value %v does not validate: %v", kept, err)
		}
	case "fallback":
		if !present || kept != fb {
			t.Errorf("fallback: kept %v (present %v), want x-fallback %q", kept, present, fb)
		}
	}
}

func TestEverySubschemaStatesWhatHappensToABadValue(t *testing.T) {
	root := schemaDoc(t)
	if p := markerProblems(root); len(p) > 0 {
		t.Errorf("the markers are incomplete or inconsistent:\n%s", strings.Join(p, "\n"))
	}
	cases := nodeCases(t)
	nodes := map[string]subschema{}
	for _, s := range subschemas(root) {
		nodes[s.path] = s
		if s.kind == "branch" || s.inDefs {
			continue // a branch's class, and what a $defs entry stands for, are held to the sanitizer by the classifier test
		}
		inv, _ := s.node["x-on-invalid"].(string)
		wt, _ := s.node["x-on-wrong-type"].(string)
		fb, _ := s.node["x-fallback"].(string)
		c, ok := cases[s.path]
		if inv != "" {
			if !ok || c.invalid == nil {
				t.Errorf("%s has x-on-invalid and no out-of-limit case", s.path)
			} else {
				t.Run(s.path+" out of limit", func(t *testing.T) { c.invalid.run(t, s, inv, fb) })
			}
		}
		if wt != "" {
			if !ok || c.wrong.bad == nil {
				t.Errorf("%s has x-on-wrong-type and no wrong-type case", s.path)
			} else {
				t.Run(s.path+" wrong type", func(t *testing.T) { c.wrong.run(t, s, wt, fb) })
			}
		}
	}
	for p, c := range cases {
		s, ok := nodes[p]
		switch {
		case !ok:
			t.Errorf("a case for %s, which is no subschema", p)
		case c.invalid != nil && s.node["x-on-invalid"] == nil:
			t.Errorf("an out-of-limit case for %s, which has no x-on-invalid", p)
		case c.wrong.bad != nil && s.node["x-on-wrong-type"] == nil:
			t.Errorf("a wrong-type case for %s, which has no x-on-wrong-type", p)
		}
	}
}

// The walk must see a constraint wherever it sits: a marker removed from a node under a
// conditional, or a primary slot, is reported.
func TestTheMarkerWalkSeesEverySubschema(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(`{
	  "properties": {
	    "p": {"type": "array", "x-on-wrong-type": "drop", "prefixItems": [{"type": "string"}, {"minimum": 1}], "items": {"type": "string"}},
	    "o": {"type": "object", "x-on-wrong-type": "drop", "additionalProperties": {"type": "string"},
	      "allOf": [{"properties": {"q": {"type": "string"}}}], "anyOf": [{"required": ["z"]}], "oneOf": [{"type": "null"}],
	      "not": {"required": ["w"]},
	      "if": {"properties": {"k": {"const": 1}}},
	      "then": {"properties": {"t": {"minLength": 1}}},
	      "else": {"required": ["e"], "properties": {"e": {"maxLength": 2}}}},
	    "r": {"$ref": "#/$defs/d", "x-on-wrong-type": "drop"}
	  },
	  "$defs": {"d": {"minLength": 1, "properties": {"x": {"minimum": 1}}}}
	}`), &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range subschemas(doc) {
		got = append(got, s.path)
	}
	want := []string{"$defs.d", "$defs.d.x", "o", "o.<additionalProperties>", "o.allOf[0]", "o.allOf[0].q", "o.anyOf[0]", "o.else", "o.else.e",
		"o.if", "o.if.k", "o.not", "o.oneOf[0]", "o.then", "o.then.t", "p", "p[0]", "p[1]", "p[]", "r"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the walk visits\n got  %v\n want %v", got, want)
	}
	problems := strings.Join(markerProblems(doc), "\n")
	for _, p := range []string{"o.then.t: is constrained", "o.else: is constrained", "o.else.e: is constrained", "p[1]: is constrained", "r: is constrained",
		"o.<additionalProperties>: is read by the parser", "p[]: is read by the parser"} {
		if !strings.Contains(problems, p) {
			t.Errorf("no problem %q in\n%s", p, problems)
		}
	}
	for _, p := range []string{"o.if.k", "o.anyOf[0]", "o.oneOf[0]", "o.not", "$defs.d"} {
		if strings.Contains(problems, "\n"+p+": ") || strings.HasPrefix(problems, p+": ") {
			t.Errorf("a problem for %s, which holds no value and needs no marker:\n%s", p, problems)
		}
	}
}

// Removing a marker from a node the real schema holds under a conditional is reported by the walk.
func TestAnUnmarkedNodeUnderAConditionalFailsTheMarkerCheck(t *testing.T) {
	const act = "howToFix.applyAction.allOf[0]."
	for _, c := range []struct{ path, key, want string }{
		{act + "then.payload", "x-on-invalid", "is constrained and has no x-on-invalid"},
		{act + "then.resource", "x-on-invalid", "is constrained and has no x-on-invalid"},
		{act + "else", "x-on-invalid", "is constrained and has no x-on-invalid"},
		{act + "else.payload", "x-on-invalid", "is constrained and has no x-on-invalid"},
		{"howToFix.applyAction.payload", "x-on-wrong-type", "has no x-on-wrong-type"},
		{"rootCause.confidence", "x-on-wrong-type", "has no x-on-wrong-type"},
	} {
		t.Run(c.path+" without "+c.key, func(t *testing.T) {
			doc := deep(t, schemaDoc(t))
			if p := markerProblems(doc); len(p) > 0 {
				t.Fatalf("the unmodified schema has problems: %v", p)
			}
			found := false
			for _, s := range subschemas(doc) {
				if s.path == c.path {
					found = true
					delete(s.node, c.key)
				}
			}
			if !found {
				t.Fatalf("no subschema %s", c.path)
			}
			problems := markerProblems(doc)
			if len(problems) != 1 || !strings.HasPrefix(problems[0], c.path+": ") || !strings.Contains(problems[0], c.want) {
				t.Errorf("problems %v, want exactly one for %s (%s)", problems, c.path, c.want)
			}
		})
	}
	t.Run("a marker under an if", func(t *testing.T) {
		doc := deep(t, schemaDoc(t))
		for _, s := range subschemas(doc) {
			if s.path == act+"if.verb" {
				s.node["x-on-invalid"] = "drop"
			}
		}
		if p := markerProblems(doc); len(p) != 1 || !strings.Contains(p[0], "if.verb: carries a marker under an if") {
			t.Errorf("problems %v", p)
		}
	})
}

func onePayload(m map[string]any) []any { return []any{m} }

func nodeCases(t *testing.T) map[string]nodeCase {
	t.Helper()
	lenIs := func(n int, path ...any) func(map[string]any) bool {
		return func(o map[string]any) bool {
			l, _ := lookup(o, path...)
			ll, _ := l.([]any)
			return len(ll) == n
		}
	}
	absent := func(path ...any) func(map[string]any) bool {
		return func(o map[string]any) bool { _, ok := lookup(o, path...); return !ok }
	}
	long := func(n int) string { return rep("a", n) }
	retrieval := func(a map[string]any) map[string]any {
		var l []any
		for _, e := range declaredRetrieval(a["retrieval"]) {
			l = append(l, e.value())
		}
		return map[string]any{"retrieval": l}
	}
	named := func(n int) []any {
		return many(n, func(i int) any { return map[string]any{"name": fmt.Sprint("n", i)} })
	}
	strList := func(n int) []any { return many(n, func(i int) any { return fmt.Sprint("m", i) }) }
	srcList := func(n int) []any {
		return many(n, func(i int) any { return map[string]any{"type": "logs", "ref": fmt.Sprint("r", i)} })
	}
	aList := []any{"a"}             // a list where a scalar is wanted
	anObj := map[string]any{"a": 1} // an object where a scalar is wanted

	// Out-of-limit probes.
	text := func(top string, item int, field string) *probe {
		return &probe{
			bad:  func(a map[string]any) { setAt(t, a, long(4097), top, item, field) },
			at:   []any{top, item, field},
			rest: []any{top, item},
		}
	}
	action := func(field string, bad any) *probe {
		return &probe{
			bad:  func(a map[string]any) { setAt(t, a, bad, "howToFix", "applyAction", field) },
			at:   []any{"howToFix", "applyAction", field},
			gone: absent("howToFix", "applyAction"),
			rest: []any{"howToFix", "apply"},
		}
	}
	script := func(field string, bad any) *probe {
		return &probe{
			bad:  func(a map[string]any) { setAt(t, a, bad, "howToFix", field) },
			at:   []any{"howToFix", field},
			gone: absent("howToFix"),
			rest: []any{"rootCause"},
		}
	}
	oe := func(field string, bad any) *probe {
		return &probe{
			bad: func(a map[string]any) {
				ev := a["rootCause"].(map[string]any)["ownerEvidence"].([]any)
				ev[0].(map[string]any)[field] = bad
				a["rootCause"].(map[string]any)["ownerEvidence"] = append(ev, map[string]any{"kind": "log", "ref": "v1/Pod/shop/p", "note": "n"})
			},
			at: []any{"rootCause", "ownerEvidence", 0, field},
			// the bad item is gone: the list holds the one good item
			gone: lenIs(1, "rootCause", "ownerEvidence"),
			rest: []any{"rootCause", "ownerEvidence", 0, "ref"},
		}
	}
	// A conditional's constraint breaks: the applyAction is left out and the scripts are kept.
	conditional := func(bad func(x map[string]any), field string) *probe {
		return &probe{
			bad:  func(a map[string]any) { bad(a["howToFix"].(map[string]any)["applyAction"].(map[string]any)) },
			at:   []any{"howToFix", "applyAction", field},
			gone: absent("howToFix", "applyAction"),
			rest: []any{"howToFix", "apply"},
		}
	}

	// Wrong-type probes.
	setTo := func(val any, path ...any) func(a map[string]any) {
		return func(a map[string]any) { setAt(t, a, val, path...) }
	}
	// topWrong: a list-valued top key of the wrong type is dropped whole.
	topWrong := func(key string, rest ...any) probe {
		return probe{bad: setTo("x", key), at: []any{key}, gone: absent(key), rest: rest}
	}
	// itemWrong: the first item is not an object (or not a string): that item is dropped, the rest kept.
	itemWrong := func(key string, bad any, keep int) probe {
		return probe{
			bad:  func(a map[string]any) { a[key] = append([]any{bad}, a[key].([]any)...) },
			at:   []any{key, 0},
			gone: lenIs(keep, key),
		}
	}
	fieldWrong := func(top string, field, restField string) probe {
		return probe{
			bad: setTo(anObj, top, 0, field), at: []any{top, 0, field},
			gone: absent(top, 0, field), rest: []any{top, 0, restField},
		}
	}
	retrievalItem := map[string]any{"source": "k8s", "outcome": "empty", "scope": "pods in shop"}
	retrievalWith := func(k string, v any) func(a map[string]any) {
		return func(a map[string]any) {
			it := map[string]any{"source": "k8s", "outcome": "empty", "scope": "pods in shop"}
			it[k] = v
			a["retrieval"] = []any{it}
		}
	}
	retrievalGone := lenIs(0, "retrieval")

	return map[string]nodeCase{
		"analyzedResources": {
			invalid: &probe{bad: func(a map[string]any) { a["analyzedResources"] = named(65) }, at: []any{"analyzedResources"},
				gone: lenIs(64, "analyzedResources"), rest: []any{"sources"}},
			wrong: topWrong("analyzedResources", "sources"),
		},
		"analyzedResources[]":             {wrong: itemWrong("analyzedResources", "x", 1)},
		"analyzedResources[].gvr":         {invalid: text("analyzedResources", 0, "gvr"), wrong: fieldWrong("analyzedResources", "gvr", "name")},
		"analyzedResources[].name":        {invalid: text("analyzedResources", 0, "name"), wrong: fieldWrong("analyzedResources", "name", "gvr")},
		"analyzedResources[].namespace":   {invalid: text("analyzedResources", 0, "namespace"), wrong: fieldWrong("analyzedResources", "namespace", "name")},
		"analyzedResources[].whatWasRead": {invalid: text("analyzedResources", 0, "whatWasRead"), wrong: fieldWrong("analyzedResources", "whatWasRead", "name")},
		"sources": {
			invalid: &probe{bad: func(a map[string]any) { a["sources"] = srcList(65); a["reasoningTrace"] = []any{} }, at: []any{"sources"},
				gone: lenIs(64, "sources"), rest: []any{"rootCause"}},
			wrong: topWrong("sources", "rootCause"),
		},
		"sources[]": {wrong: itemWrong("sources", "x", 2)},
		"sources[].type": {
			invalid: &probe{bad: setTo("pods", "sources", 0, "type"), at: []any{"sources", 0, "type"}},
			wrong:   probe{bad: setTo(aList, "sources", 0, "type"), at: []any{"sources", 0, "type"}},
		},
		"sources[].ref":     {invalid: text("sources", 0, "ref"), wrong: fieldWrong("sources", "ref", "excerpt")},
		"sources[].excerpt": {invalid: text("sources", 0, "excerpt"), wrong: fieldWrong("sources", "excerpt", "ref")},
		"retrieval": {
			invalid: &probe{
				parse: retrieval,
				bad: func(a map[string]any) {
					a["retrieval"] = many(65, func(i int) any { return map[string]any{"scope": fmt.Sprint("s", i)} })
				},
				at: []any{"retrieval"}, gone: lenIs(64, "retrieval"),
			},
			wrong: probe{parse: retrieval, bad: setTo("x", "retrieval"), at: []any{"retrieval"}, gone: retrievalGone},
		},
		"retrieval[]": {wrong: probe{
			parse: retrieval, bad: func(a map[string]any) { a["retrieval"] = []any{"x", retrievalItem} },
			at: []any{"retrieval", 0}, gone: lenIs(1, "retrieval"),
		}},
		"retrieval[].source": {
			invalid: &probe{parse: retrieval, at: []any{"retrieval", 0, "source"},
				bad: func(a map[string]any) { a["retrieval"] = []any{map[string]any{"source": "zzz", "scope": "zzz"}} }},
			wrong: probe{parse: retrieval, at: []any{"retrieval", 0, "source"},
				bad: func(a map[string]any) { a["retrieval"] = []any{map[string]any{"source": aList, "scope": "zzz"}} }},
		},
		"retrieval[].outcome": {
			invalid: &probe{parse: retrieval, at: []any{"retrieval", 0, "outcome"},
				bad: func(a map[string]any) { a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": "zzz"}} }},
			wrong: probe{parse: retrieval, at: []any{"retrieval", 0, "outcome"},
				bad: func(a map[string]any) { a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": aList}} }},
		},
		"retrieval[].scope": {
			invalid: &probe{parse: retrieval, at: []any{"retrieval", 0, "scope"},
				bad: func(a map[string]any) {
					a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": "empty", "scope": long(4097)}}
				}},
			wrong: probe{parse: retrieval, at: []any{"retrieval", 0, "scope"}, bad: retrievalWith("scope", aList),
				gone: absent("retrieval", 0, "scope"), rest: []any{"retrieval", 0, "source"}},
		},
		"retrieval[].detail": {
			invalid: &probe{parse: retrieval, at: []any{"retrieval", 0, "detail"},
				bad: func(a map[string]any) {
					a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": "empty", "detail": long(4097)}}
				}},
			wrong: probe{parse: retrieval, at: []any{"retrieval", 0, "detail"}, bad: retrievalWith("detail", aList),
				gone: absent("retrieval", 0, "detail"), rest: []any{"retrieval", 0, "source"}},
		},
		"missingContext": {
			invalid: &probe{
				bad: func(a map[string]any) { a["missingContext"] = strList(65) }, at: []any{"missingContext"},
				gone: func(o map[string]any) bool {
					// the parser may append its own lines after the 64 read ones, but never the 65th read one
					l, _ := lookup(o, "missingContext")
					for _, x := range l.([]any) {
						if x == "m64" {
							return false
						}
					}
					return true
				},
				rest: []any{"rootCause"},
			},
			wrong: topWrong("missingContext", "rootCause"),
		},
		"missingContext[]": {
			invalid: &probe{bad: func(a map[string]any) { a["missingContext"] = []any{long(4097)} }, at: []any{"missingContext", 0}},
			wrong:   itemWrong("missingContext", anObj, 1),
		},
		"assumptions": {
			invalid: &probe{bad: func(a map[string]any) { a["assumptions"] = strList(65) }, at: []any{"assumptions"},
				gone: lenIs(64, "assumptions"), rest: []any{"rootCause"}},
			wrong: topWrong("assumptions", "rootCause"),
		},
		"assumptions[]": {
			invalid: &probe{bad: func(a map[string]any) { a["assumptions"] = []any{long(4097)} }, at: []any{"assumptions", 0}},
			wrong:   itemWrong("assumptions", anObj, 1),
		},
		"reasoningTrace": {
			invalid: &probe{
				bad: func(a map[string]any) {
					a["reasoningTrace"] = many(65, func(i int) any { return map[string]any{"step": i + 1, "statement": "s", "evidenceRefs": []any{0}} })
				},
				at: []any{"reasoningTrace"}, gone: lenIs(64, "reasoningTrace"), rest: []any{"rootCause"},
			},
			wrong: topWrong("reasoningTrace", "rootCause"),
		},
		"reasoningTrace[]": {wrong: itemWrong("reasoningTrace", "x", 2)},
		"reasoningTrace[].step": {
			invalid: &probe{bad: setTo(0, "reasoningTrace", 0, "step"), at: []any{"reasoningTrace", 0, "step"}},
			wrong:   probe{bad: setTo("x", "reasoningTrace", 0, "step"), at: []any{"reasoningTrace", 0, "step"}},
		},
		"reasoningTrace[].statement": {
			invalid: text("reasoningTrace", 0, "statement"),
			// a step without a usable statement is dropped whole: the second step is renumbered 1
			wrong: probe{bad: setTo(aList, "reasoningTrace", 0, "statement"), at: []any{"reasoningTrace", 0, "statement"},
				gone: lenIs(1, "reasoningTrace"), rest: []any{"reasoningTrace", 0, "statement"}},
		},
		"reasoningTrace[].evidenceRefs": {
			invalid: &probe{
				bad: func(a map[string]any) {
					setAt(t, a, many(33, func(i int) any { return i % 2 }), "reasoningTrace", 0, "evidenceRefs")
				},
				at: []any{"reasoningTrace", 0, "evidenceRefs"}, gone: lenIs(32, "reasoningTrace", 0, "evidenceRefs"), rest: []any{"reasoningTrace", 0, "statement"},
			},
			// the step is kept, with no citations
			wrong: probe{bad: setTo("x", "reasoningTrace", 0, "evidenceRefs"), at: []any{"reasoningTrace", 0, "evidenceRefs"},
				gone: lenIs(0, "reasoningTrace", 0, "evidenceRefs"), rest: []any{"reasoningTrace", 0, "statement"}},
		},
		"reasoningTrace[].evidenceRefs[]": {
			invalid: &probe{bad: setTo([]any{-1, 1}, "reasoningTrace", 0, "evidenceRefs"),
				at: []any{"reasoningTrace", 0, "evidenceRefs", 0}, gone: lenIs(1, "reasoningTrace", 0, "evidenceRefs"),
				rest: []any{"reasoningTrace", 0, "statement"}},
			wrong: probe{bad: setTo([]any{"0", 1}, "reasoningTrace", 0, "evidenceRefs"),
				at: []any{"reasoningTrace", 0, "evidenceRefs", 0}, gone: lenIs(1, "reasoningTrace", 0, "evidenceRefs"),
				rest: []any{"reasoningTrace", 0, "statement"}},
		},
		"rootCause": {wrong: probe{bad: setTo("x", "rootCause"), at: []any{"rootCause"}, gone: absent("rootCause"), rest: []any{"howToFix"}}},
		"rootCause.statement": {
			invalid: &probe{bad: setTo(long(4097), "rootCause", "statement"), at: []any{"rootCause", "statement"}},
			wrong: probe{bad: setTo(aList, "rootCause", "statement"), at: []any{"rootCause", "statement"},
				gone: absent("rootCause"), rest: []any{"howToFix"}},
		},
		"rootCause.confidence": {
			invalid: &probe{bad: setTo(1.5, "rootCause", "confidence"), at: []any{"rootCause", "confidence"}},
			wrong: probe{bad: setTo("high", "rootCause", "confidence"), at: []any{"rootCause", "confidence"},
				gone: absent("rootCause", "confidence"), rest: []any{"rootCause", "statement"}},
		},
		"rootCause.category": {
			invalid: &probe{bad: setTo("weather", "rootCause", "category"), at: []any{"rootCause", "category"}},
			wrong: probe{bad: setTo(aList, "rootCause", "category"), at: []any{"rootCause", "category"},
				gone: absent("rootCause", "category"), rest: []any{"rootCause", "statement"}},
		},
		"rootCause.owner": {
			invalid: &probe{bad: setTo("martian", "rootCause", "owner"), at: []any{"rootCause", "owner"}},
			wrong:   probe{bad: setTo(aList, "rootCause", "owner"), at: []any{"rootCause", "owner"}},
		},
		"rootCause.ownerEvidence": {
			invalid: &probe{
				bad: func(a map[string]any) {
					a["rootCause"].(map[string]any)["ownerEvidence"] = many(9, func(i int) any {
						return map[string]any{"kind": "log", "ref": fmt.Sprintf("v1/Pod/shop/p%d", i), "note": "n"}
					})
				},
				at: []any{"rootCause", "ownerEvidence"}, gone: lenIs(8, "rootCause", "ownerEvidence"), rest: []any{"rootCause", "owner"},
			},
			wrong: probe{bad: setTo("x", "rootCause", "ownerEvidence"), at: []any{"rootCause", "ownerEvidence"},
				gone: absent("rootCause", "ownerEvidence"), rest: []any{"rootCause", "owner"}},
		},
		"rootCause.ownerEvidence[]": {wrong: probe{
			bad: func(a map[string]any) {
				rc := a["rootCause"].(map[string]any)
				rc["ownerEvidence"] = append([]any{"x"}, rc["ownerEvidence"].([]any)...)
			},
			at: []any{"rootCause", "ownerEvidence", 0}, gone: lenIs(1, "rootCause", "ownerEvidence"), rest: []any{"rootCause", "owner"},
		}},
		"rootCause.ownerEvidence[].kind": {invalid: oe("kind", "bogus"), wrong: *oe("kind", aList)},
		"rootCause.ownerEvidence[].ref":  {invalid: oe("ref", long(513)), wrong: *oe("ref", aList)},
		"rootCause.ownerEvidence[].note": {
			invalid: &probe{bad: setTo(long(301), "rootCause", "ownerEvidence", 0, "note"), at: []any{"rootCause", "ownerEvidence", 0, "note"}},
			wrong: probe{bad: setTo(aList, "rootCause", "ownerEvidence", 0, "note"), at: []any{"rootCause", "ownerEvidence", 0, "note"},
				gone: absent("rootCause", "ownerEvidence", 0, "note"), rest: []any{"rootCause", "ownerEvidence", 0, "ref"}},
		},
		"howToFix": {
			invalid: &probe{
				bad: func(a map[string]any) { delete(a["howToFix"].(map[string]any), "precondition") }, at: []any{"howToFix"},
				gone: absent("howToFix"), rest: []any{"rootCause"},
			},
			wrong: probe{bad: setTo("x", "howToFix"), at: []any{"howToFix"}, gone: absent("howToFix"), rest: []any{"rootCause"}},
		},
		"howToFix.precondition": {invalid: script("precondition", long(16385)), wrong: *script("precondition", 5)},
		"howToFix.apply":        {invalid: script("apply", long(16385)), wrong: *script("apply", 5)},
		"howToFix.verify":       {invalid: script("verify", long(16385)), wrong: *script("verify", anObj)},
		"howToFix.rollback": {
			invalid: &probe{bad: setTo(long(16385), "howToFix", "rollback"), at: []any{"howToFix", "rollback"},
				gone: absent("howToFix", "rollback"), rest: []any{"howToFix", "apply"}},
			wrong: probe{bad: setTo(5, "howToFix", "rollback"), at: []any{"howToFix", "rollback"},
				gone: absent("howToFix", "rollback"), rest: []any{"howToFix", "apply"}},
		},
		"howToFix.applyAction": {
			invalid: &probe{
				bad: func(a map[string]any) { delete(a["howToFix"].(map[string]any)["applyAction"].(map[string]any), "name") },
				at:  []any{"howToFix", "applyAction"}, gone: absent("howToFix", "applyAction"), rest: []any{"howToFix", "apply"},
			},
			wrong: probe{bad: setTo("x", "howToFix", "applyAction"), at: []any{"howToFix", "applyAction"},
				gone: absent("howToFix", "applyAction"), rest: []any{"howToFix", "apply"}},
		},
		"howToFix.applyAction.verb":       {invalid: action("verb", "put"), wrong: *action("verb", aList)},
		"howToFix.applyAction.apiVersion": {invalid: action("apiVersion", "apps/V1"), wrong: *action("apiVersion", aList)},
		"howToFix.applyAction.resource":   {invalid: action("resource", "Deployments"), wrong: *action("resource", aList)},
		"howToFix.applyAction.name":       {invalid: action("name", "Web"), wrong: *action("name", aList)},
		"howToFix.applyAction.namespace":  {invalid: action("namespace", "Shop"), wrong: *action("namespace", 5)},
		// A patch or create takes a payload that is an object; a wrong-typed one leaves the applyAction out.
		"howToFix.applyAction.payload": {wrong: *action("payload", "x")},
		// The conditional: what a delete takes, and what any other verb needs.
		"howToFix.applyAction.allOf[0].then.payload": {invalid: conditional(func(x map[string]any) {
			x["verb"] = "delete" // the full answer's payload stays: a delete takes none
		}, "payload")},
		"howToFix.applyAction.allOf[0].then.resource": {invalid: conditional(func(x map[string]any) {
			x["verb"], x["resource"] = "delete", "nodes"
			delete(x, "payload")
		}, "resource")},
		"howToFix.applyAction.allOf[0].else": {invalid: conditional(func(x map[string]any) { delete(x, "payload") }, "payload")},
		"howToFix.applyAction.allOf[0].else.payload": {invalid: conditional(func(x map[string]any) {
			x["payload"] = map[string]any{}
		}, "payload")},
	}
}

// sameWithoutEmptyPayload is the given howToFix and the kept one being the same once the given
// applyAction's empty payload is left out: a delete takes none, and the sanitizer does not store one.
func sameWithoutEmptyPayload(given, kept any) bool {
	g, ok := jsonCopy(given).(map[string]any)
	if !ok {
		return false
	}
	if act, ok := g[howToFixAction].(map[string]any); ok {
		if isEmptyDict(act["payload"]) {
			delete(act, "payload")
		}
	}
	return sameJSON(g, kept)
}

func jsonCopy(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// A null payload on a delete is read as none, which the schema (type object) does not accept: the
// one place the parser is more lenient than the schema, stated in the payload's description.
func TestANullPayloadOnADeleteIsReadAsNone(t *testing.T) {
	a := deep(t, fullAnswer())
	x := a["howToFix"].(map[string]any)["applyAction"].(map[string]any)
	x["verb"], x["payload"] = "delete", nil
	_, v2 := Parse(answerText(t, a), nil)
	act, _ := v2["howToFix"].(map[string]any)[howToFixAction].(map[string]any)
	if act == nil || act["verb"] != "delete" {
		t.Fatalf("the sanitizer left the applyAction out: %v", v2["howToFix"])
	}
	if _, has := act["payload"]; has {
		t.Errorf("a payload was stored: %v", act)
	}
	if compileSchema(t, "").Validate(jsonValue(t, a)) == nil {
		t.Error("the schema accepts a null payload; its description says it does not")
	}
}

// rootCause.confidence: a finite number outside [0,1] is clamped (x-on-invalid coerce), and
// anything that is not a finite number is dropped (x-on-wrong-type drop).
func TestConfidenceClampsOutOfRangeAndDropsWrongTypes(t *testing.T) {
	confidenceOf := func(raw string) (string, bool) {
		text := "```json\n{\"rootCause\": {\"statement\": \"s\", \"confidence\": " + raw + "}, \"sources\": [{\"ref\": \"r\"}]}\n```"
		_, v2 := Parse(text, nil)
		rc, _ := v2["rootCause"].(map[string]any)
		c, ok := rc["confidence"].(string)
		return c, ok
	}
	node := at(t, schemaDoc(t), "properties", "rootCause", "properties", "confidence")
	if node["x-on-invalid"] != "coerce" || node["x-on-wrong-type"] != "drop" {
		t.Fatalf("confidence markers: %v, %v", node["x-on-invalid"], node["x-on-wrong-type"])
	}
	for raw, want := range map[string]string{
		"1.5": "1", "100": "1", "-3": "0", "-0.001": "0", `"2"`: "1", `"-0.5"`: "0", "1e308": "1", "-1e308": "0",
		"0": "0", "1": "1", "0.5": "0.5", "0.857": "0.86", `" .5 "`: "0.5",
	} {
		if got, ok := confidenceOf(raw); !ok || got != want {
			t.Errorf("confidence %s: kept %q (%v), want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{`"high"`, `"85%"`, `""`, "true", "false", "null", "[0.5]", `{"v": 0.5}`,
		`"nan"`, `"NaN"`, `"inf"`, `"-Infinity"`, `"1e999"`, "1e999", "-1e999"} {
		if got, ok := confidenceOf(raw); ok {
			t.Errorf("confidence %s kept as %q: a value that is not a finite number is dropped", raw, got)
		}
	}
}

// sources[].type: a value that is not a string, and a string outside the enum, both become "object",
// so x-on-invalid and x-on-wrong-type are both fallback to object.
func TestSourceTypeFallsBackToObjectWhateverIsWrongWithIt(t *testing.T) {
	node := at(t, schemaDoc(t), "properties", "sources", "items", "properties", "type")
	if node["x-on-invalid"] != "fallback" || node["x-on-wrong-type"] != "fallback" || node["x-fallback"] != "object" {
		t.Fatalf("sources[].type markers: %v", node)
	}
	for _, v := range []any{5, true, nil, []any{"logs"}, map[string]any{"a": 1}, "", "pods", "Logs", " logs"} {
		a := deep(t, fullAnswer())
		a["sources"].([]any)[0].(map[string]any)["type"] = v
		_, v2 := Parse(answerText(t, a), nil)
		got := v2["sources"].([]map[string]any)[0]["type"]
		want := "object"
		if v == " logs" {
			want = "logs" // stripped, then in the enum: not a bad value at all
		}
		if got != want {
			t.Errorf("type %v: kept %v, want %q", v, got, want)
		}
	}
}

// ---------------------------------------------------------------------------------------------
// The consumer's classification algorithm, and the test that holds it to the sanitizer.
//
// The algorithm is the one the schema's description and docs/api.md give as THE way to classify:
//
//   For each violation the validator reports in the chosen block, find the node it occurs at (the
//   subschema that failed, with the subschemas that lead to it). If the violation is a type
//   failure, or no anyOf/oneOf branch accepts the JSON type, or the value is an empty string (once stripped), the
//   class is the node's x-on-wrong-type; otherwise it is the node's x-on-invalid. The node's
//   marker is the deepest one on the way to the failing subschema, so within an anyOf or oneOf a
//   branch's own marker takes precedence over its parent's. One value with several violations
//   gets the most severe class (drop-parent, drop, fallback, coerce).
//
// classifyViolations is that algorithm over jsonschema's error tree. It reads nothing but the
// schema's markers.
// ---------------------------------------------------------------------------------------------

var classSeverity = map[string]int{"coerce": 1, "fallback": 2, "drop": 3, "drop-parent": 4}

// schemaLink is one subschema on the way to a failing one, and where in the instance it applies.
type schemaLink struct {
	ptr  string
	node map[string]any
	inst []string
}

// finding is the class of one value, as the consumer's algorithm derives it.
type finding struct {
	value   []string // the node the class is read from: where the classified value sits
	class   string   // "" when no marker was found (a consumer cannot classify it)
	fb      string   // the x-fallback of the node
	cond    bool     // the node is a then or else: its object is the value
	cap     bool     // a maxItems violation: the list is cut, not dropped
	capN    int
	holder  string // the schema pointer of the node the class was read from
	wrong   bool
	keyword string
}

func (f finding) String() string {
	return fmt.Sprintf("%s: %s (%s at %s)", strings.Join(f.value, "."), f.class, f.keyword, f.holder)
}

// parent is the object the value sits in: the one a drop-parent class removes. A conditional's
// own node (a then or else) is the object itself.
func (f finding) parent() []string {
	if f.cond || len(f.value) == 0 {
		return f.value
	}
	return f.value[:len(f.value)-1]
}

// target is where the sanitizer's action shows: the object a drop-parent removes, else the value.
func (f finding) target() []string {
	if f.class == "drop-parent" {
		return f.parent()
	}
	return f.value
}

func splitSchemaURL(url string) string {
	_, frag, _ := strings.Cut(url, "#")
	return frag
}

func nodeAtPointer(t *testing.T, root map[string]any, ptr string) map[string]any {
	t.Helper()
	var cur any = root
	if ptr == "" {
		return root
	}
	for _, seg := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		seg = strings.NewReplacer("~1", "/", "~0", "~").Replace(seg)
		if u, err := url.PathUnescape(seg); err == nil {
			seg = u
		}
		switch c := cur.(type) {
		case map[string]any:
			cur = c[seg]
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i >= len(c) {
				t.Fatalf("no schema node at %q", ptr)
			}
			cur = c[i]
		}
	}
	m, ok := cur.(map[string]any)
	if !ok {
		t.Fatalf("schema pointer %q is not a subschema", ptr)
	}
	return m
}

type classifier struct {
	t    *testing.T
	root map[string]any
	data any // the block, as decoded: where a value is read
	out  []finding
}

// links are the subschemas from the last one on the chain down to the error's own: a leaf error
// names only the subschema that failed, and the branch or conditional above it holds a marker too.
func (c *classifier) links(chain []schemaLink, e *jsonschema.ValidationError) []schemaLink {
	ptr := splitSchemaURL(e.SchemaURL)
	self := schemaLink{ptr: ptr, node: nodeAtPointer(c.t, c.root, ptr), inst: e.InstanceLocation}
	if len(chain) == 0 {
		return []schemaLink{self}
	}
	parent := chain[len(chain)-1]
	if !strings.HasPrefix(ptr, parent.ptr+"/") {
		return []schemaLink{self}
	}
	rest := strings.Split(strings.TrimPrefix(ptr, parent.ptr+"/"), "/")
	var out []schemaLink
	cur, depth := parent.ptr, len(parent.inst)
	for i := 0; i < len(rest); {
		step := 1
		switch rest[i] {
		case "properties", "patternProperties":
			step, depth = 2, depth+1
		case "prefixItems":
			step, depth = 2, depth+1
		case "allOf", "anyOf", "oneOf", "$defs":
			step = 2
		case "items", "additionalProperties":
			depth++
		}
		for j := 0; j < step && i < len(rest); j++ {
			cur += "/" + rest[i]
			i++
		}
		inst := e.InstanceLocation
		if depth < len(inst) {
			inst = inst[:depth]
		}
		out = append(out, schemaLink{ptr: cur, node: nodeAtPointer(c.t, c.root, cur), inst: inst})
	}
	out[len(out)-1].inst = e.InstanceLocation
	return out
}

func (c *classifier) walk(e *jsonschema.ValidationError, chain []schemaLink) {
	chain = append(append([]schemaLink{}, chain...), c.links(chain, e)...)
	switch e.ErrorKind.(type) {
	case *kind.AnyOf, *kind.OneOf:
		self := chain[len(chain)-1]
		branches := map[string][]*jsonschema.ValidationError{}
		var order []string
		for _, cause := range e.Causes {
			rest := strings.TrimPrefix(splitSchemaURL(cause.SchemaURL), self.ptr+"/")
			parts := strings.SplitN(rest, "/", 3)
			key := self.ptr + "/" + parts[0] + "/" + parts[1]
			if _, ok := branches[key]; !ok {
				order = append(order, key)
			}
			branches[key] = append(branches[key], cause)
		}
		// A branch accepts the JSON type unless a type keyword failed on the value itself in it.
		for _, key := range order {
			if !hasTypeFailure(branches[key], e.InstanceLocation) {
				for _, cause := range branches[key] {
					c.walk(cause, chain)
				}
				return
			}
		}
		c.emit(chain, e, true)
		return
	}
	if len(e.Causes) == 0 {
		_, isType := e.ErrorKind.(*kind.Type)
		c.emit(chain, e, isType || c.isEmptyString(e.InstanceLocation))
		return
	}
	for _, cause := range e.Causes {
		c.walk(cause, chain)
	}
}

func hasTypeFailure(errs []*jsonschema.ValidationError, inst []string) bool {
	for _, e := range errs {
		if _, ok := e.ErrorKind.(*kind.Type); ok && reflect.DeepEqual(e.InstanceLocation, inst) {
			return true
		}
		if hasTypeFailure(e.Causes, inst) {
			return true
		}
	}
	return false
}

func (c *classifier) isEmptyString(inst []string) bool {
	v, ok := lookupS(c.data, inst)
	s, isStr := v.(string)
	return ok && isStr && pyfmt.Strip(s) == "" // the parser strips first: a blank string is empty
}

func (c *classifier) emit(chain []schemaLink, e *jsonschema.ValidationError, wrong bool) {
	key := "x-on-invalid"
	if wrong {
		key = "x-on-wrong-type"
	}
	f := finding{wrong: wrong, value: e.InstanceLocation}
	if k := e.ErrorKind.KeywordPath(); len(k) > 0 {
		f.keyword = k[0]
	} else {
		f.keyword = fmt.Sprintf("%T", e.ErrorKind)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if cls, ok := chain[i].node[key].(string); ok {
			f.class, f.holder, f.value = cls, chain[i].ptr, chain[i].inst
			f.fb, _ = chain[i].node["x-fallback"].(string)
			f.cond = strings.HasSuffix(chain[i].ptr, "/then") || strings.HasSuffix(chain[i].ptr, "/else")
			break
		}
	}
	if _, ok := e.ErrorKind.(*kind.MaxItems); ok {
		f.cap = true
		if n, ok := chain[len(chain)-1].node["maxItems"].(float64); ok {
			f.capN = int(n)
		}
	}
	c.out = append(c.out, f)
}

// lookupS reads a value out of decoded JSON by an instance location (list indices as numbers).
func lookupS(v any, inst []string) (any, bool) {
	for _, seg := range inst {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[seg]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// classifyViolations is the consumer's algorithm: the class of every value of data that breaks the
// schema, one finding per node and value (the most severe class when one value breaks several).
func classifyViolations(t *testing.T, sch *jsonschema.Schema, root map[string]any, data map[string]any) []finding {
	t.Helper()
	err := sch.Validate(jsonValue(t, data))
	if err == nil {
		return nil
	}
	verr, ok := err.(*jsonschema.ValidationError)
	if !ok {
		t.Fatalf("validation failed without a ValidationError: %v", err)
	}
	c := &classifier{t: t, root: root, data: data}
	c.walk(verr, nil)
	byKey := map[string]finding{}
	var keys []string
	for _, f := range c.out {
		k := strings.Join(f.value, "/") + "|" + fmt.Sprint(f.cond, f.cap)
		old, seen := byKey[k]
		if !seen {
			keys = append(keys, k)
		}
		if !seen || classSeverity[f.class] > classSeverity[old.class] {
			byKey[k] = f
		}
	}
	sort.Strings(keys)
	var out []finding
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out
}

// isolate is the block cut down to one value: the top-level key that holds it, with every list on
// the way reduced to the one item the path goes through. The sanitizer then acts on that value
// alone, whatever else the block holds; ip is the value's place in the cut block (and in its output).
func isolate(data map[string]any, path []string) (map[string]any, []any, bool) {
	if len(path) == 0 {
		return nil, nil, false
	}
	var build func(in any, p []string) (any, []any, bool)
	build = func(in any, p []string) (any, []any, bool) {
		if len(p) == 0 {
			return in, nil, true
		}
		switch x := in.(type) {
		case map[string]any:
			v, ok := x[p[0]]
			if !ok {
				return nil, nil, false
			}
			child, ip, ok := build(v, p[1:])
			if !ok {
				return nil, nil, false
			}
			out := map[string]any{}
			for k, val := range x {
				out[k] = val
			}
			out[p[0]] = child
			return out, append([]any{p[0]}, ip...), true
		case []any:
			i, err := strconv.Atoi(p[0])
			if err != nil || i < 0 || i >= len(x) {
				return nil, nil, false
			}
			child, ip, ok := build(x[i], p[1:])
			if !ok {
				return nil, nil, false
			}
			return []any{child}, append([]any{0}, ip...), true
		}
		return nil, nil, false
	}
	v, ok := data[path[0]]
	if !ok {
		return nil, nil, false
	}
	child, ip, ok := build(v, path[1:])
	if !ok {
		return nil, nil, false
	}
	return map[string]any{path[0]: child}, append([]any{path[0]}, ip...), true
}

// sanitized is what the sanitizer does to a block: Parse's output, or the retrieval ledger's
// entries (which Parse does not store) for a block that holds only a retrieval.
func sanitized(t *testing.T, block map[string]any) map[string]any {
	t.Helper()
	if r, ok := block["retrieval"]; ok && len(block) == 1 {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := pyfmt.Decode(b) // numbers as json.Number, as the sanitizer reads them
		if err != nil {
			t.Fatal(err)
		}
		var l []any
		for _, e := range declaredRetrieval(decoded) {
			l = append(l, e.value())
		}
		if len(l) == 0 {
			return map[string]any{}
		}
		return jsonRound(t, map[string]any{"retrieval": l}).(map[string]any)
	}
	_, v2 := Parse(answerText(t, block), nil)
	return jsonRound(t, forSchema(v2)).(map[string]any)
}

func strictPrefix(p, q []string) bool {
	return len(p) < len(q) && reflect.DeepEqual(p, q[:len(p)])
}

// checkResult is what holding one finding to the sanitizer came to.
type checkResult struct {
	status string // "ok", "shadowed", "unobservable" or "mismatch"
	detail string
}

// checkFinding holds a finding's class to what the sanitizer did to the value:
//
//	drop:        the value is gone (or an empty list stands for it)
//	cap:         the list is cut to its cap
//	drop-parent: the containing object is gone
//	coerce:      the value is kept, changed
//	fallback:    the value is the node's x-fallback (a retrieval source or outcome: a member of the enum)
//
// A finding under another one that removes its ancestor is shadowed (that one is checked); a
// coerce or fallback whose containing object the sanitizer removed for a reason the block's
// violations do not state is unobservable.
func checkFinding(t *testing.T, root map[string]any, data map[string]any, f finding, all []finding) checkResult {
	t.Helper()
	if f.class == "" {
		return checkResult{"mismatch", "no marker on the way to the failing subschema"}
	}
	for _, g := range all {
		if (g.class == "drop" || g.class == "drop-parent") && !g.cap && strictPrefix(g.target(), f.target()) {
			return checkResult{"shadowed", ""}
		}
	}
	given, _ := lookupS(data, f.value)
	iso, ip, ok := isolate(data, f.target())
	if !ok {
		return checkResult{"mismatch", "the value is not in the block"}
	}
	out := sanitized(t, iso)
	kept, present := lookup(out, ip...)
	switch f.class {
	case "drop":
		if f.cap {
			l, _ := kept.([]any)
			if len(l) > f.capN {
				return checkResult{"mismatch", fmt.Sprintf("cap %d: kept %d items", f.capN, len(l))}
			}
			return checkResult{"ok", ""}
		}
		if empty, isList := kept.([]any); present && !(isList && len(empty) == 0 && !sameJSON(given, kept)) {
			return checkResult{"mismatch", fmt.Sprintf("class drop, but kept %s (given %s)", show(kept), show(given))}
		}
	case "drop-parent":
		if present {
			return checkResult{"mismatch", fmt.Sprintf("class drop-parent, but the containing object is kept: %s", show(kept))}
		}
	case "coerce", "fallback":
		if _, parentKept := lookup(out, ip[:len(ip)-1]...); !parentKept {
			return checkResult{"unobservable", ""}
		}
		switch {
		case !present:
			return checkResult{"mismatch", fmt.Sprintf("class %s, but the value is gone (given %s)", f.class, show(given))}
		case f.class == "coerce" && sameJSON(given, kept):
			return checkResult{"mismatch", fmt.Sprintf("class coerce, but the value is kept as given: %s", show(kept))}
		case f.class == "fallback" && strings.HasPrefix(f.holder, "/properties/retrieval/"):
			if !contains(strs(nodeAtPointer(t, root, f.holder)["enum"]), fmt.Sprint(kept)) {
				return checkResult{"mismatch", fmt.Sprintf("class fallback, but kept %s, not a member of the enum (given %s)", show(kept), show(given))}
			}
		case f.class == "fallback" && kept != f.fb:
			return checkResult{"mismatch", fmt.Sprintf("class fallback to %q, but kept %s (given %s)", f.fb, show(kept), show(given))}
		}
	}
	return checkResult{"ok", ""}
}

func show(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 80 {
		return string(b[:80]) + "..."
	}
	return string(b)
}

// classTally counts what holding findings to the sanitizer came to, by derived class.
type classTally struct {
	findings, ok, shadowed, unobservable, mismatches int
	byClass                                          map[string]int
}

// classifyBlock derives the class of every violation of a block and holds each to the sanitizer.
func classifyBlock(t *testing.T, label string, sch *jsonschema.Schema, root map[string]any, data map[string]any, tally *classTally) []finding {
	t.Helper()
	fs := classifyViolations(t, sch, root, data)
	for _, f := range fs {
		r := checkFinding(t, root, data, f, fs)
		tally.findings++
		tally.byClass[f.class]++
		switch r.status {
		case "ok":
			tally.ok++
		case "shadowed":
			tally.shadowed++
		case "unobservable":
			tally.unobservable++
		default:
			tally.mismatches++
			t.Errorf("%s: %s: %s", label, f, r.detail)
		}
	}
	return fs
}

func newTally() *classTally { return &classTally{byClass: map[string]int{}} }

// chosenBlock is the block ParseFix reads: the last qualifying one that sanitizes to something.
func chosenBlock(text string) (map[string]any, bool) {
	for _, c := range candidateBlocks(pyfmt.Strip(text)) {
		if _, v2, _, _ := ParseFix("```json\n"+c.block.body+"\n```", nil); len(v2) > 0 {
			return c.data, true
		}
	}
	return nil, false
}

// gapCases are the boundary cases the three gaps of the markers need beyond the per-node probes:
// every enum node with a value of every JSON type, the confidence strings, and a number for every
// string field.
func gapCases(t *testing.T) map[string]map[string]any {
	t.Helper()
	cases := map[string]map[string]any{}
	add := func(name string, mut func(a map[string]any)) {
		a := deep(t, fullAnswer())
		mut(a)
		cases[name] = a
	}
	retrievalItem := func() map[string]any {
		return map[string]any{"source": "k8s", "outcome": "empty", "scope": "pods in shop", "detail": "none"}
	}
	enums := []struct {
		name string
		set  func(a map[string]any, v any)
	}{
		{"rootCause.category", func(a map[string]any, v any) { a["rootCause"].(map[string]any)["category"] = v }},
		{"rootCause.owner", func(a map[string]any, v any) { a["rootCause"].(map[string]any)["owner"] = v }},
		{"ownerEvidence[].kind", func(a map[string]any, v any) {
			a["rootCause"].(map[string]any)["ownerEvidence"].([]any)[0].(map[string]any)["kind"] = v
		}},
		{"sources[].type", func(a map[string]any, v any) { a["sources"].([]any)[0].(map[string]any)["type"] = v }},
		{"retrieval[].source", func(a map[string]any, v any) {
			it := retrievalItem()
			it["source"] = v
			a["retrieval"] = []any{it}
		}},
		{"retrieval[].outcome", func(a map[string]any, v any) {
			it := retrievalItem()
			it["outcome"] = v
			a["retrieval"] = []any{it}
		}},
		{"applyAction.verb", func(a map[string]any, v any) {
			a["howToFix"].(map[string]any)["applyAction"].(map[string]any)["verb"] = v
		}},
	}
	values := map[string]any{"null": nil, "true": true, "false": false, "list": []any{"config"}, "object": map[string]any{"a": 1},
		"int": 5, "float": 1.5, "empty": "", "blank": " ", "unknown": "zzz"}
	for _, e := range enums {
		for vn, v := range values {
			add("enum "+e.name+" "+vn, func(a map[string]any) { e.set(a, v) })
		}
	}
	// the confidence: strings that are not numbers, numbers that are not finite or not in [0,1]
	for _, s := range []any{"high", "nan", "NaN", "inf", "-Infinity", "1e999", "-1e999", "85%", "", " ", "abc", "0x1p-2", "1_0",
		"2", "-0.5", "100", "1e308", "1e5", "+1", "1.", " .5 ", "0.857", "1.0", ".5", "0"} {
		add(fmt.Sprintf("confidence string %q", s), func(a map[string]any) { a["rootCause"].(map[string]any)["confidence"] = s })
	}
	for _, n := range []any{json.Number("1.5"), json.Number("-3"), json.Number("100"), json.Number("1e999"), json.Number("-1e999"),
		json.Number("1e308"), json.Number("0.5"), json.Number("0"), json.Number("1"), true, nil, []any{0.5}} {
		add(fmt.Sprintf("confidence %v", show(n)), func(a map[string]any) { a["rootCause"].(map[string]any)["confidence"] = n })
	}
	// a number, a boolean and a null where the parser reads a string
	textPaths := [][]any{
		{"analyzedResources", 0, "gvr"}, {"analyzedResources", 0, "name"}, {"analyzedResources", 0, "namespace"},
		{"analyzedResources", 0, "whatWasRead"}, {"sources", 0, "ref"}, {"sources", 0, "excerpt"}, {"missingContext", 0},
		{"assumptions", 0}, {"reasoningTrace", 0, "statement"}, {"rootCause", "statement"},
		{"rootCause", "ownerEvidence", 0, "ref"}, {"rootCause", "ownerEvidence", 0, "note"},
	}
	retrievalText := []string{"scope", "detail"}
	for _, v := range []any{5, 0, -3, 1.5, json.Number("1e999"), true, false, nil} {
		for _, p := range textPaths {
			add(fmt.Sprintf("text %v %v", p, show(v)), func(a map[string]any) { setAt(t, a, v, p...) })
		}
		for _, f := range retrievalText {
			add(fmt.Sprintf("retrieval %s %s", f, show(v)), func(a map[string]any) {
				it := retrievalItem()
				it[f] = v
				a["retrieval"] = []any{it}
			})
		}
	}
	return cases
}

func TestTheConsumersClassificationMatchesTheSanitizer(t *testing.T) {
	root := schemaDoc(t)
	sch := compileSchema(t, "")

	t.Run("every boundary case of every node", func(t *testing.T) {
		tally := newTally()
		cases := nodeCases(t)
		var names []string
		for n := range cases {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			c := cases[n]
			for kindName, p := range map[string]*probe{"out of limit": c.invalid, "wrong type": &c.wrong} {
				if p == nil || p.bad == nil {
					continue
				}
				a := deep(t, fullAnswer())
				p.bad(a)
				label := n + " " + kindName
				if fs := classifyBlock(t, label, sch, root, a, tally); len(fs) == 0 {
					t.Errorf("%s: the schema reports no violation of the case", label)
				}
			}
		}
		t.Logf("per-node cases: %d violations classified, %d agree, %d shadowed by another, %d unobservable, %d mismatch; by class %v",
			tally.findings, tally.ok, tally.shadowed, tally.unobservable, tally.mismatches, tally.byClass)
	})

	t.Run("the enum, confidence and number-in-a-string gaps", func(t *testing.T) {
		tally := newTally()
		cases := gapCases(t)
		var names []string
		for n := range cases {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			classifyBlock(t, n, sch, root, cases[n], tally)
		}
		t.Logf("gap cases: %d cases, %d violations classified, %d agree, %d shadowed, %d unobservable, %d mismatch; by class %v",
			len(cases), tally.findings, tally.ok, tally.shadowed, tally.unobservable, tally.mismatches, tally.byClass)
	})

	t.Run("every violation in the golden inputs' chosen blocks", func(t *testing.T) {
		tally := newTally()
		dump := os.Getenv("CLASSIFY_DUMP")
		var lines []string
		blocks, withViolations := 0, 0
		for i, c := range golden.Load(t, "testdata/parse.json.gz") {
			text, _ := c["text"].(string)
			data, ok := chosenBlock(text)
			if !ok {
				continue
			}
			blocks++
			fs := classifyBlock(t, fmt.Sprintf("case %d", i), sch, root, data, tally)
			if len(fs) > 0 {
				withViolations++
			}
			for _, f := range fs {
				lines = append(lines, fmt.Sprintf("%d\t%s\t%s", i, strings.Join(f.value, "."), f.class))
			}
		}
		if dump != "" {
			if err := os.WriteFile(dump, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("golden: %d chosen blocks, %d with violations; %d violations classified, %d agree, %d shadowed by another, %d unobservable, %d mismatch; by class %v",
			blocks, withViolations, tally.findings, tally.ok, tally.shadowed, tally.unobservable, tally.mismatches, tally.byClass)
		if tally.findings == 0 {
			t.Error("the golden corpus has no violation: the test checks nothing")
		}
	})
}

// Two divergences between the schema and the parser that the markers cannot express, pinned here so
// they stay documented (the schema's description and docs/api.md name them): a value that differs
// from an enum member only by case violates the case-sensitive enum, and the parser keeps it
// lowercased; a numeric string whose digits alone overflow a double matches the finite-number
// pattern, and the parser drops it.
func TestTheClassificationDivergencesTheSchemaCannotExpress(t *testing.T) {
	root := schemaDoc(t)
	sch := compileSchema(t, "")
	classOf := func(a map[string]any, path ...string) string {
		for _, f := range classifyViolations(t, sch, root, a) {
			if reflect.DeepEqual(f.value, path) {
				return f.class
			}
		}
		return ""
	}
	t.Run("a case variant of an enum member", func(t *testing.T) {
		a := deep(t, fullAnswer())
		a["rootCause"].(map[string]any)["category"] = "CAPACITY"
		if got := classOf(a, "rootCause", "category"); got != "fallback" {
			t.Errorf("the algorithm gives %q, want fallback (the case-sensitive enum)", got)
		}
		if got := sanitized(t, a)["rootCause"].(map[string]any)["category"]; got != "capacity" {
			t.Errorf("the parser kept %v, want capacity (lowercased)", got)
		}
		a = deep(t, fullAnswer())
		a["rootCause"].(map[string]any)["ownerEvidence"].([]any)[0].(map[string]any)["kind"] = "CONFIG"
		if got := classOf(a, "rootCause", "ownerEvidence", "0", "kind"); got != "drop-parent" {
			t.Errorf("the algorithm gives %q, want drop-parent", got)
		}
		if _, ok := sanitized(t, a)["rootCause"].(map[string]any)["ownerEvidence"]; !ok {
			t.Error("the parser dropped an item whose kind differs from an enum member by case only")
		}
	})
	t.Run("a numeric string that overflows a double through its digits", func(t *testing.T) {
		a := deep(t, fullAnswer())
		a["rootCause"].(map[string]any)["confidence"] = "1" + rep("0", 400)
		if got := classOf(a, "rootCause", "confidence"); got != "coerce" {
			t.Errorf("the algorithm gives %q, want coerce (the finite-number pattern)", got)
		}
		if _, ok := sanitized(t, a)["rootCause"].(map[string]any)["confidence"]; ok {
			t.Error("the parser kept a confidence it reads as an infinity")
		}
	})
}
