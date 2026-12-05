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

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/krateo-platformops/alert-provider/internal/golden"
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
			out = append(out, e.(string))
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
	pf := readsOf(t, "ParseFix", "data")
	// ignoredByTheParser are the schema properties the sanitizer does not read: the prompt asks
	// for them and the parser recomputes them.
	ignored := []string{"step"}
	cases := []struct {
		name   string
		schema []string
		reads  []string
	}{
		{"top level", propsOf(t, doc), union(sortedSet(pf.index))},
		{"analyzedResources[]", propsOf(t, doc, "properties", "analyzedResources", "items"), sortedSet(pf.calls)},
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
	eq("ownerEvidence ref maxLength", num(at(t, doc, append(append([]string(nil), oe...), "items", "properties", "ref")...), "maxLength"), ownerEvidenceRefMax)
	eq("ownerEvidence ref minLength", num(at(t, doc, append(append([]string(nil), oe...), "items", "properties", "ref")...), "minLength"), 1)
	eq("ownerEvidence note maxLength", num(at(t, doc, append(append([]string(nil), oe...), "items", "properties", "note")...), "maxLength"), ownerEvidenceNoteMax)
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

// --- x-on-invalid: what the parser does with an invalid value, machine-readable ---

// constraintKeys are the keywords that make a node something a sanitizer can reject or alter.
var constraintKeys = []string{"enum", "const", "maxLength", "minLength", "maxItems", "minItems", "minimum", "maximum", "pattern", "required"}

var onInvalidClasses = []string{"drop", "coerce", "fallback", "drop-parent"}

// schemaNode is a property or list item of the schema, by its path ("rootCause.owner",
// "sources[].type"), with the JSON pointer of it.
type schemaNode struct {
	path, pointer string
	node          map[string]any
}

// constrained says the node, or what it refs or its anyOf, oneOf and allOf branches say, carries
// one of constraintKeys. Nested properties and items are nodes of their own.
func constrained(root, n map[string]any) bool {
	for _, k := range constraintKeys {
		if _, ok := n[k]; ok {
			return true
		}
	}
	if ref, ok := n["$ref"].(string); ok {
		if def, ok := root["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any); ok && constrained(root, def) {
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
	return false
}

func schemaNodes(root map[string]any) []schemaNode {
	var out []schemaNode
	var walk func(path, ptr string, n map[string]any)
	walk = func(path, ptr string, n map[string]any) {
		if path != "" {
			out = append(out, schemaNode{path, ptr, n})
		}
		if props, ok := n["properties"].(map[string]any); ok {
			for k, p := range props {
				if pm, ok := p.(map[string]any); ok {
					next := k
					if path != "" {
						next = path + "." + k
					}
					walk(next, ptr+"/properties/"+k, pm)
				}
			}
		}
		if it, ok := n["items"].(map[string]any); ok {
			walk(path+"[]", ptr+"/items", it)
		}
	}
	walk("", "#", root)
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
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

// onInvalidCase gives a value that breaks one limit of the node at path, and where the value sits
// in the answer and in what Parse keeps. The class the schema states is then checked against what
// the sanitizer did:
//
//	drop:        gone(kept) holds (the value or item is removed), and the rest is kept
//	coerce:      the value is still there, differs from the one given and validates against the node
//	fallback:    the value is the node's x-fallback
//	drop-parent: gone(kept) holds for the containing object, and the rest is kept
type onInvalidCase struct {
	bad  func(a map[string]any) // makes the value invalid
	at   []any                  // the value's place in the answer and in the kept output
	gone func(kept map[string]any) bool
	rest []any // a place in the output that must survive
	// parse replaces Parse where the field is not stored as given (the retrieval ledger).
	parse func(a map[string]any) map[string]any
}

func TestEveryConstrainedNodeStatesWhatHappensToAnInvalidValue(t *testing.T) {
	root := schemaDoc(t)
	cases := onInvalidCases(t)
	seen := map[string]bool{}
	for _, n := range schemaNodes(root) {
		cls, has := n.node["x-on-invalid"].(string)
		if constrained(root, n.node) && !has {
			t.Errorf("%s is constrained and has no x-on-invalid", n.path)
		}
		if !has {
			if _, ok := n.node["x-fallback"]; ok {
				t.Errorf("%s has x-fallback without x-on-invalid", n.path)
			}
			continue
		}
		seen[n.path] = true
		if !contains(onInvalidClasses, cls) {
			t.Errorf("%s: x-on-invalid %q is none of %v", n.path, cls, onInvalidClasses)
		}
		fb, hasFB := n.node["x-fallback"].(string)
		switch {
		case cls == "fallback" && !hasFB:
			t.Errorf("%s: fallback without x-fallback", n.path)
		case cls != "fallback" && hasFB:
			t.Errorf("%s: x-fallback on %s", n.path, cls)
		case cls == "fallback":
			if enum := strs(n.node["enum"]); !contains(enum, fb) {
				t.Errorf("%s: x-fallback %q is not in its enum %v", n.path, fb, enum)
			}
		}
		c, ok := cases[n.path]
		if !ok {
			t.Errorf("%s has x-on-invalid and no boundary case", n.path)
			continue
		}
		t.Run(n.path, func(t *testing.T) {
			a := deep(t, fullAnswer())
			c.bad(a)
			given, _ := lookup(jsonRound(t, a), c.at...)
			var out map[string]any
			if c.parse != nil {
				out = c.parse(a)
			} else {
				_, v2 := Parse(answerText(t, a), nil)
				out = jsonRound(t, forSchema(v2)).(map[string]any)
			}
			kept, present := lookup(out, c.at...)
			if c.rest != nil {
				if _, ok := lookup(out, c.rest...); !ok {
					t.Errorf("the rest of the answer (%v) was not kept: %v", c.rest, out)
				}
			}
			switch cls {
			case "drop", "drop-parent":
				if !c.gone(out) {
					t.Errorf("%s: the sanitizer did not drop (given %v)\n kept %v", cls, given, kept)
				}
			case "coerce":
				if !present || sameJSON(given, kept) {
					t.Errorf("coerce: the value must be kept and changed; given %v, kept %v (present %v)", given, kept, present)
				} else if err := compileSchema(t, n.pointer).Validate(jsonValue(t, kept)); err != nil {
					t.Errorf("coerce: the converted value %v does not validate: %v", kept, err)
				}
			case "fallback":
				if !present || kept != fb {
					t.Errorf("fallback: kept %v (present %v), want x-fallback %q", kept, present, fb)
				}
			}
		})
	}
	for p := range cases {
		if !seen[p] {
			t.Errorf("boundary case for %s, which has no x-on-invalid", p)
		}
	}
}

func onInvalidCases(t *testing.T) map[string]onInvalidCase {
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
	text := func(top string, item int, field string) onInvalidCase {
		return onInvalidCase{
			bad:  func(a map[string]any) { setAt(t, a, long(4097), top, item, field) },
			at:   []any{top, item, field},
			rest: []any{top, item},
		}
	}
	action := func(field string, bad any) onInvalidCase {
		return onInvalidCase{
			bad:  func(a map[string]any) { setAt(t, a, bad, "howToFix", "applyAction", field) },
			at:   []any{"howToFix", "applyAction", field},
			gone: absent("howToFix", "applyAction"),
			rest: []any{"howToFix", "apply"},
		}
	}
	script := func(field string) onInvalidCase {
		return onInvalidCase{
			bad:  func(a map[string]any) { setAt(t, a, long(16385), "howToFix", field) },
			at:   []any{"howToFix", field},
			gone: absent("howToFix"),
			rest: []any{"rootCause"},
		}
	}
	oe := func(field string, bad any) onInvalidCase {
		return onInvalidCase{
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
	return map[string]onInvalidCase{
		"analyzedResources": {
			bad: func(a map[string]any) { a["analyzedResources"] = named(65) }, at: []any{"analyzedResources"},
			gone: lenIs(64, "analyzedResources"), rest: []any{"sources"},
		},
		"analyzedResources[].gvr":         text("analyzedResources", 0, "gvr"),
		"analyzedResources[].name":        text("analyzedResources", 0, "name"),
		"analyzedResources[].namespace":   text("analyzedResources", 0, "namespace"),
		"analyzedResources[].whatWasRead": text("analyzedResources", 0, "whatWasRead"),
		"sources": {
			bad: func(a map[string]any) { a["sources"] = srcList(65); a["reasoningTrace"] = []any{} }, at: []any{"sources"},
			gone: lenIs(64, "sources"), rest: []any{"rootCause"},
		},
		"sources[].type": {
			bad: func(a map[string]any) { setAt(t, a, "pods", "sources", 0, "type") }, at: []any{"sources", 0, "type"},
		},
		"sources[].ref":     text("sources", 0, "ref"),
		"sources[].excerpt": text("sources", 0, "excerpt"),
		"retrieval": {
			parse: retrieval,
			bad: func(a map[string]any) {
				a["retrieval"] = many(65, func(i int) any { return map[string]any{"scope": fmt.Sprint("s", i)} })
			},
			at: []any{"retrieval"}, gone: lenIs(64, "retrieval"),
		},
		"retrieval[].source": {
			parse: retrieval, at: []any{"retrieval", 0, "source"},
			bad: func(a map[string]any) { a["retrieval"] = []any{map[string]any{"source": "zzz", "scope": "zzz"}} },
		},
		"retrieval[].outcome": {
			parse: retrieval, at: []any{"retrieval", 0, "outcome"},
			bad: func(a map[string]any) { a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": "zzz"}} },
		},
		"retrieval[].scope": {
			parse: retrieval, at: []any{"retrieval", 0, "scope"},
			bad: func(a map[string]any) {
				a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": "empty", "scope": long(4097)}}
			},
		},
		"retrieval[].detail": {
			parse: retrieval, at: []any{"retrieval", 0, "detail"},
			bad: func(a map[string]any) {
				a["retrieval"] = []any{map[string]any{"source": "k8s", "outcome": "empty", "detail": long(4097)}}
			},
		},
		"missingContext": {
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
		"missingContext[]": {
			bad: func(a map[string]any) { a["missingContext"] = []any{long(4097)} }, at: []any{"missingContext", 0},
		},
		"assumptions": {
			bad: func(a map[string]any) { a["assumptions"] = strList(65) }, at: []any{"assumptions"},
			gone: lenIs(64, "assumptions"), rest: []any{"rootCause"},
		},
		"assumptions[]": {
			bad: func(a map[string]any) { a["assumptions"] = []any{long(4097)} }, at: []any{"assumptions", 0},
		},
		"reasoningTrace": {
			bad: func(a map[string]any) {
				a["reasoningTrace"] = many(65, func(i int) any { return map[string]any{"step": i + 1, "statement": "s", "evidenceRefs": []any{0}} })
			},
			at: []any{"reasoningTrace"}, gone: lenIs(64, "reasoningTrace"), rest: []any{"rootCause"},
		},
		"reasoningTrace[].step": {
			bad: func(a map[string]any) { setAt(t, a, 0, "reasoningTrace", 0, "step") }, at: []any{"reasoningTrace", 0, "step"},
		},
		"reasoningTrace[].statement": text("reasoningTrace", 0, "statement"),
		"reasoningTrace[].evidenceRefs": {
			bad: func(a map[string]any) {
				setAt(t, a, many(33, func(i int) any { return i % 2 }), "reasoningTrace", 0, "evidenceRefs")
			},
			at: []any{"reasoningTrace", 0, "evidenceRefs"}, gone: lenIs(32, "reasoningTrace", 0, "evidenceRefs"), rest: []any{"reasoningTrace", 0, "statement"},
		},
		"reasoningTrace[].evidenceRefs[]": {
			bad: func(a map[string]any) { setAt(t, a, []any{-1, 1}, "reasoningTrace", 0, "evidenceRefs") },
			at:  []any{"reasoningTrace", 0, "evidenceRefs", 0}, gone: lenIs(1, "reasoningTrace", 0, "evidenceRefs"),
			rest: []any{"reasoningTrace", 0, "statement"},
		},
		"rootCause.statement": {
			bad: func(a map[string]any) { setAt(t, a, long(4097), "rootCause", "statement") }, at: []any{"rootCause", "statement"},
		},
		"rootCause.confidence": {
			bad: func(a map[string]any) { setAt(t, a, 1.5, "rootCause", "confidence") }, at: []any{"rootCause", "confidence"},
		},
		"rootCause.category": {
			bad: func(a map[string]any) { setAt(t, a, "weather", "rootCause", "category") }, at: []any{"rootCause", "category"},
		},
		"rootCause.owner": {
			bad: func(a map[string]any) { setAt(t, a, "martian", "rootCause", "owner") }, at: []any{"rootCause", "owner"},
		},
		"rootCause.ownerEvidence": {
			bad: func(a map[string]any) {
				a["rootCause"].(map[string]any)["ownerEvidence"] = many(9, func(i int) any {
					return map[string]any{"kind": "log", "ref": fmt.Sprintf("v1/Pod/shop/p%d", i), "note": "n"}
				})
			},
			at: []any{"rootCause", "ownerEvidence"}, gone: lenIs(8, "rootCause", "ownerEvidence"), rest: []any{"rootCause", "owner"},
		},
		"rootCause.ownerEvidence[].kind": oe("kind", "bogus"),
		"rootCause.ownerEvidence[].ref":  oe("ref", long(513)),
		"rootCause.ownerEvidence[].note": {
			bad: func(a map[string]any) { setAt(t, a, long(301), "rootCause", "ownerEvidence", 0, "note") },
			at:  []any{"rootCause", "ownerEvidence", 0, "note"},
		},
		"howToFix": {
			bad: func(a map[string]any) { delete(a["howToFix"].(map[string]any), "precondition") }, at: []any{"howToFix"},
			gone: absent("howToFix"), rest: []any{"rootCause"},
		},
		"howToFix.precondition": script("precondition"),
		"howToFix.apply":        script("apply"),
		"howToFix.verify":       script("verify"),
		"howToFix.rollback": {
			bad: func(a map[string]any) { setAt(t, a, long(16385), "howToFix", "rollback") }, at: []any{"howToFix", "rollback"},
			gone: absent("howToFix", "rollback"), rest: []any{"howToFix", "apply"},
		},
		"howToFix.applyAction": {
			bad: func(a map[string]any) { delete(a["howToFix"].(map[string]any)["applyAction"].(map[string]any), "name") },
			at:  []any{"howToFix", "applyAction"}, gone: absent("howToFix", "applyAction"), rest: []any{"howToFix", "apply"},
		},
		"howToFix.applyAction.verb":       action("verb", "put"),
		"howToFix.applyAction.apiVersion": action("apiVersion", "apps/V1"),
		"howToFix.applyAction.resource":   action("resource", "Deployments"),
		"howToFix.applyAction.name":       action("name", "Web"),
		"howToFix.applyAction.namespace":  action("namespace", "Shop"),
	}
}
