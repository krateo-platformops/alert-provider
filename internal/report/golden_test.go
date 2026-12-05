package report

import (
	"encoding/json"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/golden"
)

// The deliberate departures from the Python implementation's output, as the corpus names them
// (testdata/README.md). The corpus holds the expected output of the CURRENT behavior; a case that
// departs from the Python output says why and keeps what Python gave under "python".
const (
	departCategory  = "rootCause.category fitted to the Incident CRD enum (lowercased, or other)"
	departNonFinite = "non-finite rootCause.confidence dropped (Python clamped an infinity and kept nan)"
)

// documentedDepartures is the set of departures, and how many corpus cases carry each. The set is
// closed: a case with any other departure, or a count that moved, fails the test, so a new
// departure is a deliberate, documented change to the corpus and to this table.
var documentedDepartures = map[string]int{
	departCategory:                          247,
	departNonFinite:                         11,
	departCategory + "; " + departNonFinite: 21,
}

// TestParseMatchesTheCorpus holds Parse to the expected output recorded in testdata/parse.json.gz:
// the Python implementation's output on the inputs its test suite passed and on seeded random ones
// (hack/golden/generate.py), with the documented departures applied. Expectations are read from
// the file alone.
func TestParseMatchesTheCorpus(t *testing.T) {
	departures := map[string]int{}
	for i, c := range golden.Load(t, "testdata/parse.json.gz") {
		for k := range c {
			switch k {
			case "text", "ledger", "prose", "v2", "departure", "python":
			default:
				t.Errorf("case %d: unknown field %q", i, k)
			}
		}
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
		prose, v2 := Parse(text, ledger)
		wantProse, _ := c["prose"].(string)
		if prose != wantProse {
			t.Errorf("case %d: prose\n got %q\nwant %q\ntext %q", i, prose, wantProse, text)
		}
		if d := golden.Diff(c["v2"], v2); d != "" {
			t.Errorf("case %d: fields (-want +go):\n%s\ntext %q", i, d, text)
		}

		// A departure is named and keeps what the Python implementation gave, and the other way
		// round: a case that carries Python's output differs from it.
		departure, hasDeparture := c["departure"].(string)
		py, hasPython := c["python"].(map[string]any)
		if hasDeparture != hasPython {
			t.Errorf("case %d: departure (%v) and python (%v) go together", i, hasDeparture, hasPython)
			continue
		}
		if !hasDeparture {
			continue
		}
		departures[departure]++
		pyProse, _ := py["prose"].(string)
		if _, ok := py["v2"]; !ok {
			t.Errorf("case %d: python has no v2", i)
		}
		if pyProse == wantProse && golden.Diff(py["v2"], c["v2"]) == "" {
			t.Errorf("case %d: departs from Python (%q) and gives the same output", i, departure)
		}
	}
	for reason, n := range departures {
		if _, ok := documentedDepartures[reason]; !ok {
			t.Errorf("%d cases depart for an undocumented reason: %q", n, reason)
		}
	}
	for reason, want := range documentedDepartures {
		if departures[reason] != want {
			t.Errorf("departure %q: %d cases, documented %d", reason, departures[reason], want)
		}
	}
}

// The departures touch the fields they name and no other: in a departing case, what Python gave
// and what the corpus expects agree outside rootCause.category, rootCause.confidence and the
// evidence's declaredConfidence.
func TestOnlyTheDocumentedFieldsDepart(t *testing.T) {
	strip := func(v any) any {
		b, _ := json.Marshal(v)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if rc, ok := m["rootCause"].(map[string]any); ok {
			delete(rc, "category")
			delete(rc, "confidence")
		}
		if ev, ok := m["evidence"].(map[string]any); ok {
			delete(ev, "declaredConfidence")
		}
		return m
	}
	for i, c := range golden.Load(t, "testdata/parse.json.gz") {
		py, ok := c["python"].(map[string]any)
		if !ok {
			continue
		}
		if d := golden.Diff(strip(py["v2"]), strip(c["v2"])); d != "" {
			t.Errorf("case %d: fields other than category, confidence and declaredConfidence depart from Python:\n%s", i, d)
		}
	}
}
