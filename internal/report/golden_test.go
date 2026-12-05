package report

import (
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/golden"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// TestParseMatchesPython holds Parse to the Python implementation's output on the inputs its test
// suite passed and on seeded random ones (hack/golden/generate.py).
func TestParseMatchesPython(t *testing.T) {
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
		prose, v2 := Parse(text, ledger)
		wantProse, _ := c["prose"].(string)
		want := fittedToTheCRD(c["v2"])
		if nonFiniteConfidence(text) {
			wantProse = dropConfidence(want, wantProse)
		}
		if prose != wantProse {
			t.Errorf("case %d: prose\n got %q\nwant %q\ntext %q", i, prose, wantProse, text)
		}
		if d := golden.Diff(want, v2); d != "" {
			t.Errorf("case %d: fields (-python +go):\n%s\ntext %q", i, d, text)
		}
	}
}

// fittedToTheCRD is the Python implementation's fields with the one deliberate departure from it:
// the root cause's category is fitted to incident-provider 0.10.0's Incident CRD, an enum (see
// rootCause). The corpus inputs carry no owner, so no root cause gets one (not assessed). It edits
// the case in place: each test loads its own corpus.
func fittedToTheCRD(v any) any {
	v2, _ := v.(map[string]any)
	rc, ok := v2["rootCause"].(map[string]any)
	if !ok {
		return v
	}
	if c, ok := rc["category"].(string); ok {
		if contains(categories, strings.ToLower(c)) {
			rc["category"] = strings.ToLower(c)
		} else {
			rc["category"] = categoryOther
		}
	}
	return v2
}

// nonFiniteConfidence says the answer's last usable block gives rootCause.confidence as a NaN or an
// infinity (a number, or a string such as "inf" or "1e999"). The Python implementation clamped an
// infinity to 0 or 1 and kept "nan"; Parse deliberately drops them (a departure from the corpus,
// like the category fit above), so the expected fields lose the confidence.
func nonFiniteConfidence(text string) bool {
	for _, c := range candidateBlocks(pyfmt.Strip(text)) {
		rc, _ := c.data["rootCause"].(map[string]any)
		if _, usable := obj(rc, "statement")["statement"]; !usable {
			continue
		}
		var f float64
		switch x := rc["confidence"].(type) {
		case string:
			f, _ = pyfmt.Float(pyfmt.Strip(x))
		case float64:
			f = x
		default:
			if n, ok := x.(interface{ String() string }); ok {
				f, _ = pyfmt.Float(n)
			}
		}
		return math.IsNaN(f) || math.IsInf(f, 0)
	}
	return false
}

// boundedSentence is the banner's "Confidence bounded to 0.4 (the analysis declared 1)." clause,
// which exists only when a confidence was declared.
var boundedSentence = regexp.MustCompile(` Confidence bounded to [0-9.]+ \(the analysis declared [^)]*\)\.`)

// dropConfidence removes what the dropped confidence takes with it from the expected output: the
// root cause's confidence, the evidence's declaredConfidence and the banner's bounded-to clause.
func dropConfidence(v any, prose string) string {
	v2, _ := v.(map[string]any)
	if rc, ok := v2["rootCause"].(map[string]any); ok {
		delete(rc, "confidence")
	}
	if ev, ok := v2["evidence"].(map[string]any); ok {
		delete(ev, "declaredConfidence")
	}
	return boundedSentence.ReplaceAllString(prose, "")
}
