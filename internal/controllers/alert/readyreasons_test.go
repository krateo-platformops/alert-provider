package alert

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	plconditions "github.com/krateo-platformops/plumbing/conditions"
)

type readyReasonRow struct {
	Reason   string `json:"reason"`
	Type     string `json:"type"`
	Status   string `json:"status"`
	Writer   string `json:"writer"`
	ClearsBy string `json:"clearsBy"`
}

// docs/ready-reasons.json declares the Ready reasons alert-provider constructs itself: the shape
// the platform's reason registry reads, and every reason refuse() writes.
func TestReadyReasonsFile(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/ready-reasons.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f struct {
		SchemaVersion int              `json:"schemaVersion"`
		Writer        string           `json:"writer"`
		Reasons       []readyReasonRow `json:"reasons"`
	}
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	eq(t, "schemaVersion", f.SchemaVersion, 1)
	eq(t, "writer", f.Writer, "alert-provider")
	have := map[string]bool{}
	for _, r := range f.Reasons {
		eq(t, r.Reason+" type", r.Type, "Ready")
		eq(t, r.Reason+" writer", r.Writer, "alert-provider")
		eq(t, r.Reason+" clearsBy present iff status is not True", r.ClearsBy != "", r.Status != "True")
		have[r.Reason] = true
	}
	// refuse() is the only code here that builds a Ready condition of its own.
	if !have[string(plconditions.ReasonBlockedUntilSpecChange)] {
		t.Fatal("refuse()'s reason BlockedUntilSpecChange is not in docs/ready-reasons.json")
	}
	eq(t, "rows", len(f.Reasons), 1)
}
