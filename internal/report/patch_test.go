package report

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	oldApply  = "#!/usr/bin/env bash\n# pin chart 1.1.10\ntrue\n"
	newApply  = "#!/usr/bin/env bash\n# pin chart 1.1.11\ntrue\n"
	oldVerify = "#!/usr/bin/env bash\nexit 0\n"
	newVerify = "#!/usr/bin/env bash\n# 0 fixed, 1 not fixed, 2 unknown\nexit 0\n"

	oldRollback = "#!/usr/bin/env bash\n# back to chart 1.1.8\ntrue\n"
	newRollback = "#!/usr/bin/env bash\n# back to chart 1.1.9\ntrue\n"
)

func action(name string) map[string]any {
	return map[string]any{"verb": "delete", "apiVersion": "v1", "resource": "pods", "namespace": "shop", "name": name}
}

func fenced(v any) string {
	j, _ := json.Marshal(v)
	return "```json\n" + string(j) + "\n```"
}

// first is an answer with prose and a report whose howToFix has an applyAction when withAction.
func first(withAction bool) string {
	fix := map[string]any{"precondition": "exit 1\n", "apply": oldApply, "verify": oldVerify}
	if withAction {
		fix["applyAction"] = action("web-1")
	}
	return "## Cause\nthe chart is missing <here> & there\n\n" + fenced(map[string]any{
		"rootCause": map[string]any{"statement": "chart 1.1.9 is missing", "confidence": 0.8},
		"howToFix":  fix,
	}) + "\n\nAfterwards."
}

// firstWithRollback is an answer whose howToFix has a rollback and no applyAction.
func firstWithRollback() string {
	return "## Cause\n\n" + fenced(map[string]any{
		"rootCause": map[string]any{"statement": "chart 1.1.9 is missing", "confidence": 0.8},
		"howToFix":  map[string]any{"precondition": "exit 1\n", "apply": oldApply, "verify": oldVerify, "rollback": oldRollback},
	})
}

func fixOf(t *testing.T, answer string) (string, map[string]any) {
	t.Helper()
	prose, v2 := Parse(answer, nil)
	fix, ok := v2["howToFix"].(map[string]any)
	if !ok {
		t.Fatalf("no howToFix in %q", answer)
	}
	return prose, fix
}

// The patched fields change and everything else of the first report stays.
// MUTATION: dropping the copy of the first howToFix, or of the block's other keys, fails this.
func TestPatchChangesOnlyWhatItHolds(t *testing.T) {
	merged, changed, err := Patch(first(true), fenced(map[string]any{"verify": newVerify}), []string{"verify"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(changed, []string{"verify"}) {
		t.Errorf("changed %v", changed)
	}
	wasProse, was := fixOf(t, first(true))
	prose, fix := fixOf(t, merged)
	if fix["verify"] != newVerify || fix["apply"] != was["apply"] || fix["precondition"] != was["precondition"] || fix["applyAction"] == nil {
		t.Errorf("howToFix %v", fix)
	}
	if prose != wasProse {
		t.Errorf("prose %q, was %q", prose, wasProse)
	}
	if _, v2 := Parse(merged, nil); v2["rootCause"] == nil {
		t.Error("the root cause is gone")
	}
}

// apply changes together with applyAction, which may also be removed with null.
// MUTATION: not writing a patched applyAction, or keeping it on null, fails this.
func TestPatchChangesApplyWithItsAction(t *testing.T) {
	asked := []string{"apply", "applyAction"}
	merged, changed, err := Patch(first(true), fenced(map[string]any{"apply": newApply, "applyAction": action("web-2")}), asked)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(changed, []string{"apply", "applyAction"}) {
		t.Errorf("changed %v", changed)
	}
	_, fix := fixOf(t, merged)
	if fix["apply"] != newApply || fix["applyAction"].(map[string]any)["name"] != "web-2" {
		t.Errorf("howToFix %v", fix)
	}
	merged, _, err = Patch(first(true), fenced(map[string]any{"apply": newApply, "applyAction": nil}), asked)
	if err != nil {
		t.Fatal(err)
	}
	if _, fix = fixOf(t, merged); fix["applyAction"] != nil || fix["apply"] != newApply {
		t.Errorf("howToFix %v", fix)
	}
	// With no applyAction there is none to keep in step.
	if _, _, err = Patch(first(false), fenced(map[string]any{"apply": newApply}), asked); err != nil {
		t.Errorf("without an applyAction: %v", err)
	}
}

// An applyAction changes together with apply, which may be repeated as it is; its removal needs no
// apply.
// MUTATION: refusing a repeated apply, or a removal, fails this; taking an applyAction alone fails
// TestPatchRefusals.
func TestPatchChangesAnActionWithItsApply(t *testing.T) {
	asked := []string{"apply", "applyAction"}
	merged, changed, err := Patch(first(true), fenced(map[string]any{"apply": oldApply, "applyAction": action("web-2")}), asked)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(changed, []string{"applyAction"}) {
		t.Errorf("changed %v", changed)
	}
	if _, fix := fixOf(t, merged); fix["apply"] != oldApply || fix["applyAction"].(map[string]any)["name"] != "web-2" {
		t.Errorf("howToFix %v", fix)
	}
	for name, none := range map[string]any{"null": nil, "an empty object": map[string]any{}} {
		merged, _, err = Patch(first(true), fenced(map[string]any{"applyAction": none}), asked)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, fix := fixOf(t, merged); fix["applyAction"] != nil || fix["apply"] != oldApply {
			t.Errorf("%s: howToFix %v", name, fix)
		}
	}
}

// apply changes together with the rollback that undoes it, which may be repeated as it is.
// MUTATION: refusing a repeated rollback, or asking for one the first answer has not, fails this.
func TestPatchChangesApplyWithItsRollback(t *testing.T) {
	asked := []string{"apply", "applyAction", "rollback"}
	for name, c := range map[string]struct {
		first    string
		patch    map[string]any
		rollback any
	}{
		"changed":              {firstWithRollback(), map[string]any{"apply": newApply, "rollback": newRollback}, newRollback},
		"repeated":             {firstWithRollback(), map[string]any{"apply": newApply, "rollback": oldRollback}, oldRollback},
		"none before or now":   {first(false), map[string]any{"apply": newApply}, nil},
		"none before, one now": {first(false), map[string]any{"apply": newApply, "rollback": newRollback}, newRollback},
	} {
		t.Run(name, func(t *testing.T) {
			merged, _, err := Patch(c.first, fenced(c.patch), asked)
			if err != nil {
				t.Fatal(err)
			}
			if _, fix := fixOf(t, merged); fix["apply"] != newApply || fix["rollback"] != c.rollback {
				t.Errorf("howToFix %v", fix)
			}
		})
	}
}

// Every refusal names the field and the rule, and quotes no value.
// MUTATION: removing any one check of Patch fails its case.
func TestPatchRefusals(t *testing.T) {
	const secret = "s3cr3t-value"
	all := FixFields
	for _, c := range []struct {
		name, first, patch string
		asked              []string
		want               PatchError
	}{
		{"apply without its applyAction", first(true), fenced(map[string]any{"apply": newApply}), all,
			PatchError{"applyAction", "not given although apply changes"}},
		{"apply without its rollback", firstWithRollback(), fenced(map[string]any{"apply": newApply}), all,
			PatchError{"rollback", "not given although apply changes"}},
		{"an applyAction without its apply", first(true), fenced(map[string]any{"applyAction": action("web-2")}), all,
			PatchError{"apply", "not given although applyAction changes"}},
		{"a first applyAction without apply", first(false), fenced(map[string]any{"applyAction": action("web-2")}), all,
			PatchError{"apply", "not given although applyAction changes"}},
		{"a field not asked for", first(true), fenced(map[string]any{"verify": newVerify, "precondition": "exit 0 # " + secret}), []string{"verify"},
			PatchError{"precondition", "changed, and no change to it was asked for"}},
		{"an applyAction not asked for", first(true), fenced(map[string]any{"applyAction": nil}), []string{"verify"},
			PatchError{"applyAction", "changed, and no change to it was asked for"}},
		{"a key of the report", first(true), fenced(map[string]any{"verify": newVerify, secret: "x"}), all,
			PatchError{"answer", "a key that is not a howToFix field"}},
		{"a howToFix wrapper", first(true), fenced(map[string]any{"howToFix": map[string]any{"verify": newVerify}}), all,
			PatchError{"answer", "a key that is not a howToFix field"}},
		{"no object", first(true), "The fix is to change " + secret, all, PatchError{"answer", "not exactly one fenced json block"}},
		{"two blocks", first(true), fenced(map[string]any{"verify": newVerify}) + "\n" + fenced(map[string]any{}), all,
			PatchError{"answer", "not exactly one fenced json block"}},
		{"a list", first(true), fenced([]any{secret}), all, PatchError{"answer", "the block is not a JSON object"}},
		{"an empty object", first(true), fenced(map[string]any{}), all, PatchError{"answer", "the object is empty"}},
		{"a blank script", first(true), fenced(map[string]any{"verify": " "}), all, PatchError{"verify", "missing"}},
		{"a list of lines", first(true), fenced(map[string]any{"verify": []any{secret}}), all, PatchError{"verify", "not a text"}},
		{"too long", first(true), fenced(map[string]any{"verify": strings.Repeat("a", scriptMaxChars+1)}), all,
			PatchError{"verify", "over 16384 characters"}},
		{"an applyAction that is a text", first(true), fenced(map[string]any{"applyAction": secret}), all,
			PatchError{"applyAction", "neither an object nor null"}},
		{"an unusable applyAction", first(true), fenced(map[string]any{"applyAction": map[string]any{"verb": secret}}), all,
			PatchError{"applyAction", "verb (12 characters) is not one of patch, create, delete"}},
		{"a first answer without a report", "prose " + secret, fenced(map[string]any{"verify": newVerify}), all,
			PatchError{"report", "the first answer holds none"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			merged, _, err := Patch(c.first, c.patch, c.asked)
			var pe *PatchError
			if !errors.As(err, &pe) || *pe != c.want {
				t.Fatalf("error %v, want %v", err, &c.want)
			}
			if merged != "" || strings.Contains(err.Error(), secret) {
				t.Errorf("merged %q, error %q", merged, err)
			}
		})
	}
}

// A field repeated as it is changes nothing, asked for or not.
func TestPatchMayRepeatAField(t *testing.T) {
	_, changed, err := Patch(first(true), fenced(map[string]any{"verify": newVerify, "apply": oldApply, "applyAction": action("web-1")}), []string{"verify"})
	if err != nil || !slices.Equal(changed, []string{"verify"}) {
		t.Errorf("changed %v, error %v", changed, err)
	}
}
