package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// A correction patch holds the howToFix fields a corrected answer changes, and nothing else of the
// report. It is merged into the first answer's structured block, and the result is parsed and
// checked as any answer is. It is taken whole or not at all.

// FixFields are the howToFix fields, the only ones a correction patch may hold.
var FixFields = []string{"precondition", "apply", "verify", howToFixRollback, howToFixAction}

// PatchError is why a patch is not used: the field and the rule it breaks. It quotes no value.
type PatchError struct{ Field, Rule string }

func (e *PatchError) Error() string { return e.Field + ": " + e.Rule }

// Patchable says first holds a structured block a patch can be merged into.
func Patchable(first string) bool {
	_, ok := reportBlock(pyfmt.Strip(first))
	return ok
}

// Patch is first, an agent's answer, with the howToFix fields of patch, the agent's next answer,
// put into its structured block, and the names of the fields that differ. asked are the fields the
// agent was asked to correct: any other may be repeated as it is, and not changed. An apply that
// changes while there is an applyAction must come with one (or null, which removes it), so that the
// two do not make different changes. The error is a *PatchError.
func Patch(first, patch string, asked []string) (string, []string, error) {
	text := pyfmt.Strip(first)
	c, ok := reportBlock(text)
	if !ok {
		return "", nil, &PatchError{"report", "the first answer holds none"}
	}
	blocks := fencedBlocks(patch)
	if len(blocks) != 1 || (blocks[0].lang != "" && blocks[0].lang != "json") {
		return "", nil, &PatchError{"answer", "not exactly one fenced json block"}
	}
	v, err := pyfmt.Decode([]byte(blocks[0].body))
	fields, isObject := v.(map[string]any)
	if err != nil || !isObject {
		return "", nil, &PatchError{"answer", "the block is not a JSON object"}
	}
	if len(fields) == 0 {
		return "", nil, &PatchError{"answer", "the object is empty"}
	}
	for k := range fields {
		if !slices.Contains(FixFields, k) {
			// The key is the agent's own text: it is not named.
			return "", nil, &PatchError{"answer", "a key that is not a howToFix field"}
		}
	}
	old, _ := c.data["howToFix"].(map[string]any)
	fix := map[string]any{}
	for k, v := range old {
		fix[k] = v
	}
	var changed []string
	for _, k := range FixFields {
		value, given := fields[k]
		if !given {
			continue
		}
		var same bool
		if k == howToFixAction {
			if _, isObj := value.(map[string]any); value != nil && !isObj {
				return "", nil, &PatchError{k, "neither an object nor null"}
			}
			if _, why := applyAction(value); why != "" {
				return "", nil, &PatchError{k, why}
			}
			same = bytes.Equal(actionJSON(old[k]), actionJSON(value))
		} else {
			if _, isText := value.(string); !isText {
				return "", nil, &PatchError{k, "not a text"}
			}
			now, why := script(value)
			if why != "" {
				return "", nil, &PatchError{k, why}
			}
			was, _ := script(old[k])
			same = now == was
		}
		if same {
			continue
		}
		if !slices.Contains(asked, k) {
			return "", nil, &PatchError{k, "changed, and no change to it was asked for"}
		}
		changed = append(changed, k)
		if value == nil {
			delete(fix, k)
		} else {
			fix[k] = value
		}
	}
	if _, given := fields[howToFixAction]; !given && slices.Contains(changed, "apply") && actionJSON(old[howToFixAction]) != nil {
		return "", nil, &PatchError{howToFixAction, "not given although apply changes"}
	}
	data := map[string]any{}
	for k, v := range c.data {
		data[k] = v
	}
	data["howToFix"] = fix
	body, err := json.Marshal(data)
	if err != nil {
		return "", nil, &PatchError{"report", fmt.Sprintf("it cannot be written again (%T)", err)}
	}
	return text[:c.block.start] + "```json\n" + string(body) + "\n```" + text[c.block.end:], changed, nil
}

// actionJSON is an applyAction to compare by, nil for none (absent, null or an empty object).
func actionJSON(v any) []byte {
	if v == nil || isEmptyDict(v) {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}
