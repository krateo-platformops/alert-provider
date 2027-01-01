// Package compare is the incident comparison: which open Incident of an alert, if any, covers the
// alert's firing now? The writer asks it in one LLM call over all the alert's open, analyzed
// incidents, on a firing whose incidents changed or whose records hold one the last answered
// comparison did not see; any other firing keeps that comparison's verdict. This package owns both
// sides of that exchange so they cannot drift:
//
//   - System and Prompt: the alert, the records it matches now, and each incident's root cause and
//     howToFix scripts;
//   - ParseVerdict: the answer's {"match": <incident number> | null, "reason": str} object, or
//     ErrNoVerdict.
//
// Incidents are numbered in the prompt, not named: the gateway's PhoneNumber guard masks the
// timestamp in an incident's name, so the model could not repeat it.
package compare

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

const (
	// DefaultMaxCandidates is how many of the newest open incidents one comparison weighs; older
	// ones never take a firing through the comparison. Measured on an own model (24 December, 56
	// calls): with ten open incidents the call took 39 s without scripts and 141 s with them.
	DefaultMaxCandidates = 10
	maxRows              = 20 // record groups quoted, the most frequent first
	rowChars             = 300
	descriptionChars     = 1000
	reasonChars          = 300
	// MaxWhere is how many characters of an alert's condition a prompt quotes (see ShortWhere).
	MaxWhere = 6000
)

// ShortWhere is the condition as a prompt quotes it, and what the prompt says after it. A condition
// of at most MaxWhere characters is quoted whole and nothing is said. Of a longer one the beginning and
// the end are quoted, half each: a condition often begins with what it leaves out and ends with the
// text it looks for. The note says that the middle is missing, since such a text is no query to run.
// Only the text for the model is short; HyperDX and the Alert keep the whole condition.
func ShortWhere(where string) (text, note string) {
	r := []rune(where)
	if len(r) <= MaxWhere {
		return where, ""
	}
	const half = MaxWhere / 2
	return string(r[:half]) + " … " + string(r[len(r)-half:]), fmt.Sprintf(" (the first %d and the last %d of %d characters; "+
		"the middle is left out here, so do not run it as it stands: the whole condition is spec.where of the Alert)", half, half, len(r))
}

// RowGroup is one HyperDX groupBy expression: a line per distinct record, naming its object. A k8s
// event names its involvedObject, reason and message; any other log only its service and pod, so
// the groups stay as few as the pods. HyperDX nulls a group whose expression holds `[` or `=`,
// hence arrayElement and equals.
const RowGroup = "if(equals(arrayElement(ResourceAttributes, 'telemetry.source'), 'k8s-events'), " +
	"concat(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), ' ', " +
	"JSONExtractString(Body, 'object', 'involvedObject', 'name'), ' in namespace ', " +
	"JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), ': ', " +
	"JSONExtractString(Body, 'object', 'reason'), ' ', " +
	"JSONExtractString(Body, 'object', 'message')), " +
	"concat('service ', ServiceName, ' in namespace ', arrayElement(ResourceAttributes, 'k8s.namespace.name'), ', pod ', " +
	"arrayElement(ResourceAttributes, 'k8s.pod.name')))"

// TraceRowGroup is RowGroup for a traces Alert: a line per distinct span, naming its service,
// namespace, span name and status, so the groups stay as few as the operations that fail. Every label
// names its workload the same way, "service cart in namespace mobile" or "Pod cart-x in namespace
// mobile", so the model and WorkloadOf read the same thing.
const TraceRowGroup = "concat('service ', ServiceName, ' in namespace ', arrayElement(ResourceAttributes, 'k8s.namespace.name'), ': ', " +
	"SpanName, ' ', StatusCode, ' ', StatusMessage)"

// Traces is the Alert source whose rows are spans; any other reads log records.
const Traces = "traces"

// GroupOf is the groupBy expression of an Alert reading source.
func GroupOf(source string) string {
	if source == Traces {
		return TraceRowGroup
	}
	return RowGroup
}

// Records is what an Alert reading source counts, as a prompt names it.
func Records(source string) string {
	if source == Traces {
		return "spans"
	}
	return "log records"
}

// System is the comparison's system message.
const System = "You deduplicate incidents of a Kubernetes platform's alerts. Given the records (log " +
	"records or trace spans) an alert matches now and its open incidents, name the incident whose " +
	"root cause produces those records, or none."

// NoVerdict is no usable answer: the call failed or was rate-limited, or it carried no verdict
// object.
type NoVerdict struct {
	Reason string
	// Err is what kept the verdict away, for a caller that has to know; nil when Reason says it all.
	Err error
}

func (e *NoVerdict) Error() string { return e.Reason }

func (e *NoVerdict) Unwrap() error { return e.Err }

// IsNoVerdict says err is, or wraps, a NoVerdict.
func IsNoVerdict(err error) bool {
	var nv *NoVerdict
	return errors.As(err, &nv)
}

// Row is one distinct record the alert matches now and how many times it occurs.
type Row struct {
	Record string
	Count  int
}

// Alert is what the prompt says about the alert.
type Alert struct {
	Name          string
	DisplayName   string
	Where         string
	Interval      string
	Threshold     string // its Python str(); "1" when unset
	ThresholdType string
	Description   string
	// Runbook is the Alert's operator guidance, for the RCA prompt. Prompt leaves it out: whether
	// an incident's root cause produces these records is decided by the records and the
	// incidents, and guidance on how to respond says nothing about which incident caused them.
	Runbook string
	// Source is the Alert's spec.source: Traces, or empty (logs).
	Source string
}

func status(incident map[string]any) map[string]any {
	st, _ := incident["status"].(map[string]any)
	return st
}

// Comparable says an open incident has an analysis to compare a firing with: a root cause, or a
// report from an analysis that did not fail. An incident still Analyzing has neither, and a failed
// one (error set, no root cause) holds at most the failure's text in report.
func Comparable(incident map[string]any) bool {
	st := status(incident)
	if st["state"] == "Analyzing" {
		return false
	}
	rc, _ := st["rootCause"].(map[string]any)
	if pyfmt.Truthy(rc["statement"]) {
		return true
	}
	report, _ := st["report"].(string)
	return !pyfmt.Truthy(st["error"]) && pyfmt.Strip(report) != ""
}

// jwt is the same pattern the collectors redact. A record that holds a token must not carry it to
// the model: an alert that matches tokens quotes them on its second firing, the first comparison.
var jwt = regexp.MustCompile(`eyJ[A-Za-z0-9._-]{20,}`)

// Redacted is what a token reads as in a prompt.
const Redacted = "[REDACTED JWT]"

// cut is Python's str(text or "").strip() with tokens redacted, cut at limit characters with a
// marker. Redacting first means the limit cannot leave part of a token behind.
func cut(text any, limit int) string {
	s := ""
	if pyfmt.Truthy(text) {
		s = pyfmt.Str(text)
	}
	s = jwt.ReplaceAllString(pyfmt.Strip(s), Redacted)
	if pyfmt.Len(s) <= limit {
		return s
	}
	return pyfmt.Cut(s, limit) + " …(truncated)"
}

func get(m map[string]any, key, fallback string) string {
	if v, ok := m[key]; ok {
		return pyfmt.Str(v)
	}
	return fallback
}

func incidentBlock(number int, incident map[string]any) string {
	meta, _ := incident["metadata"].(map[string]any)
	st := status(incident)
	rc, _ := st["rootCause"].(map[string]any)
	var cause any = rc["statement"]
	if !pyfmt.Truthy(cause) {
		cause = st["report"]
	}
	lines := []string{
		fmt.Sprintf("### Incident %d (%s, opened %s)", number, get(st, "state", "?"), get(meta, "creationTimestamp", "?")),
		"Root cause: " + cut(cause, descriptionChars),
	}
	if ws := WorkloadsOfIncident(incident); len(ws) > 0 {
		lines = append(lines, workloadsLine(ws, moreOfIncident(incident)))
	}
	// The scripts stay out: whether an incident's root cause produces the records is decided by the
	// cause, and each script added most of the call's time (see DefaultMaxCandidates).
	return strings.Join(lines, "\n")
}

func rowsText(rows []Row) string {
	if len(rows) == 0 {
		return "No record matches now."
	}
	var lines []string
	for i, r := range rows {
		if i == maxRows {
			break
		}
		lines = append(lines, fmt.Sprintf("- %d× %s", r.Count, cut(r.Record, rowChars)))
	}
	if len(rows) > maxRows {
		lines = append(lines, fmt.Sprintf("- … and %d more distinct records", len(rows)-maxRows))
	}
	return strings.Join(lines, "\n")
}

// Incidents is the prompt's incidents section, one block per incident in order: what the model
// reads of them.
func Incidents(incidents []map[string]any) string {
	blocks := make([]string, len(incidents))
	for i, inc := range incidents {
		blocks[i] = incidentBlock(i+1, inc)
	}
	return strings.Join(blocks, "\n\n")
}

// Instruction ends every prompt. It says "same" is the same workload in the same namespace, and what else can make it
// one: the incident's own root cause naming a cause that is shared, quoted. Decide holds the answer to it.
const Instruction = "Answer with only a JSON object: " +
	`{"match": <incident number>, "reason": "<one sentence>", "shared_cause": <phrase or null>}. ` +
	`"match" is the newest incident whose root cause produces any of these records, or null when none of them does. ` +
	"An incident matches only when it is about the same workload in the same namespace as the records (see its Workloads line): " +
	"another workload, or the same name in another namespace, is a different incident even when the error looks the same. " +
	"The one exception is an incident whose root cause names a cause shared by several workloads and that explains the " +
	`records: then copy that phrase, exactly as written in its root cause and without any workload or namespace name, into "shared_cause"; ` +
	`without that phrase, answer null for records of another workload.`

// Prompt is the user message for one firing: incidents are the open, analyzed ones, newest first;
// rows are the alert's records, the most frequent first. Generic: one prompt serves every alert.
func Prompt(a Alert, incidents []map[string]any, rows []Row) string {
	intent := ""
	if a.Description != "" {
		intent = " Its intent: " + a.Description + "."
	}
	name := a.DisplayName
	if name == "" {
		name = a.Name
	}
	interval, thresholdType := a.Interval, a.ThresholdType
	if interval == "" {
		interval = "5m"
	}
	if thresholdType == "" {
		thresholdType = "above"
	}
	where, note := ShortWhere(a.Where)
	return fmt.Sprintf("Alert \"%s\" counts the %s matching `%s`%s over the last %s and fires "+
		"when that count is %s %s.%s\n\n", name, Records(a.Source), where, note, interval, thresholdType, a.Threshold, intent) +
		"It fires now. The records it matches, by count:\n" + rowsText(rows) + "\n\n" +
		"Its open incidents, newest first:\n\n" +
		Incidents(incidents) +
		"\n\n" + Instruction
}

var fenced = regexp.MustCompile("(?s)```(?:json)?[ \t]*\r?\n(.*?)\r?\n?```")

// Answer is the model's verdict: the matched incident's name ("" for none), its reason and, for a match with another
// workload than the incident's, the shared cause it names.
type Answer struct{ Match, Reason, SharedCause string }

// ParseVerdict is ParseAnswer without the shared cause.
func ParseVerdict(text string, names []string) (string, string, error) {
	a, err := ParseAnswer(text, names)
	return a.Match, a.Reason, err
}

// ParseAnswer reads the answer's last fenced block, or the whole answer, that is a JSON object
// whose "match" is null or the number of one of names, in prompt order. It returns the matched
// name ("" for none of them), the reason and the shared cause, or a NoVerdict, never a guess.
func ParseAnswer(text string, names []string) (Answer, error) {
	text = pyfmt.Strip(text)
	var bodies []string
	matches := fenced.FindAllStringSubmatch(text, -1)
	for i := len(matches) - 1; i >= 0; i-- {
		bodies = append(bodies, matches[i][1])
	}
	bodies = append(bodies, text)
	for _, body := range bodies {
		v, err := pyfmt.Decode([]byte(body))
		if err != nil {
			continue
		}
		data, ok := v.(map[string]any)
		if !ok {
			continue
		}
		match, ok := data["match"]
		if !ok {
			continue
		}
		if match == nil {
			return Answer{Reason: cut(data["reason"], reasonChars)}, nil
		}
		if n, ok := match.(json.Number); ok && pyfmt.IsInt(n) {
			if i, err := strconv.Atoi(pyfmt.NumberStr(n)); err == nil && 1 <= i && i <= len(names) {
				a := Answer{Match: names[i-1], Reason: cut(data["reason"], reasonChars)}
				if s, ok := data["shared_cause"].(string); ok {
					a.SharedCause = pyfmt.Strip(s)
				}
				return a, nil
			}
		}
	}
	return Answer{}, &NoVerdict{Reason: `the answer has no {"match": <an incident number> | null} object`}
}
