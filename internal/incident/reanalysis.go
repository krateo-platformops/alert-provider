package incident

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
	"github.com/krateo-platformops/alert-provider/internal/report"
	"github.com/krateo-platformops/alert-provider/internal/tracing"
)

// analysisKeys are the status fields an analysis writes, and the check results that judge its
// scripts. A reanalysis clears them all: they describe the previous analysis.
var analysisKeys = []string{"report", "rootCause", "sources", "reasoningTrace", "analyzedResources",
	"missingContext", "assumptions", "howToFix", "error", "completedAt", "lastChecks", "verifyingSince"}

// reproduced is the condition the controller sets on an analysis' first precondition run.
const reproduced = "Reproduced"

func spec(obj map[string]any) map[string]any {
	m, _ := obj["spec"].(map[string]any)
	return m
}

// Reanalyze consumes the incident's spec.reanalysis, a person's request for a new analysis. An
// Open or Verifying incident goes back to Analyzing, with the previous analysis and its check
// results cleared and the request recorded in status.reanalysis; then spec.reanalysis is removed
// and the RCA runs again under run, off the caller. Its prompt carries the previous analysis, its
// check results and the request's feedback. In any other state the request is removed unanswered:
// an Analyzing incident is already being analyzed, and a Resolved or Closed one is over. With no
// agent (Config.NoAgent) every request is removed unanswered, and the previous analysis stays:
// clearing it for a call nobody answers would lose it. incident-provider does not mirror that, and
// its own requests are bounded per incident (StaleReanalysisBudget, NoVerdictReanalysisBudget).
//
// Its span is incident.reanalyze; the RCA it starts is incident.analyze, a new trace linked to it
// (tracing.Detach) that runs under run, so it outlives the reconcile and stops with run.
func (w *Writer) Reanalyze(ctx, run context.Context, ns, name string) (err error) {
	ctx, span := tracing.Start(ctx, spanReanalyze, trace.WithAttributes(
		attrIncidentNamespace.String(ns), attrIncident.String(name)))
	defer func() {
		if err != nil {
			err = plainError{err} // the controller logs it
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	log := logging.WithContext(w.log, ctx) // incident.reanalyze's
	for range writeAttempts {
		incident, err := w.kube.Get(ctx, ns, name)
		if code(err) == 404 {
			return nil
		}
		if err != nil {
			return err
		}
		req, ok := spec(incident)["reanalysis"].(map[string]any)
		if !ok {
			return nil
		}
		// The drop rule; incident-provider's writerAnswers mirrors it (see answers).
		if w.cfg.NoAgent || !answers(incident) || (ns != w.cfg.Namespace && !w.canConfine(ctx)) {
			if err := w.dropRequest(ctx, ns, name); err != nil {
				return err
			}
			s, _ := state(incident)
			why := "state " + s
			if w.cfg.NoAgent {
				why = "no analysis agent"
			} else if ns != w.cfg.Namespace && !w.canConfine(ctx) {
				why = "the analysis cannot be confined to " + ns
			}
			log.Info(fmt.Sprintf("[incident] %s/%s: reanalysis not run (%s)", ns, name, why))
			return nil
		}

		feedback := str(req, "feedback")
		cause, known := reanalysisCause(req)
		if !known {
			log.Info(fmt.Sprintf("[incident] %s/%s: spec.reanalysis.cause (%d characters) is not one of %s, taken as %s",
				ns, name, pyfmt.Len(pyfmt.Str(req["cause"])), strings.Join(causes, ", "), CausePerson))
		}
		prev, _ := status(incident)["reanalysis"].(map[string]any)
		count := int64(1)
		if n, ok := prev["count"].(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				count = i + 1
			}
		}
		kept := feedback
		if cause == CauseCheckNoVerdict { // what the check printed stays out of the status too
			kept = checkResults(feedback)
		}
		st := map[string]any{"state": "Analyzing",
			"reanalysis": map[string]any{"at": pyfmt.Isoformat(w.now()), "feedback": nilIfEmpty(kept), "count": count,
				"cause": cause}}
		for _, k := range analysisKeys {
			st[k] = nil
		}
		conds, hadReproduced := withoutCondition(status(incident)["conditions"], reproduced)
		conds, hadUnavailable := withoutCondition(conds, ConditionAnalysisUnavailable)
		if hadReproduced || hadUnavailable {
			st["conditions"] = conds
		}
		prompt := ReanalysisPrompt(str(spec(incident), "prompt"), incident, feedback, cause)
		if err := w.patchStatus(ctx, ns, incident, st); err != nil {
			if code(err) == 409 {
				continue
			}
			return err
		}
		log.Info(fmt.Sprintf("[incident] %s/%s: reanalysis %d requested, analyzing", ns, name, count))
		// The incident is Analyzing: a request left behind by a failure here is dropped as
		// unanswered on the next reconcile, and the analysis runs either way.
		if err := w.dropRequest(ctx, ns, name); err != nil {
			log.Info(fmt.Sprintf("[err] incident %s/%s: spec.reanalysis not removed (%s)", ns, name, errText(err)))
		}
		span.SetAttributes(attrReanalysis.Int64(count))
		runCtx := tracing.Detach(run, ctx)
		w.spawn(func() { w.RunAnalysis(runCtx, ns, name, prompt, fmt.Sprintf("%s#reanalysis-%d", name, count)) })
		return nil
	}
	return said(fmt.Sprintf("incident %s/%s: no status write succeeded in %d attempts", ns, name, writeAttempts))
}

// answeredStates are the states in which Reanalyze answers a request. See answers.
var answeredStates = []string{"Open", "Verifying"}

// answers says whether Reanalyze answers a reanalysis request on incident rather than removing it
// unanswered (dropRequest): incident is in an answeredStates state and is not labelled
// LabelAnalysis=AnalysisHuman (a person analyzes it, no model runs).
//
// MIRRORED in incident-provider: writerAnswers in internal/controllers/incident/applytarget.go
// files automatic (ApplyActionStale) reanalysis requests only where this answers them, so a
// dropped request does not come back every poll. Change both together;
// TestTheReanalysisDropRuleIsWhatIncidentProviderMirrors pins this one.
func answers(incident map[string]any) bool {
	labels, _ := metadata(incident)["labels"].(map[string]any)
	if labels[LabelAnalysis] == AnalysisHuman {
		return false
	}
	s, _ := state(incident)
	return slices.Contains(answeredStates, s)
}

func (w *Writer) dropRequest(ctx context.Context, ns, name string) error {
	err := w.kube.Patch(ctx, ns, name, map[string]any{"spec": map[string]any{"reanalysis": nil}})
	if code(err) == 404 {
		return nil
	}
	return err
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// withoutCondition is conds without the condition of type t, and whether it had one.
func withoutCondition(conds any, t string) ([]any, bool) {
	list, _ := conds.([]any)
	out := []any{}
	for _, c := range list {
		if m, ok := c.(map[string]any); ok && m["type"] == t {
			continue
		}
		out = append(out, c)
	}
	return out, len(out) != len(list)
}

// withCondition is conds with c in place of any condition of its type.
func withCondition(conds any, c map[string]any) []any {
	out, _ := withoutCondition(conds, str(c, "type"))
	return append(out, c)
}

// A reanalysis request's cause: a person (the portal's Re-run analysis; also when absent), or
// incident-provider: when the cluster stops serving what the applyAction targets
// (ApplyActionStale), or when a check's first run gave no verdict (CheckNoVerdict: not exit 0 or 1; the
// request's feedback names the check).
const (
	CausePerson           = "Person"
	CauseApplyActionStale = "ApplyActionStale"
	CauseCheckNoVerdict   = "CheckNoVerdict"
)

var causes = []string{CausePerson, CauseApplyActionStale, CauseCheckNoVerdict}

// automaticCauses are the causes incident-provider files itself: an automatic action never ends
// an open incident (see giveUp).
var automaticCauses = []string{CauseApplyActionStale, CauseCheckNoVerdict}

// reanalysisCause is a request's cause, Person when it has none; false when it has one outside
// causes, which is taken as Person.
func reanalysisCause(req map[string]any) (string, bool) {
	v, ok := req["cause"]
	if !ok || v == nil {
		return CausePerson, true
	}
	s, _ := v.(string)
	for _, c := range causes {
		if s == c {
			return c, true
		}
	}
	return CausePerson, false
}

// scriptOrder is the order a reanalysis prompt lists the previous scripts in.
var scriptOrder = []string{"precondition", "apply", "verify", "rollback"}

// ReanalysisPrompt is the RCA prompt of a reanalysis: the incident's original prompt with, before
// its output instructions, why it is analyzed again (cause), the previous analysis, the results
// its scripts gave, and the feedback. The results are the exit codes: what a script printed is not in
// it (see lastRun and checkResults).
func ReanalysisPrompt(original string, incident map[string]any, feedback, cause string) string {
	base := strings.TrimSuffix(original, report.Instructions)
	st := status(incident)
	var b strings.Builder
	b.WriteString(base)
	b.WriteString("\n\n## This is a reanalysis\n\n")
	feedbackTitle := "What the person found wrong with the previous analysis:"
	switch cause {
	case CauseApplyActionStale:
		b.WriteString("The previous fix can no longer be applied: its applyAction targets a version this cluster no longer " +
			"serves. Re-resolve the fix against the served version. The previous analysis is below.")
		feedbackTitle = "Why the analysis is requested again:"
	case CauseCheckNoVerdict:
		b.WriteString("A check of the previous analysis gave no verdict on its first run (neither exit 0 nor exit 1), so the incident " +
			"controller can never tell whether the problem holds or the fix worked. The previous analysis is below, " +
			"with the exit code of that run. Write checks that run against this cluster and answer 0 or 1.")
		feedbackTitle = "Why the analysis is requested again:"
	default:
		b.WriteString("A person asked for a new analysis of this incident. The previous one is below; it may be wrong.")
	}
	reason := ""
	if cause == CauseCheckNoVerdict {
		feedback = checkResults(feedback)
		_, reason = noVerdictReason(feedback)
	}
	b.WriteString(" Diagnose again from the live cluster rather than restating it, and write scripts that run. ")
	if reason == "" {
		b.WriteString("A script whose last run gave no verdict (an exit other than 0 or 1) is broken: run its reads yourself to see why.")
	} else {
		b.WriteString("Why the check gave no verdict is said below; run its reads yourself before you change it.")
	}
	if feedback != "" {
		b.WriteString("\n\n" + feedbackTitle + "\n\n```text\n" + feedback + "\n```")
	}
	if reason != "" {
		b.WriteString("\n\nWhy the check gave no verdict: " + reason + ".")
	}
	if rc, _ := st["rootCause"].(map[string]any); str(rc, "statement") != "" {
		b.WriteString("\n\nPrevious root cause: " + str(rc, "statement"))
	}
	if e := str(st, "error"); e != "" {
		b.WriteString("\n\nThe previous analysis failed: " + e)
	}
	if s, _ := state(incident); s != "" {
		b.WriteString("\n\nThe incident was " + s + ".")
	}
	if flagged(st) {
		b.WriteString(" Its precondition exited 0 on its first run: it did not see the problem the alert reported.")
	}
	fix, _ := st["howToFix"].(map[string]any)
	checks, _ := st["lastChecks"].(map[string]any)
	for _, name := range scriptOrder {
		script := str(fix, name)
		if script == "" {
			continue
		}
		b.WriteString("\n\nPrevious " + name + " script:\n\n```bash\n" + strings.TrimRight(script, "\n") + "\n```")
		if c, ok := checks[name].(map[string]any); ok {
			b.WriteString("\n\n" + lastRun(c))
		}
	}
	if action, ok := fix["applyAction"].(map[string]any); ok && len(action) > 0 {
		b.WriteString("\n\nPrevious applyAction:\n\n```json\n" + actionJSON(action) + "\n```")
		if stale, ok := condition(st, applyActionStale); ok && stale["status"] == "True" {
			b.WriteString("\n\n" + staleLine(str(stale, "message")))
		}
	}
	return b.String() + report.Instructions
}

// applyActionStale is the condition incident-provider sets when the cluster no longer serves the
// apiVersion or resource howToFix.applyAction targets; its message says what it does serve.
const applyActionStale = "ApplyActionStale"

// actionFields are an applyAction's fields in the order the RCA output contract gives them.
var actionFields = []string{"verb", "apiVersion", "resource", "namespace", "name", "payload"}

// actionJSON is an applyAction as one line of JSON: its actionFields in that order, each value as
// pyfmt.Dumps renders it (Python's json.dumps: ", " and ": " separators, non-ASCII escaped, an
// object's keys sorted). Other keys and null values are left out.
func actionJSON(action map[string]any) string {
	var parts []string
	for _, k := range actionFields {
		if v, ok := action[k]; ok && v != nil {
			parts = append(parts, pyfmt.Dumps(k)+": "+pyfmt.Dumps(v))
		}
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// staleLine is the reanalysis prompt's sentence for a stale applyAction, with the condition's
// message verbatim.
func staleLine(message string) string {
	if message == "" {
		return "The previous applyAction can no longer be sent."
	}
	return "The previous applyAction can no longer be sent: " + message + "."
}

// condition is the status condition of type t, and whether there is one.
func condition(st map[string]any, t string) (map[string]any, bool) {
	list, _ := st["conditions"].([]any)
	for _, c := range list {
		if m, ok := c.(map[string]any); ok && m["type"] == t {
			return m, true
		}
	}
	return nil, false
}

// checkResult is a line of a CheckNoVerdict request's feedback up to the check's exit code; what
// follows is what the check printed.
var checkResult = regexp.MustCompile(`(?m)^(precondition|verify): exit [0-9]{1,3}\b`)

// noVerdictReasons are the reason codes a CheckNoVerdict request may name, each with the sentence a new
// analysis reads for it. Only a code listed here is kept; the sentence is ours, never the request's.
var noVerdictReasons = map[string]string{
	"check-not-prepared": "the check could not be prepared in its pod; the script did not run, " +
		"so the script itself is not proven wrong",
	"api-server-no-answer": "the API server did not answer before the script ran; the script did not run, " +
		"so the script itself is not proven wrong",
	"call-not-answered": "a kubectl call of the script got no answer from the cluster " +
		"(connection error, refusal, or a kind that isn't served)",
	"cluster-not-asked":    "the script asked the cluster nothing",
	"pod-logs-not-allowed": "the script may not read pods' logs in that namespace",
}

// checkReason is a check's line naming a reason: the code in brackets right after the exit code, then a
// colon or the end of the line.
var checkReason = regexp.MustCompile(`^(?:precondition|verify): exit [0-9]{1,3} \(reason: ([a-z-]+)\)(?::|$)`)

// noVerdictReason is the listed reason code of a CheckNoVerdict request's feedback and its sentence,
// both "" when there is none. Only the first line is read: later lines can be what the check printed.
func noVerdictReason(feedback string) (code, sentence string) {
	line, _, _ := strings.Cut(feedback, "\n")
	m := checkReason.FindStringSubmatch(line)
	if m == nil || noVerdictReasons[m[1]] == "" {
		return "", ""
	}
	return m[1], noVerdictReasons[m[1]]
}

// checkResults is a CheckNoVerdict request's feedback without what the checks printed: each check and
// its exit code, with the first line's listed reason code (noVerdictReason); "" when it names none.
// Its own result passes through it unchanged, so the status keeps what a rerun needs.
func checkResults(feedback string) string {
	var out []string
	for _, r := range checkResult.FindAllString(feedback, -1) {
		out = appendNew(out, r)
	}
	// A reason is read only from a first line that is a check's, so it belongs to out[0].
	if code, _ := noVerdictReason(feedback); code != "" {
		out[0] += " (reason: " + code + ")"
	}
	return strings.Join(out, "\n")
}

// lastRun describes a lastChecks entry: its exit code and since when. What the script printed is
// not in it: the assistant has the script and its exit code, and runs the script's reads itself when it
// needs more.
func lastRun(c map[string]any) string {
	out := "Its last run gave no exit code"
	if v, ok := c["exit"]; ok && v != nil {
		out = "Its last run exited " + pyfmt.Str(v)
	}
	if s := str(c, "since"); s != "" {
		out += " (since " + s + ")"
	}
	return out + "."
}

// flagged says the incident's first precondition run exited 0.
func flagged(st map[string]any) bool {
	list, _ := st["conditions"].([]any)
	for _, c := range list {
		if m, ok := c.(map[string]any); ok && m["type"] == reproduced && m["status"] == "False" {
			return true
		}
	}
	return false
}
