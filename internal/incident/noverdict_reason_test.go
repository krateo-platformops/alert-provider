package incident

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/report"
)

const whyNoVerdict = "Why the check gave no verdict: "

// requestTail is what follows the bracket in incident-provider's request, with a planted word.
const requestTail = ": the first run gave no verdict (0 or 1), " + planted

// Each listed reason code stays in the status and puts its sentence in the prompt; nothing else of the
// request does, and no log line holds it.
// MUTATION: leaving a code out of the table, changing its sentence, or not writing the sentence fails this.
func TestAListedNoVerdictReasonGivesItsSentence(t *testing.T) {
	rows := []struct{ check, code, sentence string }{
		{"verify", "check-not-prepared", "the check could not be prepared in its pod; the script did not run, " +
			"so the script itself is not proven wrong"},
		{"precondition", "api-server-no-answer", "the API server did not answer before the script ran; " +
			"the script did not run, so the script itself is not proven wrong"},
		{"verify", "call-not-answered", "a kubectl call of the script got no answer from the cluster " +
			"(connection error, refusal, or a kind that isn't served)"},
		{"precondition", "cluster-not-asked", "the script asked the cluster nothing"},
		{"verify", "pod-logs-not-allowed", "the script may not read pods' logs in that namespace"},
	}
	eq(t, "codes listed", len(noVerdictReasons), len(rows))
	for _, row := range rows {
		t.Run(row.code, func(t *testing.T) {
			c := newCase(t)
			c.analyzedIncident("Open")
			kept := row.check + ": exit 70 (reason: " + row.code + ")"
			c.kube.writeSpec(ns, incName, map[string]any{"reanalysis": map[string]any{
				"cause": CauseCheckNoVerdict, "feedback": kept + requestTail + "\nsecond line " + planted}})
			if err := c.reanalyze(); err != nil {
				t.Fatal(err)
			}
			p := c.rca[0][0]
			want := "```text\n" + kept + "\n```\n\n" + whyNoVerdict + row.sentence + "."
			if !strings.Contains(p, want) {
				t.Errorf("the prompt lacks %q:\n%s", want, p)
			}
			if strings.Contains(p, "is broken: run its reads") || strings.Contains(p, "first run: it exited") {
				t.Errorf("the prompt calls the script broken although a reason is given:\n%s", p)
			}
			if strings.Contains(p, planted) {
				t.Errorf("the prompt holds the request's text:\n%s", p)
			}
			eq(t, "the feedback kept in the status", st(c.kube.get(ns, incName))["reanalysis"].(map[string]any)["feedback"], kept)
			// A rerun after a restart builds the prompt from the status.
			again := ReanalysisPrompt("BASE"+report.Instructions, map[string]any{}, kept, CauseCheckNoVerdict)
			if !strings.Contains(again, want) {
				t.Errorf("the rerun's prompt lacks %q:\n%s", want, again)
			}
			c.log.mu.Lock()
			defer c.log.mu.Unlock()
			for _, l := range c.log.lines {
				if strings.Contains(l, planted) {
					t.Errorf("a log line holds the request's text: %s", l)
				}
			}
		})
	}
}

// A reason that is not listed, or not in its place and form, is dropped: the exit code stays, and the
// prompt is the one of a request without brackets.
// MUTATION: taking any word as a code, reading it from a later line, or allowing text between the exit
// code and the bracket or after the bracket fails this.
func TestANoVerdictReasonOutsideItsFormIsDropped(t *testing.T) {
	const listed = "(reason: pod-logs-not-allowed)"
	const kept = "verify: exit 70"
	rows := []struct{ name, feedback, want string }{
		{"unknown code", "verify: exit 70 (reason: made-up-code)" + requestTail, kept},
		{"over long", "verify: exit 70 (reason: pod-logs-not-allowed-" + strings.Repeat("a", 4000) + ")" + requestTail, kept},
		{"text in the brackets", "verify: exit 70 (reason: pod-logs-not-allowed " + planted + ")" + requestTail, kept},
		{"upper case code", "verify: exit 70 (reason: Pod-Logs-Not-Allowed)" + requestTail, kept},
		{"upper case word", "verify: exit 70 (Reason: pod-logs-not-allowed)" + requestTail, kept},
		{"after the colon", "verify: exit 70: " + listed + requestTail, kept},
		{"after the text", "verify: exit 70" + requestTail + " " + listed, kept},
		{"two brackets", "verify: exit 70 " + listed + " (reason: cluster-not-asked)" + requestTail, kept},
		{"two brackets together", "verify: exit 70 " + listed + "(" + planted + ")" + requestTail, kept},
		{"break before the bracket", "verify: exit 70\n" + listed + requestTail, kept},
		{"break inside the bracket", "verify: exit 70 (reason: pod-logs-\nnot-allowed)" + requestTail, kept},
		{"carriage return", "verify: exit 70 " + listed + "\r\n" + planted, kept},
		{"on a later line", "verify: exit 70" + requestTail + "\nverify: exit 70 " + listed, kept},
		{"no check on the first line", planted + "\nverify: exit 70 " + listed, kept},
		{"no check at all", planted + " " + listed, ""},
	}
	incident := promptIncident(t, nil)
	prompt := func(feedback string) string {
		return ReanalysisPrompt("BASE"+report.Instructions, incident, feedback, CauseCheckNoVerdict)
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			eq(t, "kept", checkResults(row.feedback), row.want)
			got := prompt(row.feedback)
			eq(t, "prompt", got, prompt(row.want))
			if strings.Contains(got, whyNoVerdict) {
				t.Errorf("the prompt gives a reason:\n%s", got)
			}
		})
	}
}

// Without brackets the check and its exit code are all that is kept, and no reason is given.
// MUTATION: adding a sentence or a bracket when there is no reason fails this.
func TestAFeedbackWithoutAReasonIsAsBefore(t *testing.T) {
	rows := []struct{ feedback, want string }{
		{"verify: exit 2", "verify: exit 2"},
		{"verify: exit 70" + requestTail, "verify: exit 70"},
		{"precondition: exit 127: " + planted, "precondition: exit 127"},
		{"precondition: exit 2\n" + planted + "\nverify: exit 3: x", "precondition: exit 2\nverify: exit 3"},
	}
	for _, row := range rows {
		eq(t, row.feedback, checkResults(row.feedback), row.want)
		got := ReanalysisPrompt("BASE"+report.Instructions, promptIncident(t, nil), row.feedback, CauseCheckNoVerdict)
		if !strings.Contains(got, "```text\n"+row.want+"\n```\n\n") || strings.Contains(got, whyNoVerdict) {
			t.Errorf("%q: prompt %q", row.feedback, got)
		}
	}
}
