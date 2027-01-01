package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/report"
	"github.com/krateo-platformops/alert-provider/internal/tracing/tracingtest"
)

// planted is a made-up text. The tests put it into scripts, answers and errors, and look for it in
// everything an operator reads: the incident, the log and the spans.
const planted = "Made-Up-Sentence-4711"

// clean fails when planted is in the incidents' status, metadata or in a log line or a span. The
// fake API server records no Event, and the incident writer writes none.
func (c *writerCase) clean(rec *tracingtest.Recorder) {
	c.t.Helper()
	inc, err := json.Marshal(c.kube.only(ns))
	if err != nil {
		c.t.Fatal(err)
	}
	if strings.Contains(string(inc), planted) {
		c.t.Errorf("the incident holds the planted value: %s", inc)
	}
	c.log.mu.Lock()
	defer c.log.mu.Unlock()
	if len(c.log.lines) == 0 {
		c.t.Error("nothing was logged: the log check proves nothing")
	}
	for _, l := range c.log.lines {
		if strings.Contains(l, planted) {
			c.t.Errorf("a log line holds the planted value: %s", l)
		}
	}
	cleanSpans(c.t, rec)
}

func cleanSpans(t *testing.T, rec *tracingtest.Recorder) {
	t.Helper()
	spans := rec.Spans()
	if len(spans) == 0 {
		t.Error("no span was recorded: the span check proves nothing")
	}
	for _, s := range spans {
		if text := fmt.Sprintf("%s %s %+v %+v", s.Name, s.Status.Description, s.Attributes, s.Events); strings.Contains(text, planted) {
			t.Errorf("a span holds the planted value: %s", text)
		}
	}
}

// A script that cannot run is named by script, line and rule in the incident, the log and the spans;
// the assistant, which has to correct it, reads the whole text.
// MUTATION: writing Problem.String in refuse fails the jq and the unserved rows.
func TestABrokenScriptsTextGoesOnlyToTheCorrection(t *testing.T) {
	for _, row := range []struct {
		name, script, src, says string
		// quoted says the correction repeats the script's text, so the planted value too.
		quoted bool
	}{
		{"a jq program", "verify", "d=$(kubectl get pods -n shop -o json) || exit 2\njq -e '.x == \"" + planted + "\\-\"' <<<\"$d\"\n",
			"verify, line 2: a jq program of 31 characters does not parse (jq-syntax)", true},
		{"bash", "precondition", "p='" + planted + "'\nif [[ -n $p ]]; then\n  exit 1\n", "bash cannot parse it (bash-syntax)", false},
		{"a rollback", "rollback", "jq -e '.x == \"" + planted + "\\-\"' <<<x\n", "rollback, line 1: a jq program of 31 characters does not parse (jq-syntax)", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			rec := tracingtest.Install(t)
			c := newCase(t)
			c.answer = answer(block(withScript(row.script, row.src)))
			c.fire(fireOpt{})
			c.clean(rec)
			s := st(c.kube.only(ns))
			mc, _ := s["missingContext"].([]any)
			if len(mc) == 0 || !strings.Contains(pyfmtStr(mc[len(mc)-1]), row.says) {
				t.Errorf("missingContext %v does not say %q", mc, row.says)
			}
			if row.script == "rollback" {
				return // left out alone: no error, no correction
			}
			if e := pyfmtStr(s["error"]); !strings.Contains(e, row.says) {
				t.Errorf("error %q does not say %q", e, row.says)
			}
			eq(t, "rca calls", len(c.rca), 2)
			eq(t, "the correction quotes the script", strings.Contains(c.rca[1][0], planted), row.quoted)
		})
	}
}

// A value outside its list is named by field and length.
// MUTATION: quoting the value in size (report.go) fails this.
func TestAWrongValueIsNamedNotQuoted(t *testing.T) {
	rec := tracingtest.Install(t)
	c := newCase(t)
	fix := withScript("applyAction", "")
	fix["applyAction"] = map[string]any{"verb": planted, "apiVersion": "v1", "resource": "configmaps", "name": "x", "namespace": "shop",
		"payload": map[string]any{"data": map[string]any{"a": "b"}}}
	b := block(fix)
	b["rootCause"] = map[string]any{"statement": "chart 1.1.9 is missing", "category": planted, "owner": planted,
		"ownerEvidence": []any{map[string]any{"kind": planted, "ref": "a"}}}
	c.answer = answer(b)
	c.fire(fireOpt{})
	c.clean(rec)
	for _, want := range []string{"rootCause.category (21 characters) is not one of", "rootCause.owner (21 characters) is not one of",
		"rootCause.ownerEvidence[0] dropped: kind (21 characters) is not one of"} {
		if c.loggedPart(want) != 1 {
			t.Errorf("no log line says %q: %v", want, c.log.lines)
		}
	}
	mc, _ := st(c.kube.only(ns))["missingContext"].([]any)
	if len(mc) == 0 || !strings.Contains(pyfmtStr(mc[len(mc)-1]), "verb (21 characters) is not one of patch, create, delete") {
		t.Errorf("missingContext %v", mc)
	}
}

// A failed call is its HTTP code, or a word for what happened.
// MUTATION: writing the error's text in correction fails this.
func TestAFailedCallIsItsCodeNotItsAnswer(t *testing.T) {
	refusal := &httpx.StatusError{Code: 503, URL: "http://agent/", Body: `{"error":"queue ` + planted + ` is full"}`}
	t.Run("the first call", func(t *testing.T) {
		rec := tracingtest.Install(t)
		c := newCase(t)
		c.rcaErr = refusal
		c.fire(fireOpt{})
		c.clean(rec)
	})
	t.Run("the correction", func(t *testing.T) {
		rec := tracingtest.Install(t)
		c := newCase(t)
		c.rcaRun = func(n int) (string, error) {
			if n == 0 {
				return answer(block(withScript("verify", "kubectl get nodes.core n1 || exit 2"))), nil
			}
			return "", refusal
		}
		c.fire(fireOpt{})
		c.clean(rec)
		if e := pyfmtStr(st(c.kube.only(ns))["error"]); !strings.Contains(e, "its call failed (HTTP status 503).") {
			t.Errorf("error %q", e)
		}
	})
	t.Run("the records", func(t *testing.T) {
		rec := tracingtest.Install(t)
		c := newCase(t)
		c.analyzed("inc-1", "", "")
		c.recordsErr = &httpx.StatusError{Code: 400, Body: "Syntax error near '" + planted + "'"}
		c.fire(fireOpt{})
		c.clean(rec)
		if c.loggedPart("the alert's records are unreadable (HTTP status 400)") == 0 {
			t.Errorf("no line names the status: %v", c.log.lines)
		}
	})
}

// The model service's answer to a refused comparison is not in the reason.
func TestAFailedComparisonIsItsCodeNotItsAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("No such model: " + planted))
	}))
	defer srv.Close()
	c, _ := llmCase(t, func(string) map[string]any { return gateway(srv.URL) }, 0, "")
	_, err := c.Compare(context.Background(), "p", names)
	if !compare.IsNoVerdict(err) {
		t.Fatalf("err %v", err)
	}
	eq(t, "reason", err.Error(), "the call failed: HTTP status 401")

	c, _ = llmCase(t, func(string) map[string]any { return gateway("http://127.0.0.1:1") }, 0, "")
	_, err = c.Compare(context.Background(), "p", names)
	eq(t, "refused", err.Error(), "the call failed: connection refused")
}

// A refusal by the API server: the log and the spans name the field and the kind of
// cause.
// MUTATION: err.Error() in errText's API case fails this.
func TestAnAPIServersRefusalNamesTheFieldNotTheValue(t *testing.T) {
	refused := &apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: 422, Reason: metav1.StatusReasonInvalid,
		Message: `Incident "x" is invalid: status.rootCause.category: Unsupported value: "` + planted + `"`,
		Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{
			{Type: metav1.CauseTypeFieldValueNotSupported, Field: "status.rootCause.category", Message: `Unsupported value: "` + planted + `"`},
			{Type: metav1.CauseTypeFieldValueInvalid, Field: "status.sources[3].labels[" + planted + "]", Message: planted}}}}}
	want := "the API answered 422 Invalid: status.rootCause.category FieldValueNotSupported, status.sources[3].labels[...] FieldValueInvalid"
	eq(t, "text", errText(refused), want)
	eq(t, "wrapped", errText(fmt.Errorf("incident: %w", refused)), want)
	eq(t, "still its code", code(plainError{refused}), 422)

	rec := tracingtest.Install(t)
	c := newCase(t)
	c.kube.failStatus = refused
	c.fire(fireOpt{})
	c.clean(rec)
	if c.loggedPart(want) == 0 {
		t.Errorf("no line says %q: %v", want, c.log.lines)
	}

	// The controller logs what Reanalyze returns.
	c = newCase(t)
	c.analyzedIncident("Open")
	c.kube.writeSpec(ns, incName, map[string]any{"reanalysis": map[string]any{"feedback": "f"}})
	c.kube.failStatus = refused
	if err := c.reanalyze(); err == nil || err.Error() != want || !apierrors.IsInvalid(err) {
		t.Errorf("Reanalyze returned %v", err)
	}
	cleanSpans(t, rec)
}

func TestPlainTextNamesTheClassOfAnError(t *testing.T) {
	for _, row := range []struct {
		err  error
		want string
	}{
		{errors.New("raw " + planted), "the call failed"},
		{said("our own sentence"), "our own sentence"},
		{fmt.Errorf("x %s: %w", planted, context.DeadlineExceeded), "timeout"},
		{&net.OpError{Op: "read", Err: timedOut{}}, "timeout"},
		{&compare.NoVerdict{Reason: "no record matches the alert now"}, "no record matches the alert now"},
	} {
		eq(t, row.want, errText(row.err), row.want)
	}
	eq(t, "no class", Because("the question failed", errors.New(planted)), "the question failed")
	eq(t, "a class", Because("the question failed", &httpx.StatusError{Code: 502, Body: planted}), "the question failed (HTTP status 502)")
}

type timedOut struct{}

func (timedOut) Error() string   { return planted }
func (timedOut) Timeout() bool   { return true }
func (timedOut) Temporary() bool { return true }

// The prompt of a new analysis names the check, its exit code and since when, and not what the check
// printed, whoever asks for it. The control word is in the script.
// MUTATION: writing lastChecks.output, or the CheckNoVerdict feedback as it came, into the prompt or the status fails this.
func TestAReanalysisPromptHoldsNoCheckOutput(t *testing.T) {
	feedback := "verify: exit 2: jq: error: Cannot index string " + planted + "\nsecond line " + planted
	for _, cause := range []string{CausePerson, CauseApplyActionStale, CauseCheckNoVerdict} {
		t.Run(cause, func(t *testing.T) {
			c := newCase(t)
			c.analyzedIncident("Open")
			c.kube.writeStatus(ns, incName, map[string]any{"lastChecks": map[string]any{
				"precondition": map[string]any{"exit": 2, "since": "2026-10-19T15:41:19Z", "output": planted},
				"verify":       map[string]any{"exit": 1, "output": "error: " + planted}}})
			req := map[string]any{"cause": cause}
			if cause == CauseCheckNoVerdict {
				req["feedback"] = feedback
			}
			c.kube.writeSpec(ns, incName, map[string]any{"reanalysis": req})
			if err := c.reanalyze(); err != nil {
				t.Fatal(err)
			}
			p := c.rca[0][0]
			if strings.Contains(p, planted) {
				t.Errorf("the prompt holds what a check printed:\n%s", p)
			}
			for _, want := range []string{"# holds while fireworksapp is not Ready", "Its last run exited 2 (since 2026-10-19T15:41:19Z).",
				"Its last run exited 1."} {
				if !strings.Contains(p, want) {
					t.Errorf("the prompt lacks %q:\n%s", want, p)
				}
			}
			var kept any
			if cause == CauseCheckNoVerdict {
				kept = "verify: exit 2"
			}
			eq(t, "the feedback kept in the status", st(c.kube.get(ns, incName))["reanalysis"].(map[string]any)["feedback"], kept)
			eq(t, "the check that gave no verdict", strings.Contains(p, "```text\nverify: exit 2\n```"), cause == CauseCheckNoVerdict)
		})
	}
	eq(t, "another form", checkResults("the check printed "+planted), "")
}

// An Incident can hold what a check printed (lastChecks.output, and after the exit code in a CheckNoVerdict request's
// feedback) or the exit code alone. A new analysis reads the same prompt and leaves the same status either way, and no
// sentence of the prompt sends the assistant to an output it does not get.
// MUTATION: reading lastChecks.output, or passing the feedback on as it came, fails this.
func TestAReanalysisIsTheSameWithAndWithoutAStoredOutput(t *testing.T) {
	run := func(t *testing.T, cause string, stored bool) (string, any) {
		t.Helper()
		c := newCase(t)
		c.analyzedIncident("Open")
		c.kube.writeStatus(ns, incName, map[string]any{"lastChecks": nil})
		precondition := map[string]any{"exit": 0, "since": "2026-10-19T15:41:19Z"}
		verify := map[string]any{"exit": 2, "since": "2026-10-19T15:42:19Z"}
		feedback := "verify: exit 2"
		if stored {
			precondition["output"], verify["output"] = "fireworksapp is not Ready", "jq: error: Cannot index string"
			feedback += ": jq: error: Cannot index string"
		}
		c.kube.writeStatus(ns, incName, map[string]any{"lastChecks": map[string]any{"precondition": precondition, "verify": verify}})
		req := map[string]any{"cause": cause}
		if cause == CauseCheckNoVerdict {
			req["feedback"] = feedback
		}
		c.kube.writeSpec(ns, incName, map[string]any{"reanalysis": req})
		if err := c.reanalyze(); err != nil {
			t.Fatal(err)
		}
		if len(c.rca) != 1 {
			t.Fatalf("%d analyses, want 1", len(c.rca))
		}
		return c.rca[0][0], st(c.kube.get(ns, incName))["reanalysis"].(map[string]any)["feedback"]
	}
	for _, cause := range causes {
		t.Run(cause, func(t *testing.T) {
			with, keptWith := run(t, cause, true)
			without, keptWithout := run(t, cause, false)
			eq(t, "prompt", with, without)
			eq(t, "feedback kept in the status", keptWith, keptWithout)
			for _, want := range []string{"Its last run exited 0 (since 2026-10-19T15:41:19Z).", "Its last run exited 2 (since 2026-10-19T15:42:19Z).",
				"is broken: run its reads yourself to see why."} {
				if !strings.Contains(without, want) {
					t.Errorf("the prompt lacks %q:\n%s", want, without)
				}
			}
			again, _, _ := strings.Cut(without[strings.Index(without, "## This is a reanalysis"):], report.Instructions)
			for _, no := range []string{"output", "printed", "says why"} {
				if strings.Contains(again, no) {
					t.Errorf("the prompt speaks of %q:\n%s", no, again)
				}
			}
		})
	}
}
