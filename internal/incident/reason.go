package incident

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"syscall"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
	"github.com/krateo-platformops/alert-provider/internal/report"
)

// errTimedOut is an analysis call that Config.AnalysisTimeout cut off.
type errTimedOut struct{ after time.Duration }

func (e *errTimedOut) Error() string { return "timed out after " + e.after.String() }

// ask is askOnce under Config.AnalysisTimeout, when it is set: one call, not the retry loop. The
// bound is a context deadline, so a streaming answer is cut cleanly and the call's span ends. A
// call that the deadline cut is an errTimedOut; one that ctx's own end cut (a shutdown) keeps its
// own error.
func (w *Writer) ask(ctx context.Context, ns, prompt, contextID string) (string, []report.ToolResult, error) {
	d := w.cfg.AnalysisTimeout
	if d <= 0 {
		return w.askOnce(ctx, ns, prompt, contextID)
	}
	callCtx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	raw, ledger, err := w.askOnce(callCtx, ns, prompt, contextID)
	if err != nil && ctx.Err() == nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		return "", nil, &errTimedOut{after: d}
	}
	return raw, ledger, err
}

// failureReason is the class of a failed analysis call, for the retry line and status.error. It
// never carries the prompt, the answer, a header or a token, and not the error's own text, which
// can carry a response body.
func failureReason(err error) string {
	var to *errTimedOut
	var dns *net.DNSError
	var timeout net.Error
	var certificate *tls.CertificateVerificationError
	switch {
	case errors.As(err, &to):
		return to.Error()
	case httpx.Code(err) != 0:
		return fmt.Sprintf("HTTP status %d", httpx.Code(err))
	case errors.As(err, &dns):
		return "DNS lookup failed"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case strings.Contains(err.Error(), "read timed out"):
		return "no data from the agent within the read timeout"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &certificate):
		return "the server's certificate was not accepted"
	}
	return callFailed
}

// callFailed is failureReason's answer for an error of no known class.
const callFailed = "the call failed"

// said is an error whose text this provider wrote whole: it quotes no answer, record or script, so a
// log line may carry it (see errText).
type said string

func (e said) Error() string { return string(e) }

// ErrNoTurn is a read of an alert's records that HyperDX's rate limit left no room for: Records
// returns it, and the firing goes on without them (see openOrCover).
const ErrNoTurn = said("HyperDX's rate limit left no room for the question")

type atOnce struct{}

// AtOnce is ctx for a read of an alert's records that must not wait for HyperDX's rate limit: it is
// answered now or is ErrNoTurn.
func AtOnce(ctx context.Context) context.Context { return context.WithValue(ctx, atOnce{}, true) }

// IsAtOnce says ctx is AtOnce's.
func IsAtOnce(ctx context.Context) bool { return ctx.Value(atOnce{}) != nil }

// errText is err as a log line, a span and an Incident may carry it: the class of a failed call,
// or what the API server said was wrong by reason, field and kind of cause. It is not the
// error's own text: a refusal by the API server is its code, its reason and its fields, and an
// HTTP error is its status.
func errText(err error) string {
	var own said
	var nv *compare.NoVerdict
	var api apierrors.APIStatus
	switch {
	case errors.As(err, &nv):
		return nv.Error()
	case errors.As(err, &own):
		return own.Error()
	case errors.As(err, &api):
		return apiText(api.Status())
	}
	return failureReason(err)
}

// maxCauses is how many of the API server's causes apiText names.
const maxCauses = 5

// quotedKey is a map key in a field path, spec.x[key]; it is written as [...].
// A list's index is.
var quotedKey = regexp.MustCompile(`\[[^\]]*[^\]0-9][^\]]*\]`)

// apiText is an API server's refusal as its code, its reason and its causes, each by field and type.
func apiText(st metav1.Status) string {
	out := strings.TrimSpace(fmt.Sprintf("the API answered %d %s", st.Code, st.Reason))
	if st.Details == nil {
		return out
	}
	var causes []string
	for _, c := range st.Details.Causes {
		if len(causes) == maxCauses {
			causes = append(causes, fmt.Sprintf("and %d more", len(st.Details.Causes)-maxCauses))
			break
		}
		field := pyfmt.Cut(quotedKey.ReplaceAllString(c.Field, "[...]"), 128)
		if t := strings.TrimSpace(field + " " + string(c.Type)); t != "" {
			causes = append(causes, t)
		}
	}
	if len(causes) == 0 {
		return out
	}
	return out + ": " + strings.Join(causes, ", ")
}

// Because is what with, in brackets, the class of err when it has one: "the question failed
// (HTTP status 502)". It never carries the error's own text (see errText).
func Because(what string, err error) string {
	if t := errText(err); t != callFailed {
		return what + " (" + t + ")"
	}
	return what
}

// plainError is err that prints as errText and still unwraps to err, for an error a caller logs.
type plainError struct{ err error }

func (e plainError) Error() string { return errText(e.err) }
func (e plainError) Unwrap() error { return e.err }

// GatewayRefusedGroup is the group the agent gateway must allow for the analysis to be possible.
const GatewayRefusedGroup = "krateo:alert-provider"

// failureSentence is status.error of an analysis whose call failed: one fixed plain sentence per
// class, never the error's own text, which can carry parts of an answer. shutdown says the call was
// cut by the provider's own end.
func failureSentence(err error, shutdown bool) string {
	var to *errTimedOut
	var dns *net.DNSError
	switch code := httpx.Code(err); {
	case shutdown:
		return "The analysis failed: the provider was stopped before the agent answered."
	case code == 401 || code == 403:
		return fmt.Sprintf("The analysis isn't possible: the agent gateway refused access (%d). Check that the group %s is allowed.", code, GatewayRefusedGroup)
	case errors.As(err, &to), errors.Is(err, context.DeadlineExceeded), strings.Contains(err.Error(), "timed out"):
		return "The analysis failed: the agent gave no answer in time."
	case errors.As(err, &dns), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return "The analysis failed: the agent could not be reached."
	case code != 0:
		return fmt.Sprintf("The analysis failed: the agent answered with an error (HTTP %d).", code)
	}
	return "The analysis failed: the call to the agent failed."
}
