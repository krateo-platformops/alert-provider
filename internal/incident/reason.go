package incident

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/httpx"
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
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "the call failed"
}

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
	case errors.As(err, &to), errors.Is(err, context.DeadlineExceeded), strings.Contains(err.Error(), "read timed out"):
		return "The analysis failed: the agent gave no answer in time."
	case errors.As(err, &dns), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return "The analysis failed: the agent could not be reached."
	case code != 0:
		return fmt.Sprintf("The analysis failed: the agent answered with an error (HTTP %d).", code)
	}
	return "The analysis failed: the call to the agent failed."
}
