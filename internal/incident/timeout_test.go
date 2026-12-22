package incident

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/report"
)

// hang is an RCA that never answers: it returns only when its context ends.
func (c *writerCase) hang() {
	c.rcaRun = nil
	c.w.analyze = func(ctx context.Context, _, _ string) (string, []report.ToolResult, error) {
		c.mu.Lock()
		c.rca = append(c.rca, [2]string{})
		c.mu.Unlock()
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
}

func (c *writerCase) logged(sub string) bool {
	c.log.mu.Lock()
	defer c.log.mu.Unlock()
	for _, l := range c.log.lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// A call that runs past AnalysisTimeout is cut, is transient, is retried, and after the retries
// the incident is closed as a failed analysis that says it timed out. The slot is free after.
// MUTATION: dropping the WithTimeout in ask hangs the call (the test fails by its own deadline);
// classifying the cut as not transient fails the retry count.
func TestACallPastTheTimeoutIsRetriedThenClosedAsFailed(t *testing.T) {
	c, slept := retrying(t)
	c.w.cfg.AnalysisTimeout = 20 * time.Millisecond
	c.hang()
	done := make(chan struct{})
	go func() { c.fire(fireOpt{}); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the call was never cut")
	}
	eq(t, "rca calls", len(c.rca), 3) // the first and its two retries
	eq(t, "waits", len(*slept), 2)
	inc := c.kube.only(ns)
	eq(t, "state", st(inc)["state"], "Closed")
	eq(t, "closed reason", annotation(inc, AnnotationClosedReason), ClosedAnalysisFailed)
	if e := pyfmtStr(st(inc)["error"]); !strings.Contains(e, "the agent gave no answer in time") {
		t.Errorf("error %q", e)
	}
	if !c.logged("timed out after 20ms; retry 1 of 2 in 2m0s") {
		t.Errorf("no retry line with the reason: %v", c.log.lines)
	}
	eq(t, "slots held", len(c.w.slots), 0)
}

// "0" sets no bound: a slow call that would have been cut finishes.
func TestAZeroTimeoutDisablesTheBound(t *testing.T) {
	c, _ := retrying(t)
	c.w.cfg.AnalysisTimeout = 0
	c.w.analyze = func(ctx context.Context, _, _ string) (string, []report.ToolResult, error) {
		if _, ok := ctx.Deadline(); ok {
			t.Error("the call has a deadline")
		}
		time.Sleep(30 * time.Millisecond)
		return c.answer, nil, nil
	}
	c.fire(fireOpt{})
	eq(t, "state", st(c.kube.only(ns))["state"], "Open")
}

// A provider shutdown (the parent context ended) is not a timeout.
// MUTATION: dropping the ctx.Err() == nil test in ask reports it as a timeout.
func TestAShutdownIsNotATimeout(t *testing.T) {
	c, _ := retrying(t)
	c.w.cfg.AnalysisTimeout = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	c.w.analyze = func(ctx context.Context, _, _ string) (string, []report.ToolResult, error) {
		cancel()
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
	r := c.w.analysis(ctx, ns, "inc", "p", "id")
	if strings.Contains(r.transient, "timed out") || strings.Contains(pyfmtStr(r.st["error"]), "timed out") {
		t.Errorf("a shutdown read as a timeout: %q / %v", r.transient, r.st["error"])
	}
	eq(t, "transient", r.transient, "the call failed")
	eq(t, "slots held", len(c.w.slots), 0)
}

// The slot a timed-out call held is free: with one slot, a second call is not blocked.
func TestTheSlotIsReleasedAfterATimeout(t *testing.T) {
	c := newCase(t)
	c.w.cfg.AnalysisTimeout = 10 * time.Millisecond
	c.w.slots = make(chan struct{}, 1)
	c.hang()
	for i := 0; i < 2; i++ {
		done := make(chan result)
		go func() { done <- c.w.analysis(context.Background(), ns, "inc", "p", "id") }()
		select {
		case r := <-done:
			eq(t, "transient", r.transient, "timed out after 10ms")
		case <-time.After(5 * time.Second):
			t.Fatalf("call %d blocked: the slot was not released", i)
		}
	}
}

func TestTheReasonOfAFailedCall(t *testing.T) {
	refused := func() error {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := l.Addr().String()
		l.Close()
		_, err := (&http.Client{}).Get("http://" + addr)
		return err
	}()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte("secret-body"))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	status := httpx.Check(resp)

	for _, c := range []struct {
		err  error
		want string
	}{
		{refused, "connection refused"},
		{&net.DNSError{Err: "no such host", Name: "agent"}, "DNS lookup failed"},
		{status, "HTTP status 503"},
		{&errTimedOut{after: 30 * time.Minute}, "timed out after 30m0s"},
		{errors.New("x: read timed out (read timeout=15m0s)"), "no data from the agent within the read timeout"},
		{syscall.ECONNRESET, "connection reset"},
		{errors.New("boom"), "the call failed"},
	} {
		got := failureReason(c.err)
		eq(t, c.err.Error(), got, c.want)
		if strings.Contains(got, "secret-body") {
			t.Errorf("reason carries a body: %q", got)
		}
	}
	// An empty answer and an answer that is only the model's error name themselves.
	eq(t, "empty", evaluate("", nil, nil).transient, "the answer was empty")
	eq(t, "model error", evaluate("LLM error: 429", nil, nil).transient, "the answer was only the model's error")
}

// A refused connection reaches the retry line with its reason.
func TestTheRetryLineNamesTheReason(t *testing.T) {
	c, _ := retrying(t)
	c.rcaErr = &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	c.fire(fireOpt{})
	if !c.logged("connection refused; retry 1 of 2 in 2m0s") {
		t.Errorf("lines: %v", c.log.lines)
	}
}
