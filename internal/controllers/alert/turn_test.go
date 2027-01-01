package alert

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/ratelimit"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/httpx"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx/hyperdxtest"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// turnCase is a firing whose records are read from a fake HyperDX under a governor. read is one
// read of them, over a 60 s window.
func turnCase(t *testing.T) (*hyperdxtest.API, *ratelimit.Governor, string, func() ([]compare.Row, error)) {
	t.Helper()
	return turnCaseWith(t, ctx)
}

// turnCaseWith is turnCase with the context the records are read in.
func turnCaseWith(t *testing.T, in context.Context) (*hyperdxtest.API, *ratelimit.Governor, string, func() ([]compare.Row, error)) {
	t.Helper()
	api := hyperdxtest.New()
	t.Cleanup(api.Close)
	api.SetSeries([]any{map[string]any{"group": []any{"Pod a: BackOff"}, "series_0.data": 3}})
	h := newHarness(t)
	g := governor(t)
	var records incident.Records
	f := h.conn.firings
	f.hdx, f.turns = func() *hyperdx.Client { return hyperdx.New(api.URL, "k") }, g
	f.fire = func(_ context.Context, _ incident.Alert, r incident.Records) { records = r }
	f.start(ctx, alertCR(k, "w", v1alpha1.AlertStatus{}), map[string]any{"id": "src-1"}, "ALERT", maintenance{at: time.Now()})
	if records == nil {
		t.Fatal("the alert did not fire")
	}
	return api, g, f.hdx().RateLimitKey(), func() ([]compare.Row, error) { return records(in, "w", 60) }
}

func window(t *testing.T, req map[string]any) float64 {
	t.Helper()
	start, ok1 := req["startTime"].(float64)
	end, ok2 := req["endTime"].(float64)
	if !ok1 || !ok2 {
		t.Fatalf("no window in %v", req)
	}
	return end - start
}

// A firing's read that HyperDX refuses for its rate limit is asked again once the time it named is
// over, with a window that reaches back over the wait, and the passes hear of the refusal.
// MUTATION: calling RecordCounts without inTurn fails this.
func TestARefusedReadOfTheRecordsIsAskedAgain(t *testing.T) {
	api, g, key, read := turnCase(t)
	calls, held := 0, time.Duration(0)
	api.FailHeader = http.Header{"Retry-After": {"1"}}
	api.Fail = func(_, kind, _ string) int {
		if calls++; kind == "charts" && calls == 1 {
			return http.StatusTooManyRequests
		}
		held = heldFor(g, key)
		return 0
	}
	began := time.Now()
	rows, err := read()
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "rows", rows, []compare.Row{{Record: "Pod a: BackOff", Count: 3}})
	eq(t, "calls", calls, 2)
	eq(t, "held at the second call", held, time.Duration(0))
	if d := time.Since(began); d < 900*time.Millisecond {
		t.Errorf("asked again after %s, before the time HyperDX named", d)
	}
	reqs := api.SeriesRequests()
	eq(t, "answered requests", len(reqs), 1)
	if w := window(t, reqs[0]); w < 61000 {
		t.Errorf("window of %v ms does not reach back over the wait", w)
	}
}

// While a pass's refusal holds HyperDX's key, a firing's read waits and spends no request.
func TestAReadOfTheRecordsWaitsForThePassesHold(t *testing.T) {
	api, g, key, read := turnCase(t)
	g.Observe(ctx, ratelimit.Signal{Key: key, Throttled: true, RetryAfter: time.Second})
	began := time.Now()
	if _, err := read(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(began); d < 900*time.Millisecond {
		t.Errorf("asked after %s, while the key was held", d)
	}
	eq(t, "requests", len(api.SeriesRequests()), 1)
}

// Without a refusal the read is asked at once, over the window it was given.
func TestAReadOfTheRecordsWithoutARefusalDoesNotWait(t *testing.T) {
	api, _, _, read := turnCase(t)
	if _, err := read(); err != nil {
		t.Fatal(err)
	}
	eq(t, "window", window(t, api.SeriesRequests()[0]), float64(60000))
}

// A hold longer than maxTurn is not waited for: the firing gives up, and the next pass retries it.
func TestAReadOfTheRecordsGivesUpOnALongHold(t *testing.T) {
	api, g, key, read := turnCase(t)
	calls := 0
	api.FailHeader = http.Header{"Retry-After": {"3600"}}
	api.Fail = func(string, string, string) int { calls++; return http.StatusTooManyRequests }
	began := time.Now()
	_, err := read()
	eq(t, "the refusal", httpx.Code(err), http.StatusTooManyRequests)
	if heldFor(g, key) <= maxTurn {
		t.Error("the passes do not hear of the refusal")
	}
	_, err = read()
	if !errors.Is(err, incident.ErrNoTurn) {
		t.Errorf("err %v, want no turn", err)
	}
	eq(t, "calls", calls, 1)
	if d := time.Since(began); d > 30*time.Second {
		t.Errorf("waited %s", d)
	}
}

// The read an opening incident makes does not wait, whether the key is held or the read itself is refused.
// MUTATION: ignoring AtOnce in inTurn fails this.
func TestAReadAtOnceDoesNotWait(t *testing.T) {
	for _, held := range []bool{true, false} {
		api, g, key, read := turnCaseWith(t, incident.AtOnce(ctx))
		if held {
			g.Observe(ctx, ratelimit.Signal{Key: key, Throttled: true, RetryAfter: 20 * time.Second})
		} else {
			api.FailHeader = http.Header{"Retry-After": {"20"}}
			api.Fail = func(string, string, string) int { return http.StatusTooManyRequests }
		}
		began := time.Now()
		if _, err := read(); !errors.Is(err, incident.ErrNoTurn) {
			t.Errorf("held %v: err %v, want no turn", held, err)
		}
		if d := time.Since(began); d > 5*time.Second {
			t.Errorf("held %v: waited %s", held, d)
		}
	}
}

// Setup hands the firings the governor the passes wait on; without it a read never waits.
func TestSetupGivesTheFiringsTheGovernor(t *testing.T) {
	src, err := os.ReadFile("alert.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "turns: o.Controller.RateLimitGovernor,"); n != 1 {
		t.Errorf("the firings get the governor %d times, want once", n)
	}
}
