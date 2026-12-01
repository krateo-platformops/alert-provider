package hyperdx_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

// The proof's old-form.py shares HyperDX's per-key limit (100 requests a minute on /api/v2) with
// alert-provider, so it has to ride out a 429 the way the product does: wait Retry-After, retry a
// bounded number of times, then fail loudly. Run against a fake that answers 429 first.
func runOldForm(t *testing.T, refusals int32, header string) (string, int32, error) {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= refusals {
			if header != "" {
				w.Header().Set(header, "0")
			}
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v2/sources":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "s", "kind": "metric"}}})
		case r.URL.Path == "/api/v2/webhooks":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "w"}}})
		case r.URL.Path == "/api/v2/dashboards":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "d", "tiles": []any{map[string]any{"id": "t"}}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "alert-1"}})
		}
	}))
	defer srv.Close()
	cmd := exec.Command(py, "-I", "../../hack/hyperdx-proof/old-form.py", srv.URL, "ctl", "disk")
	cmd.Env = []string{"HDX_KEY=k"}
	out, err := cmd.CombinedOutput()
	return string(out), calls.Load(), err
}

func TestOldFormRetriesA429(t *testing.T) {
	for _, header := range []string{"Retry-After", "RateLimit-Reset"} {
		out, calls, err := runOldForm(t, 2, header)
		if err != nil || !strings.Contains(out, "alert-1") {
			t.Fatalf("%s: err %v, output %q", header, err, out)
		}
		if calls != 6 { // two refusals, then sources, webhooks, dashboards, alerts
			t.Errorf("%s: %d calls, want 6", header, calls)
		}
	}
}

func TestOldFormFailsLoudlyAfterTheBound(t *testing.T) {
	out, calls, err := runOldForm(t, 1000, "Retry-After")
	if err == nil || !strings.Contains(out, "still answered 429 after 5 retries") {
		t.Fatalf("err %v, output %q", err, out)
	}
	if calls != 6 {
		t.Errorf("%d calls, want 6 (one try and five retries)", calls)
	}
}
