package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// planted is a made-up value the fake HyperDX repeats in its answers.
const planted = "made-up-value-4711"

// A refused login is logged by its status, the page it redirects to and that page's error code; the
// answer is not.
// MUTATION: logging the whole Location fails this.
func TestARefusedLoginLogsNoAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/installation" {
			_, _ = w.Write([]byte(`{"isTeamExisting": true}`))
			return
		}
		w.Header().Set("Location", "http://localhost:3000/login?err=authFail&email="+planted)
		w.WriteHeader(http.StatusSeeOther)
		_, _ = w.Write([]byte("no user " + planted))
	}))
	defer srv.Close()
	var lines []string
	err := Run(context.Background(), Config{URL: srv.URL, Email: "admin@example.invalid", Password: planted, Tries: 1, Wait: time.Millisecond,
		Logf: func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }}, nil)
	if err == nil || strings.Contains(err.Error(), planted) {
		t.Errorf("err %v", err)
	}
	all := strings.Join(lines, "\n")
	if strings.Contains(all, planted) {
		t.Errorf("a log line repeats the answer:\n%s", all)
	}
	if want := "[login] 303 loc=/login?err=authFail body of 26 characters"; !strings.Contains(all, want) {
		t.Errorf("no line %q in\n%s", want, all)
	}
}

func TestFieldsNamesNoValue(t *testing.T) {
	if got := fields(map[string]any{"key": planted, "email": planted}); got != "its fields: email, key" {
		t.Errorf("%q", got)
	}
	if got := fields(planted); got != "the answer is not an object" {
		t.Errorf("%q", got)
	}
}
