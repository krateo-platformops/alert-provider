package incident

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// authnStub is an authn whose exchange hands out JWTs of a chosen life. The tokens are built at
// run time, so nothing in the source looks like one.
type authnStub struct {
	srv   *httptest.Server
	mu    sync.Mutex
	life  time.Duration // the life of the next JWT
	fail  bool
	calls int
	n     int
}

func newAuthnStub(t *testing.T, life time.Duration) *authnStub {
	a := &authnStub{life: life}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.calls++
		if a.fail {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		a.n++
		enc := base64.RawURLEncoding.EncodeToString
		claims, _ := json.Marshal(map[string]any{"exp": time.Now().Add(a.life).Unix()})
		tok := strings.Join([]string{enc([]byte("h")), enc(claims), enc([]byte(fmt.Sprintf("sig%d", a.n)))}, ".")
		_ = json.NewEncoder(w).Encode(map[string]string{"accessToken": tok})
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *authnStub) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

func (a *authnStub) set(life time.Duration, fail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.life, a.fail = life, fail
}

func serviceJWT(t *testing.T, a *authnStub) (*ServiceJWT, *logLines) {
	f := filepath.Join(t.TempDir(), "sa")
	if err := os.WriteFile(f, []byte("projected"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &logLines{}
	return &ServiceJWT{URL: a.srv.URL, TokenFile: f, Log: log}, log
}

func (l *logLines) has(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// A cached JWT that outlives the call and the margin is reused.
func TestACachedJWTThatOutlivesTheCallIsReused(t *testing.T) {
	a := newAuthnStub(t, time.Hour)
	s, _ := serviceJWT(t, a)
	get := s.ValidFor(30 * time.Minute)
	first := get(context.Background())
	if first == "" || get(context.Background()) != first || a.count() != 1 {
		t.Fatalf("exchanges %d, want 1 and the same token", a.count())
	}
}

// A JWT that is valid now but would expire inside the call is exchanged again.
func TestACachedJWTThatExpiresInsideTheCallIsExchangedAgain(t *testing.T) {
	a := newAuthnStub(t, 10*time.Minute)
	s, _ := serviceJWT(t, a)
	first := s.ValidFor(time.Minute)(context.Background())
	a.set(time.Hour, false)
	second := s.ValidFor(30 * time.Minute)(context.Background())
	if second == "" || second == first || a.count() != 2 {
		t.Fatalf("exchanges %d, want 2 and a new token", a.count())
	}
	if s.ValidFor(30*time.Minute)(context.Background()) != second || a.count() != 2 {
		t.Fatal("the new token, which outlives the call, was not reused")
	}
}

// Get keeps its meaning for a short call: reused until a minute before its expiry.
func TestGetStillReusesUntilTheMargin(t *testing.T) {
	a := newAuthnStub(t, 10*time.Minute)
	s, _ := serviceJWT(t, a)
	s.Get(context.Background())
	s.Get(context.Background())
	if a.count() != 1 {
		t.Fatalf("exchanges %d, want 1", a.count())
	}
}

// A call with no bound exchanges every time.
func TestAnUnboundedCallExchangesEveryTime(t *testing.T) {
	a := newAuthnStub(t, time.Hour)
	s, log := serviceJWT(t, a)
	get := s.ValidFor(0)
	x, y := get(context.Background()), get(context.Background())
	if x == y || a.count() != 2 {
		t.Fatalf("exchanges %d, want 2 distinct tokens", a.count())
	}
	if log.has("shorter than") != 0 {
		t.Error("an unbounded call logged a short-life line")
	}
}

// A fresh JWT that is shorter than the call is used, and the log says so once.
func TestAShortLivedJWTIsUsedAndLoggedOnce(t *testing.T) {
	a := newAuthnStub(t, 5*time.Minute)
	s, log := serviceJWT(t, a)
	get := s.ValidFor(30 * time.Minute)
	x, y := get(context.Background()), get(context.Background())
	if x == "" || y == "" || a.count() != 2 {
		t.Fatalf("exchanges %d, want one per call with a token each", a.count())
	}
	if n := log.has("shorter than the 30m0s"); n != 1 {
		t.Errorf("short-life lines: %d, want 1", n)
	}
	for _, l := range log.lines {
		if strings.Contains(l, x) || strings.Contains(l, y) {
			t.Error("a log line holds a token")
		}
	}
}

// When the exchange fails and the cached JWT is still valid, it is used.
func TestAFailedExchangeFallsBackToAJWTStillValid(t *testing.T) {
	a := newAuthnStub(t, 10*time.Minute)
	s, log := serviceJWT(t, a)
	first := s.ValidFor(time.Minute)(context.Background())
	a.set(time.Hour, true)
	if got := s.ValidFor(30 * time.Minute)(context.Background()); got != first || got == "" {
		t.Fatal("the still-valid cached JWT was not used")
	}
	if log.has("using the cached JWT") != 1 {
		t.Error("the fallback was not logged")
	}
}

// When the exchange fails and the cached JWT has expired, there is none.
func TestAFailedExchangeWithAnExpiredJWTGivesNone(t *testing.T) {
	a := newAuthnStub(t, 10*time.Minute)
	s, log := serviceJWT(t, a)
	s.ValidFor(time.Minute)(context.Background())
	s.exp = float64(time.Now().Unix() - 5)
	a.set(time.Hour, true)
	if got := s.ValidFor(30 * time.Minute)(context.Background()); got != "" {
		t.Fatal("an expired JWT was returned")
	}
	if log.has("continuing without a JWT") != 1 {
		t.Error("the failure was not logged")
	}
}
