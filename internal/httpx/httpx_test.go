package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func get(t *testing.T, status int, body string, header http.Header) (*http.Response, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range header {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/x", nil)
	req.Header.Set("Authorization", "Bearer secret-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp, Check(resp)
}

func TestA400ReasonReachesTheErrorText(t *testing.T) {
	resp, err := get(t, 400, `{"message":"Invalid tile: groupBy needs a line chart"}`, nil)
	if err == nil {
		t.Fatal("no error")
	}
	if !strings.HasPrefix(err.Error(), "400 Client Error: Bad Request for url: "+resp.Request.URL.String()+": ") ||
		!strings.Contains(err.Error(), "groupBy needs a line chart") {
		t.Fatalf("error = %q", err)
	}
	if Code(err) != 400 {
		t.Fatalf("code = %d", Code(err))
	}
	if strings.Contains(err.Error(), "secret-key") {
		t.Fatal("the request's key is in the error")
	}
}

func TestAnEmptyBodyKeepsTheOldMessage(t *testing.T) {
	resp, err := get(t, 404, "", nil)
	if want := "404 Client Error: Not Found for url: " + resp.Request.URL.String(); err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestALargeBodyIsTruncatedToValidUTF8(t *testing.T) {
	// "é" is two bytes: an odd cut would split one.
	_, err := get(t, 500, strings.Repeat("é", 10000), nil)
	se := err.(*StatusError)
	if n := len(strings.TrimSuffix(se.Body, "…")); n > MaxBody || !strings.HasSuffix(se.Body, "…") || !utf8.ValidString(se.Body) {
		t.Fatalf("body is %d bytes, valid=%v, marked=%v", n, utf8.ValidString(se.Body), strings.HasSuffix(se.Body, "…"))
	}
	if len(err.Error()) > MaxBody+200 {
		t.Fatalf("error is %d bytes", len(err.Error()))
	}
}

func TestA429KeepsItsCode(t *testing.T) {
	_, err := get(t, 429, "slow down", http.Header{"Retry-After": {"3"}})
	if Code(err) != 429 || !strings.Contains(err.Error(), "429 Client Error: Too Many Requests") {
		t.Fatalf("error = %v", err)
	}
}

func TestASuccessIsNoError(t *testing.T) {
	if _, err := get(t, 200, "ok", nil); err != nil {
		t.Fatal(err)
	}
}
