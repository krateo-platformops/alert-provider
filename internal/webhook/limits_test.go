package webhook

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/tracing/tracingtest"
)

// kept is a Logger that keeps the Info messages.
type kept struct {
	mu   sync.Mutex
	info []string
}

func (k *kept) Info(msg string, _ ...any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.info = append(k.info, msg)
}
func (k *kept) Debug(string, ...any)             {}
func (k *kept) Warn(string, ...any)              {}
func (k *kept) Error(error, string, ...any)      {}
func (k *kept) WithValues(...any) logging.Logger { return k }
func (k *kept) WithName(string) logging.Logger   { return k }

func (k *kept) lines() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.info)
}

func (k *kept) want(t *testing.T, want ...string) {
	t.Helper()
	if got := k.lines(); !slices.Equal(got, want) {
		t.Errorf("log lines %q, want %q", got, want)
	}
}

func post(h http.Handler, body io.Reader) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/webhook", body))
	return w
}

// notification is a body of exactly n bytes, filled up in the message.
func notification(t *testing.T, n int) string {
	t.Helper()
	const start, end = `{"alertName":"🚨 a","state":"ALERT","body":"`, `","eventId":"e1","source":"hyperdx-alert"}`
	if n < len(start)+len(end) {
		t.Fatalf("%d bytes are too few", n)
	}
	return start + strings.Repeat("x", n-len(start)-len(end)) + end
}

const (
	accepted = "[webhook] '🚨 a' ALERT eventId=e1: the reconciler evaluates it on its next pass"
	tooLarge = "[webhook] a request was refused: 413 Request Entity Too Large (0 more since the last such line)"
)

// endless is a body without an end and without a length.
type endless struct{ read int64 }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	e.read += int64(len(p))
	return len(p), nil
}

func TestABodyUpToTheLimitIsANotification(t *testing.T) {
	for _, n := range []int{200, maxBody - 1, maxBody} {
		log := &kept{}
		if w := post(Handler(log), strings.NewReader(notification(t, n))); w.Code != 202 || w.Body.String() != "accepted" {
			t.Errorf("%d bytes: %d %q, want 202 accepted", n, w.Code, w.Body.String())
		}
		log.want(t, accepted)
	}
}

// Long texts in DefaultWebhookBody fit: a message of 4,096 characters and 2,500 of rows that JSON writes
// with 6 bytes each, and a title and a group of 1,000. HyperDX does not limit the group.
func TestALongNotificationFits(t *testing.T) {
	raw, err := json.Marshal(map[string]any{"alertName": strings.Repeat("\x01", 1000), "state": "ALERT",
		"body": `Group: "` + strings.Repeat("\x01", 1000) + "\"\n" + strings.Repeat("\x01", 4096+2500), "eventId": "e1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 50_000 || len(raw) > maxBody/4 {
		t.Errorf("the notification has %d bytes, the limit is %d", len(raw), maxBody)
	}
	if w := post(Handler(&kept{}), strings.NewReader(string(raw))); w.Code != 202 {
		t.Errorf("answered %d", w.Code)
	}
}

// MUTATION: reading r.Body without the limit fails this.
func TestABodyAboveTheLimitIsRefused(t *testing.T) {
	body := notification(t, maxBody+1)
	for name, r := range map[string]io.Reader{
		"with its length":    strings.NewReader(body),
		"without its length": io.MultiReader(strings.NewReader(body)),
	} {
		log := &kept{}
		w := post(Handler(log), r)
		if w.Code != 413 || w.Header().Get("Connection") != "close" {
			t.Errorf("%s: %d, Connection %q, want 413 and close", name, w.Code, w.Header().Get("Connection"))
		}
		log.want(t, tooLarge)
	}
}

// A length above the limit is answered before anything of the body is read.
// MUTATION: leaving that to MaxBytesReader fails this.
func TestABodyOfATooLargeLengthIsNotRead(t *testing.T) {
	log, body, w := &kept{}, &endless{}, httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/webhook", body)
	r.ContentLength = maxBody + 1
	Handler(log).ServeHTTP(w, r)
	if w.Code != 413 || body.read != 0 {
		t.Errorf("answered %d, and %d bytes of it were read, want 413 and 0", w.Code, body.read)
	}
	log.want(t, tooLarge)
}

func TestAnEndlessBodyIsReadUpToTheLimit(t *testing.T) {
	log, body := &kept{}, &endless{}
	if w := post(Handler(log), body); w.Code != 413 {
		t.Errorf("answered %d, want 413", w.Code)
	}
	if body.read > 2*maxBody {
		t.Errorf("read %d bytes of it", body.read)
	}
	log.want(t, tooLarge)
}

// MUTATION: a line for every refusal fails this.
func TestRefusalsAreLoggedOnceAMinute(t *testing.T) {
	log, at := &kept{}, time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	f := &refusals{log: log, now: func() time.Time { return at }}
	for range 1000 {
		f.answer(httptest.NewRecorder(), 413)
	}
	log.want(t, tooLarge)
	at = at.Add(refusalEvery)
	f.answer(httptest.NewRecorder(), 408)
	log.want(t, tooLarge, "[webhook] a request was refused: 408 Request Timeout (999 more since the last such line)")
}

// MUTATION: a server without ReadTimeout fails this.
func TestTheServerBoundsTheTimeOfARequest(t *testing.T) {
	srv := server(":0", http.NotFoundHandler())
	if srv.ReadTimeout != 30*time.Second || srv.ReadHeaderTimeout != 30*time.Second || srv.IdleTimeout != 2*time.Minute {
		t.Errorf("read %s, header %s, idle %s", srv.ReadTimeout, srv.ReadHeaderTimeout, srv.IdleTimeout)
	}
}

// The limits in use. Two bodies, one after the other, end within the time a request waits for a slot.
func TestTheFixedLimits(t *testing.T) {
	if want := (limits{body: 256 << 10, bodies: 32, wait: 10 * time.Second, read: 5 * time.Second}); fixed != want {
		t.Errorf("limits %+v, want %+v", fixed, want)
	}
	if 2*fixed.read > fixed.wait {
		t.Errorf("two bodies may take %s, a request waits for %s only", 2*fixed.read, fixed.wait)
	}
}

// Serve itself uses the server with the time limits: a head that does not end closes the connection.
// MUTATION: a plain http.Server in Serve fails this.
func TestServeUsesTheTimeLimits(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, was := l.Addr().String(), readTimeout
	_ = l.Close()
	readTimeout = 300 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, &kept{}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		readTimeout = was
	})
	var c net.Conn
	for range 100 {
		if c, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "POST /webhook HTTP/1.1\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Errorf("a head that does not end is still waited for: %v", err)
	}
}

// listen serves h with the server Serve uses, and returns its address.
func listen(t *testing.T, h http.Handler) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := server("", h)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().String()
}

// send opens a connection and sends text.
func send(t *testing.T, addr, text string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, text); err != nil {
		t.Fatal(err)
	}
	return c
}

// begin sends the head of a POST of length bytes and the start of its body.
func begin(t *testing.T, addr string, length int, start string) net.Conn {
	t.Helper()
	return send(t, addr, fmt.Sprintf("POST /webhook HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n%s", length, start))
}

func answer(t *testing.T, c net.Conn) int {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// MUTATION: a body without its own deadline fails this.
func TestASlowBodyIsAnswered408(t *testing.T) {
	log := &kept{}
	h := handler(log, limits{body: maxBody, bodies: 1, wait: time.Second, read: 300 * time.Millisecond})
	c := begin(t, listen(t, h), 100, `{"alertName":`)
	if code := answer(t, c); code != 408 {
		t.Errorf("answered %d, want 408", code)
	}
	log.want(t, "[webhook] a request was refused: 408 Request Timeout (0 more since the last such line)")
}

// A body that ends before its length is not a notification.
func TestABodyCutOffIsNotANotification(t *testing.T) {
	log := &kept{}
	c := begin(t, listen(t, Handler(log)), 100, `{"alertName":`)
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if code := answer(t, c); code != 400 {
		t.Errorf("answered %d, want 400", code)
	}
	log.want(t, "[webhook] a request was refused: 400 Bad Request (0 more since the last such line)")
}

// With every slot taken a request waits, gets 503 after the wait, and is served when a slot is free.
// MUTATION: a slot that is never given back fails this.
func TestTheNumberOfBodiesReadAtOnceIsBounded(t *testing.T) {
	log := &kept{}
	h := handler(log, limits{body: maxBody, bodies: 1, wait: 200 * time.Millisecond, read: time.Minute})
	r, w := io.Pipe()
	first := make(chan int, 1)
	go func() { first <- post(h, r).Code }()
	if _, err := io.WriteString(w, `{"alertName":"🚨 a","state":"ALERT",`); err != nil { // returns once the first one is reading
		t.Fatal(err)
	}
	if code := post(h, strings.NewReader(notification(t, 200))).Code; code != 503 {
		t.Errorf("beside a body that is being read: %d, want 503", code)
	}
	if code := serve(h, http.MethodGet, "/healthz"); code != 200 {
		t.Errorf("the probe gets %d", code)
	}
	_, _ = io.WriteString(w, `"eventId":"e1"}`)
	_ = w.Close()
	if code := <-first; code != 202 {
		t.Errorf("the first one: %d, want 202", code)
	}
	if code := post(h, strings.NewReader(notification(t, 200))).Code; code != 202 {
		t.Errorf("after it: %d, want 202", code)
	}
	log.want(t, "[webhook] a request was refused: 503 Service Unavailable (0 more since the last such line)", accepted, accepted)
}

// Bodies that do not end give their slots back, so a notification behind them is served.
// MUTATION: a body without its own deadline fails this.
func TestSlowBodiesDoNotKeepANotificationOut(t *testing.T) {
	addr := listen(t, handler(&kept{}, limits{body: maxBody, bodies: 2, wait: 10 * time.Second, read: time.Second}))
	for range 3 {
		begin(t, addr, 100, "{")
	}
	time.Sleep(200 * time.Millisecond) // they are in before the notification
	good := notification(t, 200)
	if code := answer(t, begin(t, addr, len(good), good)); code != 202 {
		t.Errorf("behind three slow bodies: %d, want 202", code)
	}
}

// one is a handler's limits with one slot.
var one = limits{body: 1000, bodies: 1, wait: 200 * time.Millisecond, read: time.Second}

// refuse sends requests that get 413, 408 and 400 to h, which has the limits one, and after each of them
// a notification, which finds the slot free. It returns how many requests it sent.
func refuse(t *testing.T, h http.Handler) int {
	t.Helper()
	addr, good, sent := listen(t, h), notification(t, 200), 0
	for _, c := range []struct {
		name string
		send func() net.Conn
		code int
	}{
		{"too large with its length", func() net.Conn { return begin(t, addr, 1001, "{") }, 413},
		{"too large without its length", func() net.Conn {
			return send(t, addr, "POST /webhook HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3e9\r\n"+strings.Repeat("x", 1001)+"\r\n")
		}, 413},
		{"slow", func() net.Conn { return begin(t, addr, 100, "{") }, 408},
		{"cut off", func() net.Conn {
			c := begin(t, addr, 100, "{")
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			return c
		}, 400},
	} {
		if code := answer(t, c.send()); code != c.code {
			t.Errorf("%s: %d, want %d", c.name, code, c.code)
		}
		if code := answer(t, begin(t, addr, len(good), good)); code != 202 {
			t.Errorf("after one that is %s: %d, want 202", c.name, code)
		}
		sent += 2
	}
	return sent
}

// MUTATION: a slot given back by an accepted body only fails this.
func TestASlotComesBackAfterARefusal(t *testing.T) {
	log := &kept{}
	refuse(t, handler(log, one))
	log.want(t, tooLarge, accepted, accepted, accepted, accepted)
}

// The limits hold behind the wrapper that writes the spans.
// MUTATION: a wrapper that hides the connection's deadline fails this.
func TestTheLimitsHoldWithTracingOn(t *testing.T) {
	rec := tracingtest.Install(t)
	h := Traced(handler(&kept{}, one))
	sent := refuse(t, h)
	if n := len(rec.Spans()); n != sent {
		t.Errorf("%d spans for %d requests", n, sent)
	}
	r, w := io.Pipe()
	first := make(chan int, 1)
	go func() { first <- post(h, r).Code }()
	if _, err := io.WriteString(w, `{"state":"ALERT"`); err != nil { // returns once the first one is reading
		t.Fatal(err)
	}
	if code := serve(h, http.MethodPost, "/webhook"); code != 503 {
		t.Errorf("beside a body that is being read: %d, want 503", code)
	}
	_, _ = io.WriteString(w, "}")
	_ = w.Close()
	if code := <-first; code != 202 {
		t.Errorf("the first one: %d, want 202", code)
	}
}

// A burst is served whole: a request waits for its turn.
func TestABurstIsServed(t *testing.T) {
	log := &kept{}
	h, body := Handler(log), notification(t, 4000)
	const burst = maxBodies + 8
	var wg sync.WaitGroup
	codes := make(chan int, burst)
	for range burst {
		wg.Go(func() { codes <- post(h, strings.NewReader(body)).Code })
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 202 {
			t.Errorf("one of %d got %d", burst, c)
		}
	}
	if n := len(log.lines()); n != burst {
		t.Errorf("%d lines, want %d", n, burst)
	}
}

// A list or an object where a text is expected reads as nothing, at any depth, and the fields beside it
// are read. JSON deeper than the decoder allows is not JSON.
// MUTATION: building the nested value fails this.
func TestNestedJSONIsPassedOver(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	objects := strings.Repeat(`{"name":`, 5000) + `"n"` + strings.Repeat("}", 5000)
	const nothing = "[webhook] '' ?: the reconciler evaluates it on its next pass"
	for _, c := range []struct{ name, body, line string }{
		{"a list as the title", `{"alertName":` + deep(5000) + `,"state":"ALERT"}`, "[webhook] '' ALERT: the reconciler evaluates it on its next pass"},
		{"the next name counts", `{"alertName":["x"],"title":{"a":1},"name":"n","state":"OK"}`, "[webhook] 'n' OK: the reconciler evaluates it on its next pass"},
		{"objects in alert", `{"alert":` + objects + `,"status":"firing"}`, "[webhook] '' FIRING: the reconciler evaluates it on its next pass"},
		{"alert's name", `{"alert":{"name":"n"},"status":"firing"}`, "[webhook] 'n' FIRING: the reconciler evaluates it on its next pass"},
		{"alert is a text", `{"alert":"n","title":7,"state":"ALERT"}`, "[webhook] '7' ALERT: the reconciler evaluates it on its next pass"},
		{"an unknown field", `{"x":` + deep(5000) + `,"title":"n","state":"OK"}`, "[webhook] 'n' OK: the reconciler evaluates it on its next pass"},
		{"too deep", `{"alertName":` + deep(100_000) + `}`, nothing},
		{"only brackets", strings.Repeat("[", maxBody), nothing},
		{"a list", `["a"]`, nothing},
		{"not JSON", "not json", nothing},
		{"two values", `{"title":"a"} {"title":"b"}`, nothing},
		{"empty", "", nothing},
	} {
		log := &kept{}
		if w := post(Handler(log), strings.NewReader(c.body)); w.Code != 202 {
			t.Errorf("%s: %d, want 202", c.name, w.Code)
		}
		if got := log.lines(); len(got) != 1 || got[0] != c.line {
			t.Errorf("%s: lines %.200q, want %q", c.name, got, c.line)
		}
	}
}
