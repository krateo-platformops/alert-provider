// Package webhook serves the HyperDX webhook and the health probe on one port.
package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/incident"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
	"github.com/krateo-platformops/alert-provider/internal/tracing"
)

// What one notification may use. HyperDX 2.46 fills DefaultWebhookBody with a title (an emoji and the
// alert's name), the message, at most 2,500 characters of sample rows and the group's name; each is a
// JSON string, in which a character takes at most 6 bytes. As a rule that is a few KiB, and about 50 KiB
// with a message of 4,096 characters and a group's name of 1,000. HyperDX cuts neither the group's name
// nor a message that repeats it, so a group by a very long value can exceed maxBody.
const (
	// maxBody is the largest body read, in bytes. A larger one is answered 413, which HyperDX does not
	// send again: it records the failure on the alert and goes on using the webhook.
	maxBody = 256 << 10
	// maxBodies is how many bodies are read at once: 8 MiB when each is as large as maxBody. More
	// requests wait in the order they came, for at most bodyWait, and are then answered 503, which HyperDX
	// tries again.
	maxBodies = 32
	bodyWait  = 10 * time.Second
	// bodyTime is how long the reading of one body may take, from the moment its turn has come; after it
	// the answer is 408. It is half of bodyWait, so a turn comes back while others still wait for it.
	// HyperDX sends head and body together, and gives a notification 30 seconds itself.
	bodyTime = 5 * time.Second
	// idleTimeout closes a connection on which no further request comes.
	idleTimeout = 2 * time.Minute
	// refusalEvery is the shortest time between two log lines about refused requests.
	refusalEvery = time.Minute
)

// readTimeout bounds the reading of a request's head, and of its body until bodyTime takes its place.
// It is a variable for the test of Serve only.
var readTimeout = 30 * time.Second

// limits are the constants above, as the handler uses them.
type limits struct {
	body   int64
	bodies int
	wait   time.Duration
	read   time.Duration
}

var fixed = limits{body: maxBody, bodies: maxBodies, wait: bodyWait, read: bodyTime}

// Handler answers GET /healthz with 200 and any POST, on any path, as a HyperDX notification: 202
// after logging it. HyperDX redacts the webhook URL path to /**** in its API and may deliver to a
// redacted path, so the path is not checked. A body that is too large, too slow or cut off is refused
// (413, 408, 400) and not logged as a notification.
func Handler(log logging.Logger) http.Handler {
	return handler(log, fixed)
}

func handler(log logging.Logger, lim limits) http.Handler {
	slots := make(chan struct{}, lim.bodies)
	refused := &refusals{log: log, now: time.Now}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if r.URL.Path == "/healthz" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPost:
			if r.ContentLength > lim.body {
				refused.answer(w, http.StatusRequestEntityTooLarge)
				return
			}
			if !take(r.Context(), slots, lim.wait) {
				refused.answer(w, http.StatusServiceUnavailable)
				return
			}
			defer func() { <-slots }()
			// In the place of the server's ReadTimeout. Only a writer without a connection refuses it.
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(lim.read))
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lim.body))
			if err != nil {
				refused.answer(w, statusOf(err))
				return
			}
			// Bound to the request's server span, when tracing is on.
			incident.Process(logging.WithContext(log, r.Context()), decode(raw))
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("accepted"))
		default:
			http.Error(w, "Unsupported method ("+r.Method+")", http.StatusNotImplemented)
		}
	})
}

// take waits for a free slot, for at most wait.
func take(ctx context.Context, slots chan<- struct{}, wait time.Duration) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// statusOf is the answer to a body that could not be read.
func statusOf(err error) int {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, os.ErrDeadlineExceeded):
		return http.StatusRequestTimeout
	}
	return http.StatusBadRequest
}

// refusals answers the refused requests and logs them: the status and how many there were, nothing of
// the request, and at most one line per refusalEvery.
type refusals struct {
	log  logging.Logger
	now  func() time.Time
	mu   sync.Mutex
	last time.Time
	more int
}

func (f *refusals) answer(w http.ResponseWriter, code int) {
	// The rest of the body is not read, so the connection cannot carry another request.
	w.Header().Set("Connection", "close")
	http.Error(w, http.StatusText(code), code)
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if !f.last.IsZero() && now.Sub(f.last) < refusalEvery {
		f.more++
		return
	}
	f.log.Info(fmt.Sprintf("[webhook] a request was refused: %d %s (%d more since the last such line)", code, http.StatusText(code), f.more))
	f.last, f.more = now, 0
}

// scalar is a JSON text, number or boolean. A list or an object reads as nothing: no field of a
// notification is one, and it is passed over without being built, however deep it is.
type scalar struct{ v any }

func (s *scalar) UnmarshalJSON(b []byte) error {
	s.v = nil
	if len(b) == 0 || b[0] == '{' || b[0] == '[' {
		return nil
	}
	v, err := pyfmt.Decode(b)
	s.v = v
	return err
}

// nested is the "alert" object of a notification, of which only the name is read.
type nested struct{ name scalar }

func (n *nested) UnmarshalJSON(b []byte) error {
	n.name = scalar{}
	if len(b) == 0 || b[0] != '{' {
		return nil
	}
	var v struct {
		Name scalar `json:"name"`
	}
	err := json.Unmarshal(b, &v)
	n.name = v.Name
	return err
}

// decode is the part of a notification that incident.Process reads. A body that is not a JSON object
// has none of it.
func decode(raw []byte) map[string]any {
	var n struct {
		AlertName scalar `json:"alertName"`
		Title     scalar `json:"title"`
		Name      scalar `json:"name"`
		Alert     nested `json:"alert"`
		State     scalar `json:"state"`
		Status    scalar `json:"status"`
		Body      scalar `json:"body"`
		EventID   scalar `json:"eventId"`
	}
	if err := json.Unmarshal(raw, &n); err != nil {
		return map[string]any{}
	}
	return map[string]any{
		"alertName": n.AlertName.v, "title": n.Title.v, "name": n.Name.v,
		"alert": map[string]any{"name": n.Alert.name.v},
		"state": n.State.v, "status": n.Status.v, "body": n.Body.v, "eventId": n.EventID.v,
	}
}

// Route is the webhook's route on its server spans: HyperDX may deliver to any path (see Handler),
// so the span is named after the endpoint, never after the path it was sent to.
const Route = "/webhook"

// Traced is h with a Server span per request when tracing is on, and h itself when it is off.
// The span is "<METHOD> /webhook", its http.route is Route, and its status is Error on a 5xx only:
// a 4xx is the client's. The readiness probe's GET /healthz gets no span. An inbound traceparent
// is honoured (the global propagator). Neither the body nor a header is recorded, and the raw path
// is dropped on export (tracing's redactor).
func Traced(h http.Handler) http.Handler {
	if !tracing.Enabled() {
		return h
	}
	traced := otelhttp.NewHandler(h, Route,
		otelhttp.WithFilter(func(r *http.Request) bool { return r.URL.Path != "/healthz" }),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method + " " + Route }),
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Pattern = Route // otelhttp reads http.route from it when the span starts
		traced.ServeHTTP(w, r)
	})
}

// server is the HTTP server of h, with its time limits.
func server(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: readTimeout, ReadTimeout: readTimeout, IdleTimeout: idleTimeout}
}

// Serve serves Handler, Traced, on addr until ctx is done.
func Serve(ctx context.Context, addr string, log logging.Logger) error {
	srv := server(addr, Traced(Handler(log)))
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
