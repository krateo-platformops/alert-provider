// Package httpx holds the HTTP error every outbound call of the alert provider reports.
package httpx

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// MaxBody is how much of an error response's body a StatusError keeps.
const MaxBody = 2048

// StatusError is a 4xx or 5xx answer. Its message is the one Python's requests raised, which the
// Alert and Incident statuses carry.
type StatusError struct {
	Code int
	URL  string
	// Throttled means the server refused the call for its rate limit (a 429, or what
	// provider-runtime's httpsignal reads as one); RetryAfter is then how long it asked the client
	// to wait, or the caller's default when it named no time. Only a client that reads the
	// rate-limit headers sets them.
	Throttled  bool
	RetryAfter time.Duration
	// Body is a bounded, single-line excerpt of the response body (at most MaxBody bytes of valid
	// UTF-8, trimmed): where HyperDX says why it refused a payload. Never a request header or
	// request body, which may carry the access key.
	Body string
}

func (e *StatusError) Error() string {
	kind := "Client"
	if e.Code >= 500 {
		kind = "Server"
	}
	msg := fmt.Sprintf("%d %s Error: %s for url: %s", e.Code, kind, http.StatusText(e.Code), e.URL)
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// excerpt is at most MaxBody bytes of b as valid UTF-8 on one line, trimmed; "…" marks a cut.
func excerpt(b []byte) string {
	cut := len(b) > MaxBody
	if cut {
		b = b[:MaxBody]
	}
	s := strings.Join(strings.Fields(strings.ToValidUTF8(string(b), "")), " ")
	if cut && s != "" {
		s += "…"
	}
	return s
}

// Check is a StatusError for a 4xx or 5xx response, else nil. It reads at most MaxBody+1 bytes of
// the body for the error's Body; the caller still closes it.
func Check(resp *http.Response) error {
	if resp.StatusCode < 400 || resp.StatusCode >= 600 {
		return nil
	}
	var b []byte
	if resp.Body != nil {
		b, _ = io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	}
	return &StatusError{Code: resp.StatusCode, URL: resp.Request.URL.String(), Body: excerpt(b)}
}

// CheckBody is Check for a caller that has already read the body.
func CheckBody(resp *http.Response, body []byte) error {
	if resp.StatusCode < 400 || resp.StatusCode >= 600 {
		return nil
	}
	return &StatusError{Code: resp.StatusCode, URL: resp.Request.URL.String(), Body: excerpt(body)}
}

// Code is the status code of a StatusError in err's chain, or 0.
func Code(err error) int {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

// Throttled is the wait a throttled StatusError in err's chain asks for, and whether there is one.
func Throttled(err error) (time.Duration, bool) {
	var se *StatusError
	if errors.As(err, &se) && se.Throttled {
		return se.RetryAfter, true
	}
	return 0, false
}
