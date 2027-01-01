package hyperdx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const planted = "made-up-value-4711"

// The words are zod's and HyperDX's own, as versions 2.46.0 and 2.47.0 write them.
func TestReasonsNameThePathAndTheRule(t *testing.T) {
	const other = "a rule this provider does not know (an answer of "
	for _, row := range []struct{ message, want string }{
		{"Body validation failed: tiles.0.config.select.0.where: String must contain at most 10000 character(s)",
			"tiles.0.config.select.0.where: String must contain at most 10000 character(s)"},
		{"Body validation failed: thresholdType: Invalid enum value. Expected 'above' | 'below', received '" + planted + "'; name: Required",
			"thresholdType: Invalid enum value; name: Required"},
		{"Body validation failed: threshold: Expected number, received string", "threshold: Expected number, received string"},
		{"Body validation failed: threshold: Number must be greater than or equal to 1", "threshold: Number must be greater than or equal to 1"},
		{"Body validation failed: tiles.0.config: Unrecognized key(s) in object: '" + planted + "'", "tiles.0.config: Unrecognized key(s) in object"},
		{"Body validation failed: tiles.0.config: The text " + planted + " is wrong", "tiles.0.config: " + other},
		{"Could not find the following source IDs: " + planted, "Could not find the following source IDs"},
		{"Dashboard not found", "Dashboard not found"},
		{"Invalid dashboard ID", "Invalid dashboard ID"},
		{"Body validation failed: tiles.0.config.sourceId: Invalid ObjectId or $variable reference",
			"tiles.0.config.sourceId: Invalid ObjectId or $variable reference"},
		{"Raw SQL alert query is invalid: near " + planted, "Raw SQL alert query is invalid"},
		{"Webhook URL must use HTTP or HTTPS", "Webhook URL must use HTTP or HTTPS"},
		{"Webhook URL resolves to a private or reserved address.", "Webhook URL resolves to a private or reserved address."},
		{"Slack Webhook URL https://" + planted + ".example/x does not have hostname that ends in 'slack.com'", other},
		{planted + " not found", other},
		{"Dashboard not found: " + planted, other},
		{planted + ": Required", other},
		{"near '" + planted + "; name: " + planted + "'", other},
		{"", other},
	} {
		got := reasons(400, []byte(`{"message":`+strings.TrimSpace(jsonString(row.message))+`}`))
		if !strings.HasPrefix(got, row.want) || strings.Contains(got, planted) {
			t.Errorf("%q\n got %q\nwant %q", row.message, got, row.want)
		}
	}
	if got := reasons(400, []byte("<html>"+planted)); !strings.HasPrefix(got, other) {
		t.Errorf("no JSON: %q", got)
	}
	for _, code := range []int{401, 404, 429, 500, 502} {
		if got := reasons(code, []byte(planted)); got != "" {
			t.Errorf("%d: %q", code, got)
		}
	}
	if got := reasons(422, nil); got != "" {
		t.Errorf("an empty answer: %q", got)
	}
}

func jsonString(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// Every call of the client gives an error with the reasons, never with the answer.
// MUTATION: leaving the answer in the error fails this.
func TestAnErrorOfTheClientHoldsNoAnswer(t *testing.T) {
	for _, code := range []int{400, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"message":"Body validation failed: interval: Invalid enum value. Expected '1m', received '` + planted + `'"}`))
		}))
		_, err := New(srv.URL, "k").ListAlerts(t.Context())
		srv.Close()
		if err == nil || strings.Contains(err.Error(), planted) {
			t.Errorf("%d: %v", code, err)
		}
		if named := err != nil && strings.HasSuffix(err.Error(), ": interval: Invalid enum value"); named != (code == 400) {
			t.Errorf("%d: %v", code, err)
		}
	}
}
