package alert

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/krateo-platformops/alert-provider/internal/sqlguard"
)

// namespaceKey is the resource attribute that says which namespace a row, a span or a point belongs to.
const namespaceKey = "k8s.namespace.name"

// scope says which Alerts read the rows of their own namespace only. An Alert in the home namespace, or in a namespace named
// in config.platformNamespaces, reads every row (the platform's own alerts look across namespaces); an Alert in
// any other namespace counts, aggregates and shows the rows of its own namespace.
//
// The condition stands in front of the Alert's own text, which follows in brackets and must be a plain row expression
// (sqlguard). An Alert whose text is refused is not evaluated. Rows that carry no namespace attribute are not read by such an
// Alert.
//
// The zero scope is for tests; Setup needs a home namespace.
type scope struct {
	home     string
	platform map[string]bool
}

func newScope(home string, platform []string) scope {
	s := scope{home: home, platform: map[string]bool{}}
	for _, ns := range platform {
		if ns = strings.TrimSpace(ns); ns != "" {
			s.platform[ns] = true
		}
	}
	return s
}

// forced says an Alert in ns reads its own namespace only.
func (s scope) forced(ns string) bool { return s.home != "" && ns != s.home && !s.platform[ns] }

// ownRows is the row filter that keeps an Alert of ns to its own namespace.
func ownRows(ns string) string {
	return "ResourceAttributes[" + sqlString(namespaceKey) + "] = " + sqlString(ns)
}

// refusal is the fixed sentence of an Alert whose text is refused: the class of the text, never the text.
func refusal(field, why string) string {
	return fmt.Sprintf("an Alert outside the platform namespaces reads the rows of its own namespace, and its %s may only be a plain row expression (%s).", field, why)
}

// where is the text HyperDX and the provider's own reads use for an Alert of ns whose where is user: user itself when the
// Alert is not forced, else the namespace condition and user in brackets after it. A non-empty second value is the refusal;
// the first is then empty and must not be used.
func (s scope) where(ns, user string) (string, string) {
	if !s.forced(ns) {
		return user, ""
	}
	if strings.TrimSpace(user) == "" {
		return ownRows(ns), ""
	}
	if why := sqlguard.Check(user); why != "" {
		return "", refusal("where", why)
	}
	return ownRows(ns) + " AND (" + user + ")", ""
}

// field checks the Alert's other expressions (value, evidenceWhere) and returns the refusal, "" when there is none.
func (s scope) field(ns, name, user string) string {
	if !s.forced(ns) || strings.TrimSpace(user) == "" {
		return ""
	}
	if why := sqlguard.Check(user); why != "" {
		return refusal(name, why)
	}
	return ""
}

// generated is where for a filter the provider wrote itself (a metric Alert's labels).
func (s scope) generated(ns, filter string) string {
	if !s.forced(ns) {
		return filter
	}
	if filter == "" {
		return ownRows(ns)
	}
	return ownRows(ns) + " AND (" + filter + ")"
}

// The forms of the metric name and the groupBy keys of a metric Alert outside the platform namespaces.
var (
	// metricNameForm: the characters of an OpenTelemetry or Prometheus metric name.
	metricNameForm = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,256}$`)
	// groupKeyForm: an attribute key as the platform's own alerts write it: lower case, dotted (k8s.pod.name,
	// app.kubernetes.io/name).
	groupKeyForm = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_/-]+)+$`)
)

func nameRefusal(what, rule string) string {
	return fmt.Sprintf("an Alert outside the platform namespaces reads the rows of its own namespace, and its %s may only %s.", what, rule)
}

// metricName is the refusal of a metric name, "" when ns is not forced or the name has the form.
func (s scope) metricName(ns, name string) string {
	if !s.forced(ns) || metricNameForm.MatchString(name) {
		return ""
	}
	return nameRefusal("metric name", "hold letters, digits and _ . : / -")
}

// groupKeys is the refusal of the group keys, "" when ns is not forced or each key has the form.
func (s scope) groupKeys(ns string, keys []string) string {
	if !s.forced(ns) {
		return ""
	}
	for _, k := range keys {
		if !groupKeyForm.MatchString(k) {
			return nameRefusal("groupBy keys", "be lower-case dotted attribute keys such as k8s.pod.name")
		}
	}
	return ""
}
