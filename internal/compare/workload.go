package compare

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// AnnotationWorkloads, on an incident a firing opened, lists the workloads whose records opened it, as
// "<namespace>/<name>", comma separated, at most MaxWorkloads: the workload the incident is about. The comparison shows it
// beside the root cause, and Decide holds a "same" answer to it. An incident without it (opened by an older version) is not
// held to anything.
const AnnotationWorkloads = "observability.krateo.io/workloads"

// MaxWorkloads bounds the annotation.
const MaxWorkloads = 20

// ReasonWorkloadsDiffer is the fixed reason logged when a "same" answer is overruled (see Decide).
const ReasonWorkloadsDiffer = "the records are about another workload than the incident's and the answer names no shared cause found in its root cause"

// minSharedCause is the shortest phrase that can name a shared cause, in characters.
const minSharedCause = 20

// Workload is the thing a record is about: its namespace and the name of the workload (a pod's name without the suffixes its
// ReplicaSet, Job or DaemonSet gave it, a service's name).
type Workload struct{ Namespace, Name string }

func (w Workload) String() string { return w.Namespace + "/" + w.Name }

// Phrase is the form the prompt uses for it, the same as the labels of the records: "cart in namespace mobile".
func (w Workload) Phrase() string { return w.Name + " in namespace " + w.Namespace }

var (
	// A span or a log record: "service S in namespace N: ..." or "service S in namespace N, pod P" (see RowGroup).
	serviceLabel = regexp.MustCompile(`^service (\S*) in namespace ([^\s,:]*)(?:[,:]|$)`)
	// A k8s event: "Pod NAME in namespace N: reason message".
	objectLabel = regexp.MustCompile(`^([A-Za-z]+) (\S+) in namespace ([^\s,:]*):`)
	// Kubernetes' own name suffixes use this alphabet (no vowels, no 0, 1 or 3), so "queue" in "cart-queue" is a name, not a hash.
	hashed = `[bcdfghjklmnpqrstvwxz2456789]`
	// A Deployment's pod: <name>-<replicaset hash>-<pod suffix>.
	podOfReplicaSet = regexp.MustCompile(`^(.+)-` + hashed + `{6,10}-` + hashed + `{5}$`)
	// A DaemonSet's or Job's pod, or a ReplicaSet: <name>-<suffix>.
	suffixed = regexp.MustCompile(`^(.+)-` + hashed + `{5,10}$`)
	// A StatefulSet's pod: <name>-<ordinal>.
	ordinal = regexp.MustCompile(`^(.+)-[0-9]+$`)
)

// WorkloadOf reads the workload a record's label names, and says whether it names one.
func WorkloadOf(record string) (Workload, bool) {
	if m := serviceLabel.FindStringSubmatch(record); m != nil {
		if m[1] == "" || m[2] == "" {
			return Workload{}, false
		}
		return Workload{Namespace: m[2], Name: m[1]}, true
	}
	m := objectLabel.FindStringSubmatch(record)
	if m == nil || m[3] == "" {
		return Workload{}, false
	}
	name := m[2]
	switch m[1] {
	case "Pod":
		for _, re := range []*regexp.Regexp{podOfReplicaSet, suffixed, ordinal} {
			if s := re.FindStringSubmatch(name); s != nil {
				name = s[1]
				break
			}
		}
	case "ReplicaSet":
		if s := suffixed.FindStringSubmatch(name); s != nil {
			name = s[1]
		}
	}
	return Workload{Namespace: m[3], Name: name}, true
}

// WorkloadsOf are the workloads of rows, in order of first appearance, at most max. With namespace set, only that
// namespace's.
func WorkloadsOf(rows []Row, namespace string, max int) []Workload {
	var out []Workload
	seen := map[Workload]bool{}
	for _, r := range rows {
		w, ok := WorkloadOf(r.Record)
		if !ok || seen[w] || (namespace != "" && w.Namespace != namespace) {
			continue
		}
		seen[w] = true
		if len(out) < max {
			out = append(out, w)
		}
	}
	return out
}

// FormatWorkloads is the annotation's text.
func FormatWorkloads(ws []Workload) string {
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = w.String()
	}
	return strings.Join(parts, ",")
}

// ParseWorkloads reads the annotation's text; an entry that is not "<namespace>/<name>" is skipped.
func ParseWorkloads(s string) []Workload {
	var out []Workload
	for _, part := range strings.Split(s, ",") {
		ns, name, ok := strings.Cut(strings.TrimSpace(part), "/")
		if ok && ns != "" && name != "" {
			out = append(out, Workload{Namespace: ns, Name: name})
		}
	}
	return out
}

// WorkloadsOfIncident are the workloads an incident is about, none when it carries no annotation.
func WorkloadsOfIncident(incident map[string]any) []Workload {
	meta, _ := incident["metadata"].(map[string]any)
	ann, _ := meta["annotations"].(map[string]any)
	s, _ := ann[AnnotationWorkloads].(string)
	return ParseWorkloads(s)
}

func workloadsLine(ws []Workload) string {
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = w.Phrase()
	}
	return "Workloads: " + strings.Join(parts, "; ")
}

// causeText is the text of an incident's root cause, as the prompt shows it, uncut.
func causeText(incident map[string]any) string {
	st := status(incident)
	rc, _ := st["rootCause"].(map[string]any)
	if s, _ := rc["statement"].(string); strings.TrimSpace(s) != "" {
		return s
	}
	s, _ := st["report"].(string)
	return s
}

func normalize(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

// namesOf reports whether phrase (normalised) holds name as a whole word.
func namesOf(phrase, name string) bool {
	name = normalize(name)
	if name == "" {
		return false
	}
	return regexp.MustCompile(`(^|[^a-z0-9])` + regexp.QuoteMeta(name) + `($|[^a-z0-9])`).MatchString(phrase)
}

// minPlainName is the shortest workload name that counts as mentioned by a bare word in a record's text: a name of 7
// characters or fewer ("api", "web", "cart") is also an ordinary word, so it counts only with host context (see mentions).
const minPlainName = 8

// recordText is a record without its label: what the record says, not whose it is. A log record's label is all of it.
func recordText(record string) string {
	if m := serviceLabel.FindStringSubmatchIndex(record); m != nil {
		if strings.HasPrefix(record[m[1]-1:], ":") || m[1] == len(record) {
			return record[m[1]:]
		}
		return "" // "..., pod P": the label is the whole record
	}
	if m := objectLabel.FindStringSubmatchIndex(record); m != nil {
		return record[m[1]:]
	}
	return record
}

// mentions says the records' text names w by a host the way a client does: the whole word, in a record that is about another
// workload, and either 8 characters or more or with host context ("w:5432", "w.ns.svc", "w.svc", "//w", "@w", "host=w").
func mentions(rows []Row, w Workload) bool {
	name := regexp.QuoteMeta(strings.ToLower(w.Name))
	word := regexp.MustCompile(`(^|[^a-z0-9-])` + name + `($|[^a-z0-9-])`)
	host := regexp.MustCompile(`(^|[^a-z0-9-])` + name + `(:[0-9]+|\.svc|\.[a-z0-9-]+\.svc)|(//|@|host=|host )` + name + `($|[^a-z0-9-])`)
	for _, r := range rows {
		if own, ok := WorkloadOf(r.Record); ok && own == w {
			continue
		}
		text := strings.ToLower(recordText(r.Record))
		if host.MatchString(text) || (len(w.Name) >= minPlainName && word.MatchString(text)) {
			return true
		}
	}
	return false
}

// Fixed reasons of a Decision, the only text the provider logs about it: the model's own words are not logged.
const (
	ReasonNoIncident   = "the model named no incident"
	ReasonSameWorkload = "the records are about the incident's workloads"
	ReasonNoWorkloads  = "the incident or the records name no workload"
	ReasonSharedCause  = "the records are about another workload and the answer names a shared cause found in the incident's root cause"
)

// Decision is the final verdict on a firing: whether the incident covers it, the workloads of the records that the incident
// is not yet about (to add to it when it covers), and the fixed reason.
type Decision struct {
	Match  bool
	Extra  []Workload
	Reason string
}

// SharedCauseHolds says the answer's shared_cause is a phrase of the incident's root cause that is a cause, not any one
// workload's story: it names no namespace and none of the new records' workloads, and a workload of the incident only when
// the records' own text mentions that workload (a database several services call: "orders-db:5432 refused"), which needs
// no trust in the model.
func SharedCauseHolds(phrase string, incident map[string]any, have, extra []Workload, rows []Row) bool {
	p := normalize(phrase)
	if utf8.RuneCountInString(p) < minSharedCause || !strings.Contains(normalize(causeText(incident)), p) {
		return false
	}
	for _, w := range append(append([]Workload{}, have...), extra...) {
		if namesOf(p, w.Namespace) {
			return false
		}
	}
	for _, w := range extra {
		if namesOf(p, w.Name) {
			return false
		}
	}
	for _, w := range have {
		if namesOf(p, w.Name) && !mentions(rows, w) {
			return false
		}
	}
	return true
}

// Decide is the one path from the model's answer to the verdict: the answer names an incident (a.Match) and Decide holds it to
// the workloads. The answer stands when the records are about workloads the incident is about, or about others and the
// answer names a shared cause (SharedCauseHolds); otherwise it is overruled, Match false, with ReasonWorkloadsDiffer. An
// incident without workloads, or records that name none, are not judged: the answer stands. A model that named no
// incident is Match false and ReasonNoIncident. The Alert is not read yet: the rule is the same for every alert.
func Decide(alert Alert, incident map[string]any, rows []Row, a Answer) Decision {
	_ = alert
	if a.Match == "" {
		return Decision{Reason: ReasonNoIncident}
	}
	have := WorkloadsOfIncident(incident)
	if len(have) == 0 {
		return Decision{Match: true, Reason: ReasonNoWorkloads}
	}
	known := map[Workload]bool{}
	for _, w := range have {
		known[w] = true
	}
	var extra []Workload
	seen := WorkloadsOf(rows, "", len(rows))
	for _, w := range seen {
		if !known[w] {
			extra = append(extra, w)
		}
	}
	if len(seen) == 0 {
		return Decision{Match: true, Reason: ReasonNoWorkloads}
	}
	if len(extra) == 0 {
		// The same workload failing again, but for a reason of another known kind than the incident's: a new fault, not the old one.
		if KindsDiffer(causeText(incident), rows) {
			return Decision{Reason: ReasonKindDiffers}
		}
		return Decision{Match: true, Reason: ReasonSameWorkload}
	}
	if SharedCauseHolds(a.SharedCause, incident, have, extra, rows) {
		return Decision{Match: true, Extra: extra, Reason: ReasonSharedCause}
	}
	return Decision{Reason: ReasonWorkloadsDiffer}
}

// AddWorkloads is the annotation's text with extra added to have, at most MaxWorkloads.
func AddWorkloads(have, extra []Workload) string {
	all := append(append([]Workload{}, have...), extra...)
	seen := map[Workload]bool{}
	var out []Workload
	for _, w := range all {
		if !seen[w] && len(out) < MaxWorkloads {
			seen[w] = true
			out = append(out, w)
		}
	}
	return FormatWorkloads(out)
}
