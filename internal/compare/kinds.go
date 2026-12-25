package compare

import (
	"regexp"
	"strings"
)

// ReasonKindDiffers is the fixed reason logged when a "same" answer for the incident's own workload is overruled because the cause
// in the new records is of another kind than the incident's (see KindsDiffer).
const ReasonKindDiffers = "the records are about the incident's workloads, but the cause they show is of another kind than the incident's"

// ReasonOtherIncident is the fixed reason logged when the incident the model named is overruled for the kind of cause, and another
// open incident about the same workloads shows that kind (see DecideAmong).
const ReasonOtherIncident = "the records are about the incident's workloads and show the kind of cause of another open incident than the one the model named"

// A family is a group of faults that Kubernetes and the container runtime report in their own words, and the kinds of cause inside
// it: an image that cannot be pulled is not found, refused for lack of credentials, not resolvable, cut off by the network, refused
// for a certificate or rate limited. The lists are the texts those components write (containerd and kubelet messages, the
// scheduler's FailedScheduling, the kubelet's probe results), kept short and lower case; a text is of a kind when it holds any of
// its patterns. They are not tied to any one workload or alert.
type family struct {
	name   string
	marker *regexp.Regexp // a record is of the family when its text says so
	kinds  []kind
}

type kind struct {
	name string
	re   *regexp.Regexp
}

func k(name, pattern string) kind { return kind{name, regexp.MustCompile(pattern)} }

var families = []family{
	{"image pull", regexp.MustCompile(`failed to pull|errimagepull|imagepullbackoff|pull image|back-off pulling|image pull`), []kind{
		k("not found", `not found|manifest unknown|name unknown|never pushed|\b404\b|no such manifest|does not exist`),
		k("unauthorized", `unauthorized|\b401\b|\b403\b|forbidden|access denied|authentication required|failed to authorize|insufficient_scope|denied: |no basic auth credentials|authorization failed|pull access denied`),
		k("name resolution", `no such host|lookup |\bdns\b|name resolution|does not resolve|server misbehaving`),
		k("network", `i/o timeout|timed out|timeout|deadline exceeded|connection refused|no route to host|network is unreachable|connection reset|\beof\b|tls handshake`),
		k("certificate", `x509|certificate`),
		k("rate limit", `toomanyrequests|\b429\b|rate limit|too many requests`),
	}},
	{"scheduling", regexp.MustCompile(`failedscheduling|0/\d+ nodes are available|unschedulable`), []kind{
		k("memory", `insufficient memory|\bmemory\b`),
		k("cpu", `insufficient cpu|\bcpu\b`),
		k("device", `\bgpu\b|nvidia\.com|amd\.com|insufficient [a-z0-9.-]+/[a-z0-9.-]+`),
		k("taint", `taint|untolerated`),
		k("placement", `affinity|node selector|nodeselector|didn't match pod's node|topology spread`),
		k("volume", `persistentvolume|\bpvc\b|unbound|storageclass|storage class|\bvolume|free storage|ephemeral-storage`),
		k("capacity", `too many pods|free ports|host port`),
	}},
	{"probe", regexp.MustCompile(`(readiness|liveness|startup) probe (failed|errored)`), []kind{
		k("refused", `connection refused`),
		k("timeout", `deadline exceeded|timeout|timed out`),
		k("status", `status ?code|\bhttp [45]\d\d\b|\breturns? (an? )?(http )?[45]\d\d\b|\b[45]\d\d\b`),
		k("command", `exited with|exec probe|command .* (failed|error)|cannot exec|unknown command`),
		k("reset", `connection reset|\beof\b`),
	}},
}

// onlyFamily is the one family the records' text belongs to, nil when it belongs to none or to several.
func onlyFamily(text string) *family {
	var found *family
	for i := range families {
		if families[i].marker.MatchString(text) {
			if found != nil {
				return nil
			}
			found = &families[i]
		}
	}
	return found
}

func (f *family) kindsOf(text string) map[string]bool {
	out := map[string]bool{}
	for _, kd := range f.kinds {
		if kd.re.MatchString(text) {
			out[kd.name] = true
		}
	}
	return out
}

// kindSets are the known kinds the records show and the ones the statement names, of the one family the records' text belongs to;
// ok is false when the records are of no single family.
func kindSets(statement string, rows []Row) (now, was map[string]bool, ok bool) {
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(strings.ToLower(recordText(r.Record)))
		b.WriteByte(' ')
	}
	text := b.String()
	f := onlyFamily(text)
	if f == nil {
		return nil, nil, false
	}
	return f.kindsOf(text), f.kindsOf(strings.ToLower(statement)), true
}

// KindsDiffer says the records show a cause of one known kind and the incident's root cause names only other known kinds of the
// same family: the same workload failing again, but not for the reason the incident is about (an image that was "not found" and now
// is "unauthorized", a Pod that was short of memory and now matches no node). It is false whenever either side has no known kind,
// the records are of no single family, or the two share a kind: nothing is judged then, and the answer stands as before. A
// statement that mentions several kinds only makes the two share one more often, so it never turns a match into a difference.
func KindsDiffer(statement string, rows []Row) bool {
	now, was, ok := kindSets(statement, rows)
	if !ok || len(now) == 0 || len(was) == 0 {
		return false
	}
	for name := range now {
		if was[name] {
			return false
		}
	}
	return true
}

// KindsShare is the proof KindsDiffer lacks: true only when the records are of one family, both sides name a known kind, and they
// have one in common. An incident whose cause has no known kind (a CPU limit, say) is never shared with anything.
func KindsShare(statement string, rows []Row) bool {
	now, was, ok := kindSets(statement, rows)
	if !ok {
		return false
	}
	for name := range now {
		if was[name] {
			return true
		}
	}
	return false
}

func incidentName(incident map[string]any) string {
	meta, _ := incident["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return name
}

// DecideAmong is Decide for the incident the model named, with one more way to stand: when that answer is overruled only because
// the records show another kind of cause than that incident's, another open incident about the same workloads whose root cause
// shares a known kind with the records (KindsShare) takes the firing. A fault that changes its text ("connection refused", then
// "deadline exceeded") then opens at most one incident more, not one at every change: once both exist, either text finds its
// incident. An incident is never chosen without that proof: one whose cause has no known kind, or one without workloads, does not
// take a new fault just because it is about the same workload. An incident still Analyzing is not among others (it has no
// analysis, see Comparable); the writer gives it the firing when nothing here does. Among several that fit the newest is chosen,
// by creation time then name, whatever the order of others. The incident it returns is the one the firing belongs to (the named
// one unless the Decision says otherwise).
func DecideAmong(alert Alert, picked map[string]any, others []map[string]any, rows []Row, a Answer) (Decision, map[string]any) {
	d := Decide(alert, picked, rows, a)
	if d.Reason != ReasonKindDiffers {
		return d, picked
	}
	var best map[string]any
	for _, o := range others {
		if incidentName(o) == incidentName(picked) || len(WorkloadsOfIncident(o)) == 0 || !KindsShare(causeText(o), rows) {
			continue
		}
		if d2 := Decide(alert, o, rows, Answer{Match: incidentName(o)}); d2.Match && d2.Reason == ReasonSameWorkload && (best == nil || newer(o, best)) {
			best = o
		}
	}
	if best == nil {
		return d, picked
	}
	return Decision{Match: true, Reason: ReasonOtherIncident}, best
}

// newer says a was created after b, the greater name when the times are equal.
func newer(a, b map[string]any) bool {
	ma, _ := a["metadata"].(map[string]any)
	mb, _ := b["metadata"].(map[string]any)
	ta, _ := ma["creationTimestamp"].(string)
	tb, _ := mb["creationTimestamp"].(string)
	if ta != tb {
		return ta > tb
	}
	return incidentName(a) > incidentName(b)
}
