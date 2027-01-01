package incident

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
	"github.com/krateo-platformops/alert-provider/internal/report"
	"github.com/krateo-platformops/alert-provider/internal/tracing"
)

// An Alert that compares an aggregated value (a metric, or a value read from log rows) has no rows
// to compare with a model or to root-cause, so its incident has no records. With spec.opensIncident
// it still opens one, per group in ALERT (spec.groupBy; one for an ungrouped Alert), and the evidence
// is the rule, the group and its value. Each group is its own problem: an incident of one group
// never covers the firing of another, or a second claim that fills would hide behind the first.
const (
	// LabelGroup is, on an incident of an aggregated alert, a hash of its group (GroupKey): a label
	// value holds at most 63 characters, and a group's values can be long. The readable text is
	// AnnotationGroup. An ungrouped alert's one group is GroupAll.
	LabelGroup = "observability.krateo.io/alert-group"
	// AnnotationGroup is the group's own text, `key=value, key=value`, clipped.
	AnnotationGroup = "observability.krateo.io/group"
	// GroupAll is LabelGroup's value on the incident of an alert with no groupBy.
	GroupAll = "all"
	// DefaultMaxNewPerPass is how many new incidents one firing pass opens for one alert: a
	// collector that reports nonsense must not turn 200 claims into 200 incidents. The groups past
	// it wait for the next pass, and the log says so (LimitText).
	DefaultMaxNewPerPass = 20

	maxGroupText = 500
)

// LimitText is the log line, fixed, that says a pass left groups for the next one: the alert, the
// groups in ALERT, the new incidents it opened, the limit, and how many groups wait.
const LimitText = "[incident] alert %s: %d groups in ALERT, %d new incidents opened in this pass, the limit is %d: %d groups wait for the next pass"

// NoGroupsText is the log line, fixed, for a grouped alert that is in ALERT while status.groups lists
// no group yet (they are judged one interval late): nothing opens, the next pass retries.
const NoGroupsText = "[incident] alert %s: in ALERT, but status.groups lists no group yet (they are judged one interval late); the next pass retries"

// TruncatedText is the log line, fixed, for an alert in ALERT with more groups than status.groups lists:
// the alert, the groups in ALERT, the ones listed, the ones left out, and the limit (v1alpha1.MaxGroups).
// A group left out gets no incident: at most that many groups of an alert do.
const TruncatedText = "[incident] alert %s: %d groups in ALERT, status.groups lists %d: %d groups get no incident (at most %d groups of an alert do)"

// FiringGroup is one group of an aggregated alert that is in ALERT.
type FiringGroup struct {
	// Key is the group's value of each groupBy key; nil for an alert with no groupBy.
	Key map[string]string
	// Value is the series' value in the last completed interval, "" when unknown.
	Value string
	// Since is when it started breaching (RFC 3339), "" when unknown.
	Since string
}

// Aggregated is what an aggregated alert's firing carries instead of rows.
type Aggregated struct {
	// Metric is the Metric the alert aggregates ("" for a value read from log rows).
	Metric string
	// Aggregation is how the points become the compared value.
	Aggregation string
	// GroupBy are the group keys, in the order the text names them.
	GroupBy []string
	// Windows is spec.consecutiveWindows, 1 when unset.
	Windows int
	// ThresholdMax is the upper bound of a between rule, "" otherwise.
	ThresholdMax string
	// Groups are the groups in ALERT now (status.groups), at most 50, and Truncated those past it.
	Groups    []FiringGroup
	Truncated int
	// MaxNew is how many new incidents one pass opens; DefaultMaxNewPerPass when 0.
	MaxNew int
}

// groupSel is the group an incident belongs to, set on the Alert copy one group's pass works on.
type groupSel struct {
	hash, text string
	group      FiringGroup
}

// GroupKey is the stable key of a group: GroupAll for no group, else the first 16 hex digits of the
// SHA-256 of its `key=value` pairs, keys sorted and joined by a NUL (a value cannot hold one).
func GroupKey(g map[string]string) string {
	if len(g) == 0 {
		return GroupAll
	}
	keys := make([]string, 0, len(g))
	for k := range g {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + g[k] + "\x00")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

// plainText makes a value safe to put in a prompt between backticks and in an annotation: a control
// character (a newline, an escape) becomes a space and a backtick an apostrophe. Some group values
// come from objects people name or label, and the prompt is read by a model.
func plainText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '`':
			return '\''
		case unicode.IsControl(r):
			return ' '
		}
		return r
	}, s)
}

// GroupText is the group as `key=value, key=value`, in the order of keys (spec.groupBy) and the
// keys it does not name after them, sorted; clipped, with control characters and backticks replaced
// (plainText). "" for no group.
func GroupText(g map[string]string, keys []string) string {
	if len(g) == 0 {
		return ""
	}
	var parts []string
	seen := map[string]bool{}
	for _, k := range keys {
		if v, ok := g[k]; ok {
			parts = append(parts, k+"="+v)
			seen[k] = true
		}
	}
	var rest []string
	for k := range g {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		parts = append(parts, k+"="+g[k])
	}
	return pyfmt.Cut(plainText(strings.Join(parts, ", ")), maxGroupText)
}

// BuildAggregatedPrompt is the RCA prompt of an aggregated alert's incident: no rows, so its entry
// point is the rule, the group and its value. rule is what AggregatedRule says.
func BuildAggregatedPrompt(alertName, rule, group, value, since, where, description, runbook string) string {
	scope := "\n\nIt compares an aggregated value, not a count of rows, so there are no rows to start from: " + rule + "."
	if where != "" {
		text, note := compare.ShortWhere(where)
		scope += " The value is read from the log rows matching `" + text + "`" + note + "."
	}
	if group != "" {
		scope += " The group in ALERT is `" + group + "`"
		if value != "" {
			scope += " with the value " + value
		}
		if since != "" {
			scope += ", over the threshold since " + since
		}
		scope += "."
	} else if value != "" {
		scope += " Its value is " + value + "."
	}
	if description != "" {
		scope += " Intent: " + strings.TrimRight(strings.TrimSpace(description), ".") + "."
	}
	scope += " Read the metric's own points (the otel_metrics tables) for that group, and diagnose the workload, volume or component the group names."
	return fmt.Sprintf("The HyperDX alert \"%s\" has fired (state ALERT) on this Krateo PlatformOps cluster.", alertName) +
		scope + guidance(runbook) +
		"\n\nRoot-cause it: the single most likely cause, the composition or component affected, and how to fix it." +
		report.Instructions
}

// AggregatedRule says what an aggregated alert compares, in one sentence fragment: `the min of the
// metric `volume-used-percent` over 15m (2 consecutive windows) is above 90`.
func AggregatedRule(a Alert) string {
	ag := a.Aggregated
	if ag == nil {
		return ""
	}
	what := "the " + ag.Aggregation + " of the value read from rows"
	if ag.Metric != "" {
		what = "the " + ag.Aggregation + " of the metric `" + ag.Metric + "`"
	}
	s := what
	if a.Interval != "" {
		s += " over " + a.Interval
	}
	if ag.Windows > 1 {
		s += fmt.Sprintf(" (%d consecutive windows)", ag.Windows)
	}
	cmp := strings.ReplaceAll(a.ThresholdType, "_", " ")
	if ag.ThresholdMax != "" {
		return s + " is " + cmp + " " + a.Threshold + " and " + ag.ThresholdMax
	}
	return s + " is " + cmp + " " + a.Threshold
}

// FireAggregated is one evaluation of an aggregated alert in ALERT whose spec.opensIncident is set:
// for each group in ALERT, an incident of that group covers the firing, or a new one opens, without
// a comparison (there are no rows). At most MaxNew new incidents open per pass; the rest wait.
// Analyses run off this call. Nothing is closed here: an incident of a group that is gone is not a
// recovery, and a person closes it unless its alert records its series (see Recovered.Series).
func (w *Writer) FireAggregated(ctx context.Context, alert Alert) {
	ctx, span := tracing.Start(ctx, spanFire, trace.WithAttributes(alertAttrs(alert.Namespace, alert.Name)...))
	defer span.End()
	log := logging.WithContext(w.log, ctx)
	ag := alert.Aggregated
	if ag == nil {
		return
	}
	if pyfmt.Len(alert.Name) > 63 {
		log.Info(fmt.Sprintf("[incident] alert %s: a name over 63 characters cannot label an Incident; skipping", pyfmt.Repr(alert.Name)))
		return
	}
	ns := alert.Namespace
	if ns == "" {
		ns = w.cfg.Namespace
	}
	if ns != w.cfg.Namespace && !w.cfg.NoAgent && !alert.HumanAnalysis {
		alert.Unconfined = !w.canConfine(ctx)
	}
	key := ns + "/" + alert.Name
	groups := ag.Groups
	if len(ag.GroupBy) == 0 {
		// One series, the alert's own: its value, when a pass has read it, is the one entry.
		groups = []FiringGroup{{}}
		if len(ag.Groups) > 0 {
			groups = []FiringGroup{{Value: ag.Groups[0].Value, Since: ag.Groups[0].Since}}
		}
	}
	if len(groups) == 0 {
		log.Info(fmt.Sprintf(NoGroupsText, key))
		return
	}
	w.mu.Lock()
	w.fired[key]++
	if w.firing[key] {
		w.mu.Unlock()
		log.Info(fmt.Sprintf("[incident] alert %s: the previous evaluation is still running; skipping this firing", key))
		return
	}
	w.firing[key] = true
	w.mu.Unlock()

	name := alert.DisplayName
	if name == "" {
		name = alert.Name
	}
	rule := AggregatedRule(alert)
	grace := IntervalSeconds(alert.Interval)
	limit := ag.MaxNew
	if limit <= 0 {
		limit = DefaultMaxNewPerPass
	}
	opened, waiting := 0, 0
	type analysis struct{ name, prompt string }
	var analyses []analysis
	for _, g := range groups {
		sel := &groupSel{hash: GroupKey(g.Key), text: GroupText(g.Key, ag.GroupBy), group: g}
		one := alert
		one.group = sel
		prompt := BuildAggregatedPrompt(name, rule, sel.text, g.Value, g.Since, alert.Where, alert.Description, alert.Runbook)
		// A group that would open a new incident past the limit waits; one an incident covers
		// never counts.
		if opened >= limit {
			items, err := w.kube.List(ctx, ns, groupSelector(alert.Name, sel.hash))
			if err == nil {
				if target, _, perr := w.pick(ctx, one, ns, items, w.now(), time.Duration(grace)*time.Second, nil); perr == nil && target != nil {
					w.covered(ctx, ns, target, w.now())
					continue
				}
			}
			waiting++
			continue
		}
		created, _, err := w.openOrCover(ctx, ns, one, prompt, w.now(), time.Duration(grace)*time.Second, nil)
		if err != nil { // a failed write loses this group's firing, not the next one
			log.Info(fmt.Sprintf("[err] alert %s group %s: firing not recorded (%s)", key, sel.hash, errText(err)))
			span.SetStatus(codes.Error, errText(err))
			continue
		}
		if created == nil {
			continue
		}
		opened++
		if !w.noModel(alert) {
			analyses = append(analyses, analysis{str(metadata(created), "name"), prompt})
		}
	}
	w.mu.Lock()
	delete(w.firing, key)
	w.mu.Unlock()
	// Each new incident's analysis runs off this call, as a reanalysis does: the agent's own limit of
	// concurrent analyses (MaxConcurrentAnalyses) queues them.
	for _, a := range analyses {
		a := a
		w.spawn(func() { w.RunAnalysis(ctx, ns, a.name, a.prompt, a.name) })
	}
	span.SetAttributes(attrOpened.Bool(opened > 0))
	if waiting > 0 {
		log.Info(fmt.Sprintf(LimitText, key, len(groups), opened, limit, waiting))
	}
	if ag.Truncated > 0 {
		log.Info(fmt.Sprintf(TruncatedText, key, len(groups)+ag.Truncated, len(groups), ag.Truncated, len(groups)))
	}
}

// groupSelector is the label selector of the incidents of one group of an alert.
func groupSelector(alert, hash string) string {
	return LabelAlert + "=" + alert + "," + LabelGroup + "=" + hash
}

// groupLabels and groupAnnotations are what a new incident of a group carries besides the alert's.
func (g *groupSel) labels() map[string]any { return map[string]any{LabelGroup: g.hash} }

func (g *groupSel) annotations() map[string]any {
	if g.text == "" {
		return nil
	}
	return map[string]any{AnnotationGroup: g.text}
}

// groupObjects maps a groupBy key naming a workload to the resource the incident page links. Only
// kinds that are certain from the key itself: a volume, a node pool or a container names no object
// the page can link, so it has no entry.
var groupObjects = []struct{ key, gvr string }{
	{"k8s.pod.name", "v1/pods"},
	{"k8s.deployment.name", "apps/v1/deployments"},
	{"k8s.statefulset.name", "apps/v1/statefulsets"},
	{"k8s.daemonset.name", "apps/v1/daemonsets"},
}

// analyzedResources is status.analyzedResources of a new incident: the one object the group names
// (the narrowest of groupObjects, with the group's k8s.namespace.name), or nil when the group names no
// object whose kind is certain. The incident page shows it as an "Affected" row with a link.
func (g *groupSel) analyzedResources() []any {
	ns := g.group.Key["k8s.namespace.name"]
	if ns == "" {
		return nil
	}
	for _, o := range groupObjects {
		if name := g.group.Key[o.key]; name != "" {
			return []any{map[string]any{"gvr": o.gvr, "namespace": ns, "name": name, "whatWasRead": "the group of the alert (no analysis)"}}
		}
	}
	return nil
}
