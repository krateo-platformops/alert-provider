package v1alpha1

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
)

// AnnotationPaused, "true" on an Alert, skips its firings: no incident opens and none is counted.
// The spec is still pushed to HyperDX and the state still mirrored. It is provider-runtime's pause
// annotation, which stops a whole reconcile, so the Alert keeps it out of provider-runtime's view
// (see GetAnnotations).
const AnnotationPaused = meta.AnnotationKeyReconciliationPaused

// Phases of an Alert's reconcile (status.phase).
const (
	// PhasePending: no HyperDX alert yet, or the Alert waits for a Metric that is not there yet.
	PhasePending = "Pending"
	// PhaseInvalid: the Alert is refused and not evaluated, by the provider (a threshold that can
	// only have one outcome, say) or by HyperDX (it answers 400 or 422 to the new Alert).
	PhaseInvalid = "Invalid"
	// PhaseSynced: the spec is the live HyperDX alert.
	PhaseSynced = "Synced"
	// PhaseSpecDrift: the spec could not be pushed, so the live alert does not match it.
	PhaseSpecDrift = "SpecDrift"
	// PhaseError: the reconcile failed.
	PhaseError = "Error"
)

// Aggregations of a metric Alert: how its metric's points over the interval become the one value
// compared with the threshold.
const (
	AggregationAvg = "avg"
	AggregationMax = "max"
	AggregationMin = "min"
	AggregationSum = "sum"
	AggregationP95 = "p95"
	// AggregationIncrease is a counter's (a sum metric's) increase over the interval, with resets
	// clamped: a restarted counter neither spikes nor goes negative.
	AggregationIncrease = "increase"
)

// Sources of an Alert's rows (spec.source): what its where, and its value, read.
const (
	// SourceLogs is the HyperDX logs source; an Alert without a source reads it.
	SourceLogs = "logs"
	// SourceTraces is the HyperDX traces source: one row per span.
	SourceTraces = "traces"
)

// Severities of an Alert (spec.severity), mirrored on status.severity and copied once onto the
// incident an Alert opens.
const (
	SeverityCritical = "Critical"
	SeverityHigh     = "High"
	SeverityMedium   = "Medium"
	SeverityLow      = "Low"
)

// Types of an Alert (status.type): what it evaluates, which follows from its spec.
const (
	// AlertTypeLogs counts log rows.
	AlertTypeLogs = "Logs"
	// AlertTypeTraces counts spans.
	AlertTypeTraces = "Traces"
	// AlertTypeMetric aggregates a metric.
	AlertTypeMetric = "Metric"
	// AlertTypeLogValue aggregates a value read from log rows.
	AlertTypeLogValue = "LogValue"
	// AlertTypeTraceValue aggregates a value read from spans.
	AlertTypeTraceValue = "TraceValue"
)

// TypeOpensIncidents is the condition that says whether an Alert's firings open incidents, and
// its reason why. One reason when they do, two when they do not.
const (
	TypeOpensIncidents prv1.ConditionType = "OpensIncidents"

	ReasonCountsRecords   prv1.ConditionReason = "CountsRecords"
	ReasonAggregatedValue prv1.ConditionReason = "AggregatedValue"

	// ReasonAggregatedEvidence: the Alert compares an aggregated value and spec.opensIncident is
	// set, so a firing opens an incident per group whose evidence is the rule and the group's value.
	ReasonAggregatedEvidence prv1.ConditionReason = "AggregatedEvidence"
	ReasonPaused             prv1.ConditionReason = "Paused"
	// ReasonMaintenanceWindow: a MaintenanceWindow explains the firing, see Alert.OpensIncidents.
	ReasonMaintenanceWindow prv1.ConditionReason = "MaintenanceWindow"
	// ReasonWarmingUp: an absence alert (Alert.Absence) has not yet had one full evaluation span
	// since it was first synced to HyperDX, see Alert.OpensIncidents.
	ReasonWarmingUp prv1.ConditionReason = "WarmingUp"
)

// TypeMaintenanceWindowsRead is the condition an Alert carries only while the declared
// MaintenanceWindows cannot be read: it is False, and then no window suppresses anything, so a
// firing opens its incident whatever downtime was declared. An Alert that can read them carries
// no such condition, so it is no per-pass write and no change to an Alert nothing affects.
const (
	TypeMaintenanceWindowsRead prv1.ConditionType = "MaintenanceWindowsRead"

	// ReasonWindowKindNotServed: the API server does not serve the MaintenanceWindow kind (its CRD
	// is not installed). The provider restarts itself when the kind appears.
	ReasonWindowKindNotServed prv1.ConditionReason = "KindNotServed"
	// ReasonWindowReadFailed: the read of the windows from the provider's cache failed this pass.
	ReasonWindowReadFailed prv1.ConditionReason = "ReadFailed"
)

// Maintenance policies of an Alert (spec.maintenancePolicy): what a MaintenanceWindow does to it.
const (
	// MaintenanceSuppress: a firing a window explains opens no incident. An Alert that sets no
	// policy has this one.
	MaintenanceSuppress = "Suppress"
	// MaintenanceIgnore: windows are not consulted. For an Alert that downtime cannot cause.
	MaintenanceIgnore = "Ignore"
)

// EventSuppressedForMaintenance is the reason of the Event recorded on an Alert whose firing a
// window suppressed.
const EventSuppressedForMaintenance = "SuppressedForMaintenance"

// MaintenanceMessagePrefix starts the OpensIncidents message of a suppressed Alert; the window's
// name follows.
const MaintenanceMessagePrefix = "suppressed for maintenance: "

// TypeEmptyWindowSafe is the condition on a metric Alert whose rule is `below` or `below_or_equal`:
// whether a window with no data stays OK. HyperDX reads an empty window as 0, which such a rule
// would fire on; the provider avoids it by pushing the rule as its shortfall, which a HyperDX
// older than 2.39 would misread, so there the rule is pushed as written and the condition is False.
const (
	TypeEmptyWindowSafe prv1.ConditionType = "EmptyWindowSafe"

	ReasonShortfall            prv1.ConditionReason = "ShortfallEvaluated"
	ReasonHyperDXTooOld        prv1.ConditionReason = "HyperDXTooOld"
	ReasonHyperDXVersionUnread prv1.ConditionReason = "HyperDXVersionUnknown"
)

// TypeEvaluating is the condition on every Alert that says whether HyperDX is evaluating it: False, reason QueryFailing,
// when HyperDX recorded a failed database query for it within two of its intervals (at least 5 minutes), and from then on until an
// evaluation finishes; True otherwise; Unknown when HyperDX did not answer the pass (HyperDXUnreachable), reports no
// executionErrors (NotReported), or broke off the last evaluation of an Alert that did not read False for another reason (EvaluationNotFinished).
// A failed query leaves the alert's state as it was, so an Alert that reads OK may simply not have been looked at.
const (
	TypeEvaluating prv1.ConditionType = "Evaluating"

	ReasonEvaluated    prv1.ConditionReason = "Evaluated"
	ReasonQueryFailing prv1.ConditionReason = "QueryFailing"
	// ReasonNotReported: Unknown, the response carries no executionErrors field (an older HyperDX): nothing is known.
	ReasonNotReported prv1.ConditionReason = "NotReported"
	// ReasonNotFinished: Unknown, the last evaluation broke off for another reason than a failed query.
	ReasonNotFinished prv1.ConditionReason = "EvaluationNotFinished"
	// ReasonHyperDXUnreachable: Unknown, the pass could not reach HyperDX (network, timeout, 5xx).
	ReasonHyperDXUnreachable prv1.ConditionReason = "HyperDXUnreachable"
)

// MetricRef names the Metric an Alert aggregates. It carries only a name, resolved in the Alert's
// own namespace, so it cannot reach another tenant's Metric.
type MetricRef struct {
	// Name of the Metric.
	Name string `json:"name"`
}

// Ratio makes a metric Alert compare a ratio instead of one aggregated value: the points its
// Labels keep (the numerator) over the points these Labels keep (the denominator), both from the
// same Metric, each aggregated by the Alert's aggregation over the interval.
//
// It exists for objectives stated as a share, such as "under 1% of API requests fail": the
// numerator is the failing requests, the denominator all of them. An error COUNT is not the same
// alert: at high traffic it fires on a healthy share, at low traffic it stays silent on a bad one.
type Ratio struct {
	// Labels keep the denominator's metric points, ANDed; empty keeps every point of the metric.
	Labels map[string]string `json:"labels,omitempty"`
}

// AlertSpec is what to alert on. The CRD (helm/alert-provider-crds) carries the schema.
//
// An Alert reads rows (Where, over the logs or the traces source) or a metric (MetricRef), never
// both. Rows are counted, or, with Value and Aggregation, a value read from each row is aggregated.
type AlertSpec struct {
	// DisplayName is shown in the portal and in the RCA prompt; metadata.name when empty.
	DisplayName string `json:"displayName,omitempty"`

	// Source is which rows Where and Value read: SourceLogs (when empty) or SourceTraces. Row
	// alerts only.
	Source string `json:"source,omitempty"`

	// Where is the ClickHouse SQL boolean expression over the rows of Source the alert counts.
	Where string `json:"where,omitempty"`

	// EvidenceWhere is a ClickHouse SQL filter, over the same Source, for the rows that prove the
	// thing the alert watches is being collected at all: an incident of this alert closes as
	// recovered only when rows matching it arrived in every piece of the recovery time. Empty counts
	// every row of Source. It is NOT derived from Where (0 matching rows is the healthy case), and it
	// is read only for that decision; it never changes what the alert counts. A metric alert's
	// evidence is the points of its own metric, so the field is refused with metricRef.
	// +optional
	EvidenceWhere string `json:"evidenceWhere,omitempty"`

	// MetricRef is the Metric the alert aggregates, instead of counting log rows.
	MetricRef *MetricRef `json:"metricRef,omitempty"`

	// Aggregation is how the points over the interval (the metric's, or Value's per log row)
	// become the compared value.
	Aggregation string `json:"aggregation,omitempty"`

	// Value is a ClickHouse SQL expression read from each log row Where matches, aggregated by
	// Aggregation instead of counting the rows, e.g. a cost extracted from the row's Body. Log
	// alerts only.
	Value string `json:"value,omitempty"`

	// Labels keep only the metric points that carry these values, on the point or on its
	// resource, e.g. {tenant: acme}. Metric alerts only.
	Labels map[string]string `json:"labels,omitempty"`

	// Ratio, when set, divides the aggregation of the points Labels keep by the aggregation of
	// the points Ratio.Labels keep. Metric alerts with aggregation sum or increase only.
	Ratio *Ratio `json:"ratio,omitempty"`

	// Interval is the evaluation window.
	Interval string `json:"interval,omitempty"`

	// Threshold is the value the count is compared with, as the JSON number it was written as.
	Threshold json.Number `json:"threshold,omitempty"`

	// ThresholdType is how the count is compared with the threshold.
	ThresholdType string `json:"thresholdType,omitempty"`

	// ThresholdMax is the upper bound of a range, required by thresholdType between and
	// not_between (value in [threshold, thresholdMax], or outside it) and refused with any other.
	ThresholdMax json.Number `json:"thresholdMax,omitempty"`

	// Description is one plain sentence saying what the Alert catches. The portal shows it, the
	// investigation reads it as the Alert's intent, and HyperDX sends it as the notification text.
	Description string `json:"description,omitempty"`

	// Runbook is the operator guidance for when the Alert fires (markdown): what to check, and
	// what never to do. HyperDX sends it after the description, a blank line between them, and
	// the investigation reads it as operator guidance before it proposes a fix. The portal does
	// not show it. At most 3072 characters, and with the description at most HyperDX's 4096 for
	// a notification text.
	Runbook string `json:"runbook,omitempty"`

	// GroupBy splits a metric Alert into one series per distinct value of these attribute keys,
	// each read off the point, or off its resource when the point lacks it (as Labels match).
	// HyperDX evaluates each series on its own, so one unhealthy series fires however many
	// healthy ones there are. Metric alerts only, never with Ratio.
	GroupBy []string `json:"groupBy,omitempty"`

	// ConsecutiveWindows is how many consecutive intervals the condition must hold before the
	// alert fires; HyperDX counts them per group. 1 when unset.
	ConsecutiveWindows int32 `json:"consecutiveWindows,omitempty"`

	// Severity is how serious the Alert's firing is: Critical, High, Medium or Low. Optional, and
	// never defaulted: an Alert that sets none has none. The incident the Alert opens carries it
	// from then on (status.severity and the observability.krateo.io/severity label).
	// +kubebuilder:validation:Enum=Critical;High;Medium;Low
	// +optional
	Severity string `json:"severity,omitempty"`

	// MaintenancePolicy is what a MaintenanceWindow does to the Alert: Suppress (when unset) or
	// Ignore. Under Suppress, a firing that a declared window explains opens no incident, and
	// the Alert says so; under Ignore the Alert is as if no window existed, which is for an Alert
	// that downtime cannot cause, such as a budget or a cost threshold. Never defaulted in the
	// CRD, so that an Alert that sets none is unchanged.
	// +kubebuilder:validation:Enum=Suppress;Ignore
	// +optional
	MaintenancePolicy string `json:"maintenancePolicy,omitempty"`

	// OpensIncident makes an Alert that compares an aggregated value (a metric, or a value read
	// from log rows) open incidents, one per group (spec.groupBy; one for an ungrouped Alert),
	// with its rule, the group and its value as the evidence in place of rows. False, and when
	// unset, keeps the behaviour of every aggregated Alert before it existed: the firing is only
	// the ALERT state on the Alert and the HyperDX notification (OpensIncidents reason
	// AggregatedValue). Refused at admission on an Alert with no aggregation, because a counting
	// Alert always opens incidents.
	// +optional
	OpensIncident bool `json:"opensIncident,omitempty"`
}

// MaxGroups caps status.groups: the groups past it are counted in status.groupsTruncated.
const MaxGroups = 50

// AlertGroup is one series of a grouped Alert that is ALERT: its condition held on each of the
// last consecutiveWindows completed intervals.
type AlertGroup struct {
	// Group is the series' value of each groupBy key.
	Group map[string]string `json:"group"`
	// Value is the series' value in the last completed interval.
	Value json.Number `json:"value"`
	// Since is when the series started breaching (RFC 3339): the start of the earliest breaching
	// interval in the window, kept while the series stays listed.
	Since string `json:"since"`
}

// AlertedSeries is one series of a metric Alert that breached, and when it last did. The time is
// kept to within the evidence piece (5 or 15 minutes), not per pass, so a steady breach does not
// write the status every minute.
type AlertedSeries struct {
	// Group is the series' value of each groupBy key; empty for an Alert that is not grouped.
	Group map[string]string `json:"group,omitempty"`
	// LastBreachAt is when the series was last found breaching (RFC 3339).
	LastBreachAt metav1.Time `json:"lastBreachAt"`
}

// AlertStatus mirrors the live HyperDX alert.
type AlertStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// ObservedGeneration is the metadata.generation the provider last observed and recorded a
	// verdict for. A refused Alert (Ready False, BlockedUntilSpecChange) carries it too, so a
	// reader comparing it with metadata.generation sees a refusal as current, not stale. It lags
	// until the next pass after a spec change is applied. provider-runtime stamps it (v1.30.0).
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ObservedAnnotationsDigest is the digest of the judged annotations (krateo.io/paused,
	// krateo.io/management-policy, ...) the Ready condition was decided with, so a reader can tell
	// that a Ready postdates an annotation edit, which does not bump metadata.generation.
	// provider-runtime stamps it (v1.31.0); readers compare it with plumbing's
	// conditions.JudgedAnnotationsDigest of the live annotations.
	ObservedAnnotationsDigest string `json:"observedAnnotationsDigest,omitempty"`

	HyperdxAlertID     string `json:"hyperdxAlertId,omitempty"`
	HyperdxDashboardID string `json:"hyperdxDashboardId,omitempty"`

	// State is the live HyperDX alert state (OK / ALERT / PENDING).
	State string `json:"state,omitempty"`

	// OkSince is when the alert last turned OK; empty while state is anything but OK.
	OkSince string `json:"okSince,omitempty"`

	// StateSince is when State last changed to its current value (RFC 3339): a lastTransitionTime
	// for State. It moves only when a read finds a different state, never on a re-read of the same
	// one, so "ALERT since 09:12" is the start of this firing, not the latest observation. It is
	// read for one decision: an incident with no analysis closes only when the Alert has been OK
	// since this time for config.recoveredAfter (see LastPushedAt for the other condition). Empty
	// for an Alert already in its state before the provider wrote this field and not OK (an OK one
	// takes okSince): the provider never saw that transition and does not invent its time.
	StateSince string `json:"stateSince,omitempty"`

	// StateObservedAt is when the provider last observed a CHANGE of the live HyperDX state: set
	// when a pass reads a state different from State, and when the field is empty (an Alert from
	// before it existed, or a new one). A re-read of the same state leaves it untouched, so a
	// quiet pass writes no status at all and wakes no watcher. It is NOT a heartbeat: an old stamp
	// does not mean the provider stopped (it moves like StateSince does, apart from Alerts that
	// were ALERT or PENDING before StateSince existed, whose StateSince stays empty until their
	// next transition while this one is set at the first pass). Whether the provider evaluates is
	// the observability alert sre-alert-provider-stalled's question, not this field's. It was a
	// per-pass heartbeat until 2026-11-28.
	StateObservedAt string `json:"stateObservedAt,omitempty"`

	// Phase is the reconcile phase: Pending, Invalid, Synced, SpecDrift or Error.
	Phase string `json:"phase,omitempty"`

	// Type is what the Alert evaluates (AlertType): Logs, Traces, Metric, LogValue or TraceValue.
	Type string `json:"type,omitempty"`

	// Groups are the series of a grouped Alert (spec.groupBy) that are ALERT, computed by the
	// provider each pass: HyperDX's API carries only the rolled-up state. They are judged one
	// interval late, since the newest completed interval may not be ingested yet, so they may trail
	// HyperDX's state by one interval. Sorted by group; at most MaxGroups.
	Groups []AlertGroup `json:"groups,omitempty"`

	// GroupsTruncated counts the ALERT groups left out of Groups past MaxGroups.
	GroupsTruncated int32 `json:"groupsTruncated,omitempty"`

	// Value is the compared value of an ungrouped Alert that compares an aggregated value, in the
	// last completed interval, while it is ALERT (the evidence of its incident's prompt; a grouped
	// Alert has the value of each group in Groups). Empty otherwise.
	Value json.Number `json:"value,omitempty"`

	// AlertedSeries are the series of a metric Alert that carries the ok-means-recovered marker and
	// breached since its incidents were last all closed or found absent: the ones an incident of it
	// may close on only once each has data again (see AnnotationOKMeansRecovered). The groups of a
	// grouped Alert, or the Alert's own series when it is not grouped (an empty group). At most
	// MaxGroups, sorted. A series stays until the list is dropped (no open incident and the Alert
	// OK); a series that stopped reporting therefore keeps an incident open.
	AlertedSeries []AlertedSeries `json:"alertedSeries,omitempty"`

	// AlertedSeriesFull says more series breached than AlertedSeries holds (or status.groups was
	// truncated): then the Alert's incidents are not closed by the provider, because not every
	// series that breached can be checked.
	AlertedSeriesFull bool `json:"alertedSeriesFull,omitempty"`

	// SeriesTrackedSince is when the provider began to track the series of this Alert (RFC 3339,
	// to the second). An incident opened before it was opened without that record and is not
	// closed by the provider. Absent where the CRD predates the field: the fields above are then
	// pruned too, and nothing is closed on a record that cannot be kept.
	SeriesTrackedSince *metav1.Time `json:"seriesTrackedSince,omitempty"`

	// SeriesSpecDigest is a digest of everything that decides which series the Alert has and what a
	// point of one means: its source and metric, the aggregation, the labels (where), the value
	// expression, the groupBy keys in order and the comparator. When it changes the record above is dropped and
	// SeriesTrackedSince starts again, so no older incident is closed on a record made under another
	// meaning. Not in it: the interval, and the threshold except on a below or below_or_equal Alert
	// (there it is part of the evaluated formula, which is in the digest). They decide when a series
	// breaches, not which series exist (a recorded series did breach, and still has to report).
	SeriesSpecDigest string `json:"seriesSpecDigest,omitempty"`

	Error string `json:"error,omitempty"`

	// Severity mirrors spec.severity, written on each pass; absent while the spec has none.
	// +kubebuilder:validation:Enum=Critical;High;Medium;Low
	// +optional
	Severity string `json:"severity,omitempty"`

	// LastSuppressed is the last firing a MaintenanceWindow suppressed: the durable trace of it,
	// after the OpensIncidents condition has gone back to True. Written when such a firing is
	// observed, at most once per interval.
	// +optional
	LastSuppressed *Suppression `json:"lastSuppressed,omitempty"`

	// FirstSyncedAt is when the Alert was first synced to HyperDX (RFC 3339, to the second): the
	// anchor of the warm-up of an absence alert (OpensIncidents reason WarmingUp), which lasts one
	// evaluation span (interval x consecutiveWindows) plus one more interval from it, because the
	// first windows are aligned to the clock and can begin before the alert existed (and a short slack). Set once, in the status write in
	// which hyperdxAlertId is first obtained, and never moved again, not when the HyperDX alert is
	// recreated and not when hyperdxAlertId is cleared. An Alert that already had a
	// hyperdxAlertId when the field was introduced gets its metadata.creationTimestamp here, in
	// its first pass, so an upgrade does not put it back into warm-up (an Alert that old has
	// long been past its span).
	// +optional
	FirstSyncedAt *metav1.Time `json:"firstSyncedAt,omitempty"`

	// LastPushedAt is when the provider last made the HyperDX alert what the spec says (RFC 3339, to
	// the second): the time it created the alert, or the later one at which it pushed a changed spec,
	// webhook or tile to it. A HyperDX alert made anew starts OK without having been evaluated, so
	// an OK read before it has been evaluated (this time plus one evaluation span, one more interval
	// and a slack: WarmupLength) is not a recovery, and no incident is closed on it. Unlike
	// firstSyncedAt it moves with every create and push. An Alert that had a hyperdxAlertId before the
	// field existed gets the time of its first pass.
	// +optional
	LastPushedAt *metav1.Time `json:"lastPushedAt,omitempty"`

	// SuppressedBy is the suppression in force now: present only while the OpensIncidents condition
	// is False with reason MaintenanceWindow, and removed in the status write in which the
	// condition leaves that reason. Window is the one the condition's message names, so the two
	// never disagree. Until is when this Alert stops being suppressed by it, and absent while the
	// window is open. It changes at the condition's edges, when the window's end is set or moved
	// earlier, and when another window becomes the latest; never per pass.
	// +optional
	SuppressedBy *ActiveSuppression `json:"suppressedBy,omitempty"`
}

// ActiveSuppression is the MaintenanceWindow that suppresses an Alert now (status.suppressedBy).
type ActiveSuppression struct {
	// Window is the name of the MaintenanceWindow.
	Window string `json:"window"`
	// Until is the window's end, plus its settle period, plus the Alert's interval: the moment
	// this Alert stops being suppressed by it (RFC 3339), rounded up to the second. Absent while
	// the window is open.
	// +optional
	Until *metav1.Time `json:"until,omitempty"`
}

// Suppression is a firing that opened no incident because a MaintenanceWindow explained it.
type Suppression struct {
	// Window is the name of the MaintenanceWindow.
	Window string `json:"window"`
	// At is when the firing was observed.
	At metav1.Time `json:"at"`
}

// +kubebuilder:object:root=true

// An Alert is a desired HyperDX alert; its status mirrors the live one.
type Alert struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AlertSpec   `json:"spec"`
	Status AlertStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AlertList contains a list of Alert.
type AlertList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Alert `json:"items"`
}

var (
	_ resource.Managed     = &Alert{}
	_ resource.ManagedList = &AlertList{}

	_ resource.GenerationObserver        = &Alert{}
	_ resource.AnnotationsDigestObserver = &Alert{}
)

// GetObservedGeneration is status.observedGeneration (resource.GenerationObserver).
func (mg *Alert) GetObservedGeneration() int64 { return mg.Status.ObservedGeneration }

// SetObservedGeneration sets status.observedGeneration (resource.GenerationObserver).
func (mg *Alert) SetObservedGeneration(g int64) { mg.Status.ObservedGeneration = g }

// GetObservedAnnotationsDigest is status.observedAnnotationsDigest (resource.AnnotationsDigestObserver).
func (mg *Alert) GetObservedAnnotationsDigest() string { return mg.Status.ObservedAnnotationsDigest }

// SetObservedAnnotationsDigest sets status.observedAnnotationsDigest (resource.AnnotationsDigestObserver).
func (mg *Alert) SetObservedAnnotationsDigest(d string) { mg.Status.ObservedAnnotationsDigest = d }

// IsMetric says the Alert aggregates a metric rather than reading log rows.
func (mg *Alert) IsMetric() bool {
	return mg.Spec.MetricRef != nil
}

// RowSource is the source the Alert's rows are read from: spec.source, SourceLogs when empty.
func (mg *Alert) RowSource() string {
	if mg.Spec.Source == "" {
		return SourceLogs
	}
	return mg.Spec.Source
}

// Grouped says the Alert evaluates one series per group (spec.groupBy).
func (mg *Alert) Grouped() bool {
	return len(mg.Spec.GroupBy) > 0
}

// Windows is spec.consecutiveWindows, 1 when unset.
func (mg *Alert) Windows() int {
	if mg.Spec.ConsecutiveWindows < 1 {
		return 1
	}
	return int(mg.Spec.ConsecutiveWindows)
}

// Aggregated says the Alert compares an aggregated value (a metric, or a value read from log
// rows) rather than a count of log rows.
func (mg *Alert) Aggregated() bool {
	return mg.Spec.Aggregation != ""
}

// AnnotationOKMeansRecovered, "true" on an Alert, says that its OK means the fault is over: only
// then may config.recoveredAfter close the incident of it. For most alerts it is not so (a row
// written once at the fault, a row that thins out while the fault stands, a counter), so an Alert
// without the annotation, or with any other value, is never closed by the provider.
const AnnotationOKMeansRecovered = "observability.krateo.io/ok-means-recovered"

// OKMeansRecovered says the Alert declared that reading OK is the end of the fault.
func (mg *Alert) OKMeansRecovered() bool {
	return mg.Annotations[AnnotationOKMeansRecovered] == "true"
}

// AnnotationRecords, RecordsContext on an Alert, says that the rows its spec.where matches are not the fault's own: the
// condition is one question about other rows (a subquery), and while the answer is yes every row of the interval matches.
// Its firings are not compared by them: the open incident takes them until it is closed or stale.
const (
	AnnotationRecords = "observability.krateo.io/records"
	RecordsContext    = "context"
)

// RecordsAreContext says the Alert declared that its rows are not the fault's own.
func (mg *Alert) RecordsAreContext() bool {
	return mg.Annotations[AnnotationRecords] == RecordsContext
}

// Paused says the Alert's firings are skipped.
func (mg *Alert) Paused() bool {
	return mg.Annotations[AnnotationPaused] == "true"
}

// AlertType is what the Alert evaluates: a metric, a value read from rows, or a count of rows, the
// rows being log rows or spans (spec.source).
func (mg *Alert) AlertType() string {
	traces := mg.RowSource() == SourceTraces
	switch {
	case mg.IsMetric():
		return AlertTypeMetric
	case mg.Aggregated() && traces:
		return AlertTypeTraceValue
	case mg.Aggregated():
		return AlertTypeLogValue
	case traces:
		return AlertTypeTraces
	default:
		return AlertTypeLogs
	}
}

// OpensIncidents is the OpensIncidents condition: whether the Alert's firings open incidents, and
// why not. home is the provider's home namespace. The firing gate reads the same condition, so the
// status says what the provider does. The reasons that a person cannot lift come first:
// resuming a paused metric Alert would still open no incident, so it reads AggregatedValue, then
// Paused, then MaintenanceWindow, then WarmingUp, the two that end by themselves; a window comes
// first because it is declared by an operator and leaves a trace of what it suppressed
// (status.lastSuppressed, an Event), which the implicit warm-up does not.
//
// WarmingUp: an absence alert (Absence) opens no incident until WarmupLength (one full evaluation
// span, WarmupSpan, one more interval and a slack) has passed since it was first synced
// (WarmupAnchor), because its first windows reach
// back to a time when the rows it counts could not exist, so it is true by construction. The
// firing is not hidden (status.state still mirrors HyperDX); only its incident waits. A component
// that never comes up still opens its incident once the span has passed.
//
// A window explains a firing at now when it has started and is open or has not been over for the
// Alert's interval (Suppressing), so the condition changes at two instants of a window, never
// between them: its start, and its end plus its settle period plus the interval. An Alert whose
// maintenancePolicy is Ignore never reads windows.
func (mg *Alert) OpensIncidents(home string, now time.Time, windows []MaintenanceWindow) prv1.Condition {
	c := prv1.Condition{Type: TypeOpensIncidents, Status: metav1.ConditionFalse, LastTransitionTime: metav1.Now()}
	switch {
	case mg.Aggregated() && !mg.Spec.OpensIncident:
		c.Reason = ReasonAggregatedValue
		c.Message = "It compares an aggregated value; only an alert that counts log lines or spans opens incidents, unless spec.opensIncident is set."
	case mg.Paused():
		c.Reason = ReasonPaused
		c.Message = "Paused (" + AnnotationPaused + "): its firings are skipped until the annotation is removed."
	case mg.SuppressedBy(now, windows) != nil:
		c.Reason = ReasonMaintenanceWindow
		c.Message = MaintenanceMessagePrefix + mg.SuppressedBy(now, windows).Name
	case warmingAt(mg, now):
		until, _ := mg.WarmingUntil()
		c.Reason = ReasonWarmingUp
		c.Message = "warming up until " + until.UTC().Format(time.RFC3339) + ": an absence alert opens no incident " +
			"until one full evaluation span (interval x consecutiveWindows) plus one more interval has passed since it was first synced, " +
			"so that HyperDX has judged a window that began after the sync; " +
			"a firing meanwhile is still shown in status.state"
	case mg.Aggregated():
		c.Status, c.Reason = metav1.ConditionTrue, ReasonAggregatedEvidence
		c.Message = "A firing opens an incident for each group that is in ALERT (one for an ungrouped Alert), with the rule, the group and its value as the evidence: it has no rows."
		if mg.Namespace != home {
			c.Message = "A firing opens an incident in " + mg.Namespace + " for each group that is in ALERT, with the rule, the group and its value as the evidence, and only from that namespace."
		}
		if n := mg.Status.GroupsTruncated; n > 0 {
			c.Message += fmt.Sprintf(" %d groups beyond the first %d have no incident.", n, MaxGroups)
		}
	default:
		c.Status, c.Reason = metav1.ConditionTrue, ReasonCountsRecords
		records := "log lines"
		if mg.RowSource() == SourceTraces {
			records = "spans"
		}
		c.Message = "A firing opens an incident, analysed from the " + records + " the alert counts."
		if mg.Namespace != home {
			c.Message = "A firing opens an incident in " + mg.Namespace + ", analysed from the " + records +
				" the alert counts, and only from that namespace."
		}
	}
	return c
}

// Absence says the Alert's firing means too few rows: its comparison already holds on an
// evaluation window with no rows at all, which HyperDX reads as the value 0 (checkAlerts:
// "zeroValueIsAlert = doesExceedThreshold(alert, 0)"; see IdleFires and Shortfall in the
// controller). Such an alert is true by construction until one full window of the data it counts
// can exist, which is the whole of its warm-up.
//
// It is the comparison evaluated at 0, over every thresholdType the CRD admits, so there is no
// list of names to keep in step:
//
//	below T, T > 0           yes   (0 < T); a count cannot be below 0, so T <= 0 never fires
//	below_or_equal T, T >= 0 yes   (0 <= T)
//	equal 0                  yes   "no rows" itself
//	not_equal T, T != 0      yes   (0 != T)
//	not_between [T, M], T>0  yes   the lower side of the range: a count under T fires
//	between [T, M]           only when T <= 0 <= M; a range over T > 0 fires on rows that are there
//	above, above_exclusive   no    an empty window never fires them (above 0 is refused as a tautology)
//
// between with a positive lower bound is NOT an absence alert: it fires inside the range, and an
// empty window is outside it, so a fresh Alert is not true by construction. An aggregated alert
// is never one (it opens no incident at all). Mirrors the controller's Exceeds at 0, and a test
// holds the two together.
func (mg *Alert) Absence() bool {
	t := mg.Spec.Threshold
	if t == "" {
		t = "1" // the controller's default threshold
	}
	lo, err := t.Float64()
	if err != nil {
		return false
	}
	switch strings.ToLower(mg.Spec.ThresholdType) {
	case "below":
		return 0 < lo
	case "below_or_equal":
		return 0 <= lo
	case "equal":
		return lo == 0
	case "not_equal":
		return lo != 0
	case "not_between":
		hi, err := mg.Spec.ThresholdMax.Float64()
		return err == nil && (0 < lo || 0 > hi)
	case "between":
		hi, err := mg.Spec.ThresholdMax.Float64()
		return err == nil && lo <= 0 && 0 <= hi
	}
	return false
}

// WarmupSpan is how long an absence alert is warming up: one full evaluation span, interval x
// consecutive windows (HyperDX needs that many consecutive intervals before it fires).
func (mg *Alert) WarmupSpan() time.Duration {
	return mg.IntervalDuration() * time.Duration(mg.Windows())
}

// WarmupAnchor is the instant the warm-up counts from: status.firstSyncedAt; for an Alert that
// has a hyperdxAlertId and no firstSyncedAt (it was synced before the field existed), its
// creationTimestamp; none (false) for an Alert not yet synced.
func (mg *Alert) WarmupAnchor() (time.Time, bool) {
	switch {
	case mg.Status.FirstSyncedAt != nil:
		return mg.Status.FirstSyncedAt.Time, true
	case mg.Status.HyperdxAlertID != "":
		return mg.CreationTimestamp.Time, true
	}
	return time.Time{}, false
}

// EvaluatedAfter is the earliest instant at which an OK read of the Alert is a result of an
// evaluation that began after the HyperDX alert was last made or pushed to: status.lastPushedAt plus
// WarmupLength (the span, one more interval and the slack, since HyperDX judges aligned windows).
// False when the provider has not recorded a push yet: such an Alert is not recovered.
func (mg *Alert) EvaluatedAfter() (time.Time, bool) {
	if mg.Status.LastPushedAt == nil {
		return time.Time{}, false
	}
	return mg.Status.LastPushedAt.Add(mg.WarmupLength()), true
}

// WarmupSlack is added to the end of the warm-up: one pass of the controller (config.reconcileInterval)
// to see the state HyperDX holds, and HyperDX's own run (about a minute) after a window closes. main
// sets it from RECONCILE_INTERVAL.
var WarmupSlack = 2 * time.Minute

// WarmupLength is how long after the anchor an absence alert opens no incident: the span, one more
// interval, and the slack.
//
// The span alone is too short. HyperDX judges ALIGNED windows (full clock hours for 1h, midnight to
// midnight for 1d) and keeps the state it reached until the next window closes. An alert first
// synced at 07:29 with a 1h interval is judged at 08:00 over 07:00-08:00, a window that began before
// the sync, when the thing watched could not yet exist: ALERT, and it stays ALERT until 09:00. A
// warm-up of one span would end at 08:29 and open an incident from that stale state, though the
// check ran cleanly at 08:00 and 09:00. The first window that began after the sync begins less than
// one interval after it, and consecutiveWindows of them must be judged before a state is not
// stale: so the end is the anchor, plus the span, plus ONE more interval, plus the slack. It is a
// safe upper bound; the alignment is not computed.
func (mg *Alert) WarmupLength() time.Duration {
	return mg.WarmupSpan() + mg.IntervalDuration() + WarmupSlack
}

// WarmingUntil is when the warm-up of an absence alert ends (the anchor plus WarmupLength), rounded
// up to the second, and false when the Alert is not an absence alert or is not synced yet.
func (mg *Alert) WarmingUntil() (time.Time, bool) {
	if !mg.Absence() {
		return time.Time{}, false
	}
	anchor, ok := mg.WarmupAnchor()
	if !ok {
		return time.Time{}, false
	}
	t := anchor.Add(mg.WarmupLength())
	if r := t.Truncate(time.Second); r.Before(t) {
		t = r.Add(time.Second)
	}
	return t, true
}

// IntervalDuration is spec.interval as a duration; the CRD's default, 5m, when it is empty.
func (mg *Alert) IntervalDuration() time.Duration {
	if d, ok := intervalDurations[mg.Spec.Interval]; ok {
		return d
	}
	return 5 * time.Minute
}

// intervalDurations are the intervals the CRD admits.
var intervalDurations = map[string]time.Duration{"1m": time.Minute, "5m": 5 * time.Minute, "15m": 15 * time.Minute,
	"30m": 30 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "12h": 12 * time.Hour, "1d": 24 * time.Hour}

// SuppressionAt is the suppression in force at now (status.suppressedBy): the window the
// OpensIncidents condition names at now, and when the Alert stops being suppressed by it. Nil
// whenever that condition is not False with reason MaintenanceWindow, which it decides with the
// same precedence and the same window choice.
func (mg *Alert) SuppressionAt(home string, now time.Time, windows []MaintenanceWindow) *ActiveSuppression {
	if mg.OpensIncidents(home, now, windows).Reason != ReasonMaintenanceWindow {
		return nil
	}
	w := mg.SuppressedBy(now, windows)
	s := &ActiveSuppression{Window: w.Name}
	if end, closed := w.EffectiveEnd(); closed {
		// Rounded up to the second, never down: until is not earlier than the moment the
		// suppression really ends (a second-aligned end stays exact).
		t := end.Add(mg.IntervalDuration())
		if r := t.Truncate(time.Second); r.Before(t) {
			t = r.Add(time.Second)
		}
		until := metav1.NewTime(t)
		s.Until = &until
	}
	return s
}

// warmingAt says the Alert is an absence alert still inside its warm-up at now.
func warmingAt(mg *Alert, now time.Time) bool {
	until, ok := mg.WarmingUntil()
	return ok && now.Before(until)
}

// IgnoresMaintenance says the Alert's maintenancePolicy is Ignore.
func (mg *Alert) IgnoresMaintenance() bool {
	return mg.Spec.MaintenancePolicy == MaintenanceIgnore
}

// SuppressedBy is the MaintenanceWindow that explains the Alert's firing at now, nil when none
// does or the Alert ignores windows.
func (mg *Alert) SuppressedBy(now time.Time, windows []MaintenanceWindow) *MaintenanceWindow {
	if mg.IgnoresMaintenance() {
		return nil
	}
	return Suppressing(windows, now, mg.IntervalDuration())
}

// GetAnnotations returns the annotations without AnnotationPaused. provider-runtime reads the
// pause through this method and would skip the Alert's whole reconcile; an Alert's pause skips
// only its firings, which read it through Paused.
func (mg *Alert) GetAnnotations() map[string]string {
	if _, ok := mg.Annotations[AnnotationPaused]; !ok {
		return mg.Annotations
	}
	out := make(map[string]string, len(mg.Annotations)-1)
	for k, v := range mg.Annotations {
		if k != AnnotationPaused {
			out[k] = v
		}
	}
	return out
}

// SetAnnotations sets the annotations and keeps AnnotationPaused, which GetAnnotations hides from
// the callers that set them back.
func (mg *Alert) SetAnnotations(a map[string]string) {
	paused, ok := mg.Annotations[AnnotationPaused]
	mg.Annotations = a
	if ok {
		if mg.Annotations == nil {
			mg.Annotations = map[string]string{}
		}
		mg.Annotations[AnnotationPaused] = paused
	}
}

// GetCondition of this Alert.
func (mg *Alert) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this Alert.
func (mg *Alert) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this AlertList.
func (l *AlertList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
