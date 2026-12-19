package v1alpha1

import (
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Phases of a MaintenanceWindow (status.phase), by the time it is read at.
const (
	// WindowScheduled: spec.start is still ahead.
	WindowScheduled = "Scheduled"
	// WindowActive: started, and spec.end is not set or not yet reached.
	WindowActive = "Active"
	// WindowSettling: spec.end has passed, and the settle period after it has not.
	WindowSettling = "Settling"
	// WindowEnded: the settle period has passed.
	WindowEnded = "Ended"
)

// ConditionInEffect is the condition of a MaintenanceWindow that is True while the window itself
// is in effect: Active or Settling. An Alert is suppressed for longer than that, see
// Alert.OpensIncidents.
const ConditionInEffect = "InEffect"

// DefaultSettle is spec.settle when it is not set: how long after spec.end the window still
// counts, for the system to settle.
const DefaultSettle = 10 * time.Minute

// MaintenanceWindowSpec is a declared period of planned downtime. The CRD
// (helm/alert-provider-crds) carries the schema, and the rules that make start and reason
// immutable, end set when absent and only ever moved earlier, later than start, and settle immutable once end is set.
type MaintenanceWindowSpec struct {
	// Start is when the downtime begins (RFC 3339). A start in the past is allowed: a window can be
	// declared afterwards, from a record written at the time.
	Start metav1.Time `json:"start"`

	// End is when the downtime ended. Absent, the window is open: it lasts until End is set. Once set it can only move earlier, never later and never be removed.
	// +optional
	End *metav1.Time `json:"end,omitempty"`

	// Settle is how long after End the window still counts (DefaultSettle when unset), for what
	// the downtime disturbed to settle. 0s to 24h.
	// +optional
	Settle *metav1.Duration `json:"settle,omitempty"`

	// Reason is why, in one line of plain text.
	Reason string `json:"reason"`
}

// MaintenanceWindowStatus is what the provider says of the window.
type MaintenanceWindowStatus struct {
	// Phase is Scheduled, Active, Settling or Ended. The provider writes it at the edges only.
	Phase string `json:"phase,omitempty"`

	// DeclaredLate is true when the object was created after spec.start: the window was written
	// down afterwards, not before.
	DeclaredLate bool `json:"declaredLate"`

	// Conditions: InEffect.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// A MaintenanceWindow is a declared period of planned downtime of the whole cluster. An Alert
// whose firing a window explains opens no incident, and says so.
type MaintenanceWindow struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   MaintenanceWindowSpec   `json:"spec"`
	Status MaintenanceWindowStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// MaintenanceWindowList contains a list of MaintenanceWindow.
type MaintenanceWindowList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MaintenanceWindow `json:"items"`
}

// SettleDuration is spec.settle, DefaultSettle when unset.
func (w *MaintenanceWindow) SettleDuration() time.Duration {
	if w.Spec.Settle == nil {
		return DefaultSettle
	}
	return w.Spec.Settle.Duration
}

// Open says spec.end is not set: the window lasts until it is.
func (w *MaintenanceWindow) Open() bool { return w.Spec.End == nil }

// EffectiveEnd is when the window stops counting: spec.end plus the settle period. An open
// window never does (ok false).
func (w *MaintenanceWindow) EffectiveEnd() (end time.Time, ok bool) {
	if w.Spec.End == nil {
		return time.Time{}, false
	}
	return w.Spec.End.Add(w.SettleDuration()), true
}

// PhaseAt is the phase the window is in at now.
func (w *MaintenanceWindow) PhaseAt(now time.Time) string {
	switch end, closed := w.EffectiveEnd(); {
	case now.Before(w.Spec.Start.Time):
		return WindowScheduled
	case !closed || now.Before(w.Spec.End.Time):
		return WindowActive
	case now.Before(end):
		return WindowSettling
	default:
		return WindowEnded
	}
}

// NextEdge is the next instant after now at which PhaseAt changes; ok false when there is none
// (the window is Ended, or open and Active: setting spec.end is an edit, not a time).
func (w *MaintenanceWindow) NextEdge(now time.Time) (edge time.Time, ok bool) {
	switch w.PhaseAt(now) {
	case WindowScheduled:
		return w.Spec.Start.Time, true
	case WindowActive:
		if w.Spec.End != nil {
			return w.Spec.End.Time, true
		}
	case WindowSettling:
		end, _ := w.EffectiveEnd()
		return end, true
	}
	return time.Time{}, false
}

// WasDeclaredLate says the object was created after spec.start.
func (w *MaintenanceWindow) WasDeclaredLate() bool {
	return w.CreationTimestamp.After(w.Spec.Start.Time)
}

// Covers says the window suppresses an Alert whose interval is l, at now: its effective
// interval [start, end+settle) overlaps [now-l, now], that is, it has started and is open or has
// not been over for l.
func (w *MaintenanceWindow) Covers(now time.Time, l time.Duration) bool {
	if w.DeletionTimestamp != nil || now.Before(w.Spec.Start.Time) {
		return false
	}
	end, closed := w.EffectiveEnd()
	return !closed || now.Add(-l).Before(end)
}

// Suppressing is the window that suppresses an Alert with interval l at now, or nil: of those
// that cover it, the one whose effective end is latest (an open window is the latest), the
// first by name among equals.
func Suppressing(windows []MaintenanceWindow, now time.Time, l time.Duration) *MaintenanceWindow {
	var covering []*MaintenanceWindow
	for i := range windows {
		if windows[i].Covers(now, l) {
			covering = append(covering, &windows[i])
		}
	}
	sort.Slice(covering, func(i, j int) bool {
		ei, ci := covering[i].EffectiveEnd()
		ej, cj := covering[j].EffectiveEnd()
		switch {
		case ci != cj:
			return !ci // open first
		case ci && !ei.Equal(ej):
			return ei.After(ej)
		}
		return covering[i].Name < covering[j].Name
	})
	if len(covering) == 0 {
		return nil
	}
	return covering[0]
}
