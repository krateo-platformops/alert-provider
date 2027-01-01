package incident

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// An Alert whose query keeps failing is reported on its own, in an incident in the Alert's namespace: an Alert opens its
// incidents there, and whoever reads them reads the Alert's own condition too. It names the Alert, its severity and the type of
// the failure, never the database's text, and when it stands for several Alerts it names those of its namespace only. Like the
// platform incident it is written from Kubernetes alone and no model analyses it (the analysis would query the same database).
//
// It carries no observability.krateo.io/alert label, for the reason the platform incident carries none: the writer would take
// it for an incident of a firing of the Alert, and the Alert's firings would be covered by it.
const (
	// LabelNotEvaluated marks these incidents: NotEvaluatedOne or NotEvaluatedSeveral.
	LabelNotEvaluated   = "observability.krateo.io/not-evaluated"
	NotEvaluatedOne     = "alert"
	NotEvaluatedSeveral = "alerts"
	// LabelNotEvaluatedAlert is the Alert's name on the incident of one Alert, when it fits a label (63 characters).
	LabelNotEvaluatedAlert = "observability.krateo.io/not-evaluated-alert"

	// severalName is the first incident for several Alerts of a namespace.
	severalName = "alerts-not-evaluated"
	// maxNamed is how many Alerts the incident for several names.
	maxNamed = 10
	// maxNameBase keeps a name made from an Alert's within the 253 characters of an object name.
	maxNameBase = 200
)

// NotEvaluated opens and closes the incidents of Alerts whose query keeps failing.
type NotEvaluated struct {
	Kube Kube
	Log  logging.Logger
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// OpenNotEvaluated is one of these incidents that is not over. Alert is empty for the one that stands for several.
type OpenNotEvaluated struct{ Namespace, Alert, Name string }

// Unevaluated is what an incident says.
type Unevaluated struct {
	// Namespace and Alert are the Alert the incident points at (spec.alertRef): incident-provider closes an incident whose
	// Alert does not exist.
	Namespace, Alert string
	// Severity is the Alert's, or the highest of several; empty when there is none.
	Severity string
	// Kinds are the types of the failures (QUERY_ERROR, QUERY_TIMEOUT).
	Kinds []string
	// For is how long the query of Alert has been failing, at least.
	For time.Duration
	// Several are the names of the Alerts the incident stands for; empty for an incident of Alert alone.
	Several []string
}

func (n *NotEvaluated) now() time.Time {
	if n.Now != nil {
		return n.Now().UTC()
	}
	return time.Now().UTC()
}

// List returns the incidents that are not over, in namespace, or in every one when it is empty. One without a state (its
// creation succeeded and its status write failed) gets it here; a write that is refused again is logged and keeps back no other.
func (n *NotEvaluated) List(ctx context.Context, namespace string) ([]OpenNotEvaluated, error) {
	items, err := n.Kube.List(ctx, namespace, LabelNotEvaluated)
	if err != nil {
		return nil, err
	}
	var out []OpenNotEvaluated
	for _, it := range items {
		if ended(it) {
			continue
		}
		o := OpenNotEvaluated{Namespace: str(metadata(it), "namespace"), Name: str(metadata(it), "name")}
		if str(labelsOf(it), LabelNotEvaluated) != NotEvaluatedSeveral {
			ref, _ := spec(it)["alertRef"].(map[string]any)
			o.Alert = str(ref, "name")
		}
		if _, ok := state(it); !ok {
			if err := n.setOpen(ctx, o.Namespace, o.Name, str(labelsOf(it), LabelSeverity)); err != nil {
				n.Log.Info("[incident] " + Because(fmt.Sprintf("%s/%s: its status cannot be written", o.Namespace, o.Name), err))
			}
		}
		out = append(out, o)
	}
	return out, nil
}

func (n *NotEvaluated) setOpen(ctx context.Context, namespace, name, severity string) error {
	st := map[string]any{"state": "Open", "error": HumanOnly, "completedAt": pyfmt.Isoformat(n.now())}
	if severity != "" {
		st["severity"] = severity
	}
	return n.Kube.PatchStatus(ctx, namespace, name, map[string]any{"status": st})
}

// Open opens the incident u describes and returns it, or the one already open for the same Alert (for several: in the same
// namespace). The first is named after the Alert; when that name is taken, the new one carries the time as well.
func (n *NotEvaluated) Open(ctx context.Context, u Unevaluated) (OpenNotEvaluated, error) {
	none := OpenNotEvaluated{}
	open, err := n.List(ctx, u.Namespace)
	if err != nil {
		return none, err
	}
	several := len(u.Several) > 0
	for _, o := range open {
		if (several && o.Alert == "") || (!several && o.Alert == u.Alert) {
			return o, nil
		}
	}
	labels := map[string]any{LabelNotEvaluated: NotEvaluatedOne, LabelAnalysis: AnalysisHuman}
	name := strings.TrimRight(u.Alert[:min(len(u.Alert), maxNameBase)], "-.") + "-not-evaluated"
	if several {
		labels[LabelNotEvaluated], name = NotEvaluatedSeveral, severalName
	} else if len(u.Alert) <= 63 {
		labels[LabelNotEvaluatedAlert] = u.Alert
	}
	if u.Severity != "" {
		labels[LabelSeverity] = u.Severity
	}
	at := n.now()
	if _, err := n.Kube.Get(ctx, u.Namespace, name); err == nil {
		name = IncidentName(name, at)
	} else if code(err) != 404 {
		return none, err
	}
	if _, err := n.Kube.Create(ctx, map[string]any{
		"apiVersion": IncidentGVK.GroupVersion().String(), "kind": IncidentGVK.Kind,
		"metadata": map[string]any{"name": name, "namespace": u.Namespace, "labels": labels},
		"spec": map[string]any{"alertRef": map[string]any{"name": u.Alert, "namespace": u.Namespace}, "trigger": "alert",
			"prompt": u.text(), "triggeredAt": pyfmt.Isoformat(at)}}); err != nil {
		return none, err
	}
	if err := n.setOpen(ctx, u.Namespace, name, u.Severity); err != nil {
		return none, err // the next pass finds the incident by its label and writes the status (List)
	}
	n.Log.Info(fmt.Sprintf("[incident] %s/%s: opened, the query of %s keeps failing (%s)", u.Namespace, name, u.who(), strings.Join(u.Kinds, ", ")))
	o := OpenNotEvaluated{Namespace: u.Namespace, Name: name}
	if !several {
		o.Alert = u.Alert
	}
	return o, nil
}

// who names the Alerts for the log.
func (u Unevaluated) who() string {
	if len(u.Several) > 0 {
		return fmt.Sprintf("%d Alert(s)", len(u.Several))
	}
	return "Alert " + u.Alert
}

// text is the incident's spec.prompt: what is known, in fixed words.
func (u Unevaluated) text() string {
	kinds := strings.Join(u.Kinds, ", ")
	if len(u.Several) == 0 {
		severity := u.Severity
		if severity == "" {
			severity = "none"
		}
		return fmt.Sprintf("HyperDX cannot evaluate the Alert %s/%s (severity: %s): its database query has been failing for at least %s. "+
			"Failure type: %s. The Alert's state is the one from before, so what it watches is not watched while this lasts. "+
			"Check the Alert's condition against the columns of the table it reads, and the time the query takes. "+
			"This incident closes by itself once the Alert has been evaluated again on two passes. No analysis runs for it.",
			u.Namespace, u.Alert, severity, u.For, kinds)
	}
	names := strings.Join(u.Several[:min(len(u.Several), maxNamed)], ", ")
	if more := len(u.Several) - maxNamed; more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("HyperDX cannot evaluate many Alerts of the namespace %s at the same time, so this incident stands for those "+
		"without one of their own. When it opened they were: %s. The database query of %s has been failing for at least %s. "+
		"Failure type: %s. The Alerts whose condition Evaluating is False are the ones it is about now. "+
		"Their state is the one from before, so what they watch is not watched while this lasts. "+
		"Check what they have in common: a column, a table, a metric. "+
		"This incident closes by itself once all of them have been evaluated again on two passes. No analysis runs for it.",
		u.Namespace, names, u.Alert, u.For, kinds)
}

// Close closes the incident o unless it is over, in one patch with the reason, as the writer closes a recovered one.
func (n *NotEvaluated) Close(ctx context.Context, o OpenNotEvaluated) error {
	obj, err := n.Kube.Get(ctx, o.Namespace, o.Name)
	if code(err) == 404 || (err == nil && ended(obj)) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := n.Kube.Patch(ctx, o.Namespace, o.Name, map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{AnnotationClosedReason: ClosedAlertRecovered}},
		"spec":     map[string]any{"closed": true}}); err != nil {
		return err
	}
	n.Log.Info(fmt.Sprintf("[incident] %s/%s: closed, the query works again", o.Namespace, o.Name))
	return nil
}
