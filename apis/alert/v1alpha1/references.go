package v1alpha1

import (
	"k8s.io/apimachinery/pkg/util/validation"
)

// The stable references an Alert and the Incidents it opens carry, so a reader (the portal) can
// link them to what they are about without parsing a query. They are labels: a tenant lists its
// own with a label selector, and they survive the Incident's analysis being rewritten.
//
// An Alert author declares them as labels on the Alert (metadata.labels). A metric Alert may
// declare them as the attribute values its spec.labels keep, under the same keys, since those are
// the points of one composition. The provider validates them (References), writes the valid ones
// back on the Alert, and copies them onto every Incident the Alert opens.
const (
	// LabelCompositionNamespace is the namespace of the composition the Alert is about.
	LabelCompositionNamespace = "krateo.io/composition-namespace"
	// LabelCompositionName is the composition's metadata.name. Without it no composition
	// reference is written at all.
	LabelCompositionName = "krateo.io/composition-name"
	// LabelCompositionKind is the composition's kind, e.g. FireworksApp.
	LabelCompositionKind = "krateo.io/composition-kind"
	// LabelCompositionAPIGroup is the composition's API group, e.g. composition.krateo.io. With the
	// kind it lets the portal open /compositions/<ns>/<name>?apiVersion=&kind=.
	LabelCompositionAPIGroup = "krateo.io/composition-apigroup"
	// LabelService names an external service the Alert is about (openstack, say), for a console link.
	LabelService = "krateo.io/service"
)

var compositionLabels = []string{LabelCompositionNamespace, LabelCompositionName, LabelCompositionKind, LabelCompositionAPIGroup}

// ReferenceLabels are every label key References may return.
var ReferenceLabels = append(append([]string{}, compositionLabels...), LabelService)

// References are the reference labels the Alert carries, validated.
//
//   - A value that is not a valid label value is left out.
//   - The composition labels are written only when krateo.io/composition-name is valid.
//   - An Alert outside home may point only into its own namespace: another namespace's
//     composition is dropped whole, and an absent namespace is its own.
//   - An absent namespace in the home namespace is the Alert's own too.
//
// The author's label wins; a metric Alert falls back to the value its spec.labels keep.
func (mg *Alert) References(home string) (out map[string]string) {
	out = map[string]string{}
	pick := func(key string) {
		for _, v := range []string{mg.Labels[key], mg.Spec.Labels[key]} {
			if v != "" && validation.IsValidLabelValue(v) == nil {
				out[key] = v
				return
			}
			if v != "" { // an invalid author value is not replaced by the metric's
				return
			}
		}
	}
	defer func() {
		if len(out) == 0 {
			out = nil
		}
	}()
	pick(LabelService)
	if mg.Labels[LabelCompositionName] == "" && mg.Spec.Labels[LabelCompositionName] == "" {
		return out
	}
	for _, k := range compositionLabels {
		pick(k)
	}
	if out[LabelCompositionName] == "" {
		for _, k := range compositionLabels {
			delete(out, k)
		}
		return out
	}
	if out[LabelCompositionNamespace] == "" {
		out[LabelCompositionNamespace] = mg.Namespace
	}
	if mg.Namespace != home && out[LabelCompositionNamespace] != mg.Namespace {
		for _, k := range compositionLabels {
			delete(out, k)
		}
	}
	return out
}
