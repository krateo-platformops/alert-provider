package v1alpha1

import (
	"k8s.io/apimachinery/pkg/util/validation"
)

// The stable references an Alert and the Incidents it opens carry, so a reader (the portal) can
// link them to what they are about without parsing a query. They are labels: a tenant lists its
// own with a label selector, and they survive the Incident's analysis being rewritten.
//
// The krateo.io/composition-* labels are the platform's composition controller's: it stamps them
// on every object a composition renders (also -id and -installed-version, which are not copied).
// This provider only READS them from the Alert, validates them (References) and copies the valid
// ones onto every Incident the Alert opens. It never writes or removes a label on the Alert.
//
// An Alert author may declare them as labels on the Alert (metadata.labels). A metric Alert may
// declare them as the attribute values its spec.labels keep, under the same keys, since those are
// the points of one composition.
const (
	// LabelCompositionNamespace is the namespace of the composition the Alert is about.
	LabelCompositionNamespace = "krateo.io/composition-namespace"
	// LabelCompositionName is the composition's metadata.name. Without it (and the namespace,
	// which defaults to the Alert's own) no composition reference is copied at all.
	LabelCompositionName = "krateo.io/composition-name"
	// LabelCompositionKind is the composition's kind, e.g. FireworksApp.
	LabelCompositionKind = "krateo.io/composition-kind"
	// LabelCompositionGroup is the composition's API group, e.g. composition.krateo.io.
	LabelCompositionGroup = "krateo.io/composition-group"
	// LabelCompositionResource is the composition's plural resource name, e.g. fireworksapps.
	LabelCompositionResource = "krateo.io/composition-resource"
	// LabelCompositionAPIGroup is a name nothing writes: 0.2.95 documented it by mistake. It is read
	// only as a fallback source for LabelCompositionGroup, on an Alert someone authored by hand, and
	// is never copied or written.
	LabelCompositionAPIGroup = "krateo.io/composition-apigroup"
	// LabelService names an external service the Alert is about (openstack, say), for a console link.
	LabelService = "krateo.io/service"
)

// ReferenceLabels are every label key References may return.
var ReferenceLabels = []string{LabelCompositionNamespace, LabelCompositionName, LabelCompositionKind,
	LabelCompositionGroup, LabelCompositionResource, LabelService}

var compositionLabels = ReferenceLabels[:5]

// References are the reference labels to copy onto an Incident the Alert opens, validated. The
// Alert is not changed.
//
//   - A value that is not a valid label value is left out.
//   - The five composition labels are all-or-none: they are copied only when all five have a valid
//     value, else none of them is (a reader builds a link from all five and never sees a partial
//     set). krateo.io/service is independent of them.
//   - An absent composition namespace is the Alert's own; an invalid one is not defaulted.
//   - An Alert outside home may point only into its own namespace: another namespace's
//     composition is dropped whole (none of the composition labels), so a tenant Incident never
//     links outside its namespace. The home namespace may point anywhere.
//   - The group comes from krateo.io/composition-group, else from krateo.io/composition-apigroup.
//
// The author's label wins; a metric Alert falls back to the value its spec.labels keep.
func (mg *Alert) References(home string) (out map[string]string) {
	out = map[string]string{}
	pick := func(key string, aliases ...string) {
		for _, src := range []map[string]string{mg.Labels, mg.Spec.Labels} {
			for _, k := range append([]string{key}, aliases...) {
				v := src[k]
				if v == "" {
					continue
				}
				if validation.IsValidLabelValue(v) == nil {
					out[key] = v
				}
				return // an invalid author value is not replaced by the metric's
			}
		}
	}
	defer func() {
		if len(out) == 0 {
			out = nil
		}
	}()
	pick(LabelService)
	pick(LabelCompositionName)
	if out[LabelCompositionName] == "" {
		delete(out, LabelCompositionName)
		return out
	}
	pick(LabelCompositionNamespace)
	pick(LabelCompositionKind)
	pick(LabelCompositionGroup, LabelCompositionAPIGroup)
	pick(LabelCompositionResource)
	if out[LabelCompositionNamespace] == "" && mg.Labels[LabelCompositionNamespace] == "" && mg.Spec.Labels[LabelCompositionNamespace] == "" {
		out[LabelCompositionNamespace] = mg.Namespace // absent, not invalid: the Alert's own
	}
	complete := true
	for _, k := range compositionLabels {
		complete = complete && out[k] != ""
	}
	if !complete || (mg.Namespace != home && out[LabelCompositionNamespace] != mg.Namespace) {
		for _, k := range compositionLabels {
			delete(out, k)
		}
	}
	return out
}
