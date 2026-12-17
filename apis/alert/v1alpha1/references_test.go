package v1alpha1

import (
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func labelled(namespace string, labels map[string]string, spec AlertSpec) *Alert {
	return &Alert{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: namespace, Labels: labels}, Spec: spec}
}

// What the composition controller stamps on every object a composition renders.
var stamped = map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop",
	LabelCompositionKind: "FireworksApp", LabelCompositionGroup: "composition.krateo.io",
	LabelCompositionResource: "fireworksapps", "krateo.io/composition-id": "0b6f", "krateo.io/composition-installed-version": "1.0.0"}

func copied(m map[string]string, drop ...string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for _, k := range drop {
		delete(out, k)
	}
	return out
}

func TestReferences(t *testing.T) {
	five := copied(stamped, "krateo.io/composition-id", "krateo.io/composition-installed-version")
	withService := copied(five)
	withService[LabelService] = "openstack"
	for _, c := range []struct {
		what string
		a    *Alert
		want map[string]string
	}{
		{"none", labelled("team-a", nil, logCount), nil},
		{"the controller's seven give the five, not -id or -installed-version", labelled("team-a", stamped, logCount), five},
		{"-installed-version alone is not copied", labelled("team-a", copied(stamped, "krateo.io/composition-id"), logCount), five},
		{"a service alone", labelled("team-a", map[string]string{LabelService: "openstack"}, logCount),
			map[string]string{LabelService: "openstack"}},
		{"a service rides along", labelled("team-a", copied(withService), logCount), withService},
		{"-apigroup alone is the group", labelled("team-a", map[string]string{LabelCompositionName: "shop",
			LabelCompositionAPIGroup: "composition.krateo.io"}, logCount),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop", LabelCompositionGroup: "composition.krateo.io"}},
		{"-group wins over -apigroup", labelled("team-a", map[string]string{LabelCompositionName: "shop",
			LabelCompositionGroup: "right.io", LabelCompositionAPIGroup: "wrong.io"}, logCount),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop", LabelCompositionGroup: "right.io"}},
		{"kind, group and resource may each be absent", labelled("team-a", map[string]string{LabelCompositionName: "shop"}, logCount),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop"}},
		{"no name, no composition", labelled("team-a", map[string]string{LabelCompositionNamespace: "team-a",
			LabelCompositionKind: "FireworksApp"}, logCount), nil},
		{"a tenant cannot point at another namespace", labelled("team-a", copied(stamped, LabelCompositionNamespace,
			"krateo.io/composition-id", "krateo.io/composition-installed-version"), logCount), five},
		{"a tenant pointing elsewhere gets none of them", labelled("team-a", map[string]string{LabelCompositionNamespace: "team-b",
			LabelCompositionName: "shop", LabelCompositionKind: "FireworksApp", LabelService: "openstack"}, logCount),
			map[string]string{LabelService: "openstack"}},
		{"home may point anywhere", labelled(home, map[string]string{LabelCompositionNamespace: "team-b",
			LabelCompositionName: "shop", LabelCompositionGroup: "composition.krateo.io"}, logCount),
			map[string]string{LabelCompositionNamespace: "team-b", LabelCompositionName: "shop", LabelCompositionGroup: "composition.krateo.io"}},
		{"an invalid value is left out", labelled("team-a", map[string]string{LabelCompositionName: "shop",
			LabelCompositionKind: "bad kind!", LabelService: "openstack"}, logCount),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop", LabelService: "openstack"}},
		{"an invalid name drops the composition", labelled("team-a", map[string]string{LabelCompositionName: "bad name!",
			LabelService: "openstack"}, logCount), map[string]string{LabelService: "openstack"}},
		{"a metric alert declares them as the points it keeps", labelled("team-a", nil, AlertSpec{
			MetricRef: metric.MetricRef, Aggregation: AggregationMin,
			Labels: map[string]string{LabelCompositionName: "shop", LabelCompositionKind: "FireworksApp", LabelCompositionAPIGroup: "composition.krateo.io"}}),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop", LabelCompositionKind: "FireworksApp",
				LabelCompositionGroup: "composition.krateo.io"}},
		{"the author's label wins over the metric's", labelled("team-a", map[string]string{LabelCompositionName: "mine"},
			AlertSpec{Labels: map[string]string{LabelCompositionName: "points"}}),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "mine"}},
	} {
		if got := c.a.References(home); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

// The provider never writes the Alert: its labels, the composition controller's among them, are
// the same after References, for an Alert in its own namespace, in another's, and in home.
func TestReferencesLeaveTheAlertsLabelsUntouched(t *testing.T) {
	foreign := copied(stamped)
	foreign[LabelCompositionNamespace] = "team-b" // a composition in another namespace
	foreign[LabelCompositionAPIGroup] = "old.io"
	for _, a := range []*Alert{labelled("team-a", copied(stamped), logCount), labelled("team-a", foreign, logCount),
		labelled(home, foreign, logCount), labelled("team-a", nil, AlertSpec{Labels: copied(stamped)})} {
		before := copied(a.Labels)
		a.References(home)
		if !reflect.DeepEqual(a.Labels, before) && (len(a.Labels) != 0 || len(before) != 0) {
			t.Errorf("labels changed: %v, was %v", a.Labels, before)
		}
	}
	// control: the copy itself is not the Alert's map
	a := labelled("team-a", copied(stamped), logCount)
	got := a.References(home)
	got["x"] = "y"
	if _, ok := a.Labels["x"]; ok {
		t.Error("References returned the Alert's own map")
	}
}
