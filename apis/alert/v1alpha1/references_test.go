package v1alpha1

import (
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func labelled(namespace string, labels map[string]string, spec AlertSpec) *Alert {
	return &Alert{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: namespace, Labels: labels}, Spec: spec}
}

func TestReferences(t *testing.T) {
	full := map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop",
		LabelCompositionKind: "FireworksApp", LabelCompositionAPIGroup: "composition.krateo.io", LabelService: "openstack"}
	for _, c := range []struct {
		what string
		a    *Alert
		want map[string]string
	}{
		{"none", labelled("team-a", nil, logCount), nil},
		{"all declared", labelled("team-a", full, logCount), full},
		{"a service alone", labelled("team-a", map[string]string{LabelService: "openstack"}, logCount),
			map[string]string{LabelService: "openstack"}},
		{"the namespace defaults to the alert's", labelled("team-a", map[string]string{LabelCompositionName: "shop",
			LabelCompositionKind: "FireworksApp", LabelCompositionAPIGroup: "composition.krateo.io"}, logCount),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop",
				LabelCompositionKind: "FireworksApp", LabelCompositionAPIGroup: "composition.krateo.io"}},
		{"no name, no composition", labelled("team-a", map[string]string{LabelCompositionNamespace: "team-a",
			LabelCompositionKind: "FireworksApp"}, logCount), nil},
		{"a tenant cannot point at another namespace", labelled("team-a", map[string]string{LabelCompositionNamespace: "team-b",
			LabelCompositionName: "shop", LabelService: "openstack"}, logCount), map[string]string{LabelService: "openstack"}},
		{"home may point anywhere", labelled(home, map[string]string{LabelCompositionNamespace: "team-b",
			LabelCompositionName: "shop"}, logCount), map[string]string{LabelCompositionNamespace: "team-b", LabelCompositionName: "shop"}},
		{"an invalid value is left out", labelled("team-a", map[string]string{LabelCompositionName: "bad name!",
			LabelService: "openstack"}, logCount), map[string]string{LabelService: "openstack"}},
		{"a metric alert declares them as the points it keeps", labelled("team-a", nil, AlertSpec{
			MetricRef: metric.MetricRef, Aggregation: AggregationMin,
			Labels: map[string]string{LabelCompositionName: "shop", LabelCompositionKind: "FireworksApp"}}),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "shop", LabelCompositionKind: "FireworksApp"}},
		{"the author's label wins over the metric's", labelled("team-a", map[string]string{LabelCompositionName: "mine"},
			AlertSpec{Labels: map[string]string{LabelCompositionName: "points"}}),
			map[string]string{LabelCompositionNamespace: "team-a", LabelCompositionName: "mine"}},
	} {
		if got := c.a.References(home); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}
