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

func withKV(m map[string]string, k, v string) map[string]string { o := copied(m); o[k] = v; return o }
func withNS(m map[string]string, ns string) map[string]string {
	return withKV(m, LabelCompositionNamespace, ns)
}
func withAPIGroup(m map[string]string, g string) map[string]string {
	o := copied(m, "krateo.io/composition-id", "krateo.io/composition-installed-version")
	o[LabelCompositionAPIGroup] = g
	if g != "composition.krateo.io" { // -group is present and wins
		return o
	}
	delete(o, LabelCompositionGroup)
	return o
}

// The five are all-or-none: each one missing or invalid drops all five and keeps the service.
func TestReferencesAreAllOrNone(t *testing.T) {
	five := copied(stamped, "krateo.io/composition-id", "krateo.io/composition-installed-version")
	in := withKV(five, LabelService, "openstack")
	if got := labelled("team-a", in, logCount).References(home); !reflect.DeepEqual(got, in) {
		t.Fatalf("control, a complete set: %v", got)
	}
	for _, k := range ReferenceLabels[:5] {
		for _, how := range []string{"missing", "invalid"} {
			l := copied(in)
			if how == "missing" {
				delete(l, k)
			} else {
				l[k] = "bad value!"
			}
			got := labelled("team-a", l, logCount).References(home)
			want := map[string]string{LabelService: "openstack"}
			if k == LabelCompositionNamespace && how == "missing" { // the Alert's own
				want = in
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: %v, want %v", k, how, got, want)
			}
		}
	}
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
		{"control: no group at all, none", labelled("team-a", copied(stamped, LabelCompositionGroup, "krateo.io/composition-id",
			"krateo.io/composition-installed-version"), logCount), nil}, // control: no group at all, none
		{"-apigroup fills the group", labelled("team-a", withAPIGroup(stamped, "composition.krateo.io"), logCount), five},
		{"-group wins over -apigroup", labelled("team-a", withAPIGroup(stamped, "wrong.io"), logCount), five},
		{"an absent namespace is the alert's own", labelled("team-a", copied(stamped, LabelCompositionNamespace), logCount), five},
		{"no name, no composition", labelled("team-a", map[string]string{LabelCompositionNamespace: "team-a",
			LabelCompositionKind: "FireworksApp"}, logCount), nil},
		{"a tenant cannot point at another namespace", labelled("team-a", copied(stamped, LabelCompositionNamespace,
			"krateo.io/composition-id", "krateo.io/composition-installed-version"), logCount), five},
		{"a tenant pointing elsewhere gets none of them", labelled("team-a", map[string]string{LabelCompositionNamespace: "team-b",
			LabelCompositionName: "shop", LabelCompositionKind: "FireworksApp", LabelService: "openstack"}, logCount),
			map[string]string{LabelService: "openstack"}},
		{"home may point anywhere", labelled(home, withNS(stamped, "team-b"), logCount), withNS(five, "team-b")},
		{"an invalid kind drops all five, not the service", labelled("team-a", withKV(withService, LabelCompositionKind, "bad kind!"), logCount),
			map[string]string{LabelService: "openstack"}},
		{"an invalid name drops the composition", labelled("team-a", map[string]string{LabelCompositionName: "bad name!",
			LabelService: "openstack"}, logCount), map[string]string{LabelService: "openstack"}},
		{"a metric alert declares them as the points it keeps", labelled("team-a", nil, AlertSpec{
			MetricRef: metric.MetricRef, Aggregation: AggregationMin, Labels: copied(stamped)}), five},
		{"the author's label wins over the metric's", labelled("team-a", map[string]string{LabelCompositionName: "mine"},
			AlertSpec{Labels: copied(stamped)}), withKV(five, LabelCompositionName, "mine")},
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
