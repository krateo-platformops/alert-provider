package v1alpha1

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	structuraldefaulting "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

const windowCRDPath = "../../../helm/alert-provider-crds/templates/crd.maintenancewindow.yaml"

func windowCRD(t *testing.T) apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	data, err := os.ReadFile(windowCRDPath)
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}
	return crd
}

// TestTheMaintenanceWindowCRDCarriesEveryField holds the hand-written CRD to the Go types: a
// status field the schema lacks is pruned by the apiserver, silently. The Alert's new status
// field is held here too.
func TestTheMaintenanceWindowCRDCarriesEveryField(t *testing.T) {
	crd := windowCRD(t)
	if len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Name != Version || crd.Spec.Group != Group ||
		crd.Spec.Names.Kind != MaintenanceWindowKind || crd.Spec.Scope != apiextensionsv1.ClusterScoped {
		t.Fatalf("crd %s/%v kind %s scope %s", crd.Spec.Group, crd.Spec.Versions, crd.Spec.Names.Kind, crd.Spec.Scope)
	}
	if got := crd.Annotations["helm.sh/resource-policy"]; got != "keep" {
		t.Errorf("resource-policy %q, want keep", got)
	}
	if sub := crd.Spec.Versions[0].Subresources; sub == nil || sub.Status == nil {
		t.Error("no status subresource: the provider's status write would be refused")
	}
	props := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties
	for _, c := range []struct {
		name string
		typ  reflect.Type
	}{{"spec", reflect.TypeOf(MaintenanceWindowSpec{})}, {"status", reflect.TypeOf(MaintenanceWindowStatus{})}} {
		if got, want := keys(props[c.name].Properties), jsonFields(c.typ); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: CRD %v, types %v", c.name, got, want)
		}
	}
	// the phases the type names are the enum's
	var phases []string
	for _, e := range props["status"].Properties["phase"].Enum {
		phases = append(phases, strings.Trim(string(e.Raw), `"`))
	}
	if want := []string{WindowScheduled, WindowActive, WindowSettling, WindowEnded}; !reflect.DeepEqual(phases, want) {
		t.Errorf("phase enum %v, want %v", phases, want)
	}

	alert := alertCRD(t)
	ls := alert.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"].Properties["lastSuppressed"]
	if got, want := keys(ls.Properties), jsonFields(reflect.TypeOf(Suppression{})); !reflect.DeepEqual(got, want) {
		t.Errorf("status.lastSuppressed: CRD %v, types %v", got, want)
	}
	sb := alert.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"].Properties["suppressedBy"]
	if got, want := keys(sb.Properties), jsonFields(reflect.TypeOf(ActiveSuppression{})); !reflect.DeepEqual(got, want) {
		t.Errorf("status.suppressedBy: CRD %v, types %v", got, want)
	}
	if len(sb.Required) != 1 || sb.Required[0] != "window" || sb.Default != nil {
		t.Errorf("status.suppressedBy: required %v default %v, want only window required and no default", sb.Required, sb.Default)
	}
	var policies []string
	for _, e := range alert.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["maintenancePolicy"].Enum {
		policies = append(policies, strings.Trim(string(e.Raw), `"`))
	}
	if want := []string{MaintenanceSuppress, MaintenanceIgnore}; !reflect.DeepEqual(policies, want) {
		t.Errorf("maintenancePolicy enum %v, want %v", policies, want)
	}
	// Not defaulted: a default would be written into every existing Alert's spec.
	if d := alert.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["maintenancePolicy"].Default; d != nil {
		t.Errorf("maintenancePolicy has a default %s", d.Raw)
	}
}

func alertCRD(t *testing.T) apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	data, err := os.ReadFile("../../../helm/alert-provider-crds/templates/crd.alert.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}
	return crd
}

// windowAdmission admits a whole MaintenanceWindow object as the apiserver does: defaulted, then
// the schema's keywords, then its x-kubernetes-validations (the transition rules too, given the
// stored object).
type windowAdmission struct {
	structural *structuralschema.Structural
	openapi    apiservervalidation.SchemaValidator
}

func windowSchema(t *testing.T) windowAdmission {
	t.Helper()
	v1 := windowCRD(t).Spec.Versions[0].Schema.OpenAPIV3Schema
	var internal apiextensions.JSONSchemaProps
	if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(v1, &internal, nil); err != nil {
		t.Fatal(err)
	}
	s, err := structuralschema.NewStructural(&internal)
	if err != nil {
		t.Fatal(err)
	}
	v, _, err := apiservervalidation.NewSchemaValidator(&internal)
	if err != nil {
		t.Fatal(err)
	}
	return windowAdmission{structural: s, openapi: v}
}

func windowObject(t *testing.T, name, spec string) map[string]any {
	t.Helper()
	var s map[string]any
	if err := yaml.Unmarshal([]byte(spec), &s); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"apiVersion": "observability.krateo.io/v1alpha1", "kind": "MaintenanceWindow",
		"metadata": map[string]any{"name": name}, "spec": s}
}

// admit is the messages of what the object breaks; old is the stored object of an update, nil on
// create.
func (a windowAdmission) admit(t *testing.T, obj, old map[string]any) []string {
	t.Helper()
	structuraldefaulting.Default(obj, a.structural)
	if old != nil {
		structuraldefaulting.Default(old, a.structural)
	}
	var errs field.ErrorList
	errs = append(errs, apiservervalidation.ValidateCustomResource(nil, obj, a.openapi)...)
	celErrs, _ := cel.NewValidator(a.structural, true, celconfig.PerCallLimit).
		Validate(context.Background(), nil, a.structural, obj, old, celconfig.RuntimeCELCostBudget)
	errs = append(errs, celErrs...)
	var out []string
	for _, e := range errs {
		out = append(out, e.Error())
	}
	return out
}

const (
	start = "start: \"2026-12-18T01:49:00Z\"\n"
	later = "end: \"2026-12-18T07:02:00Z\"\n"
	why   = "reason: nightly scale-down\n"
)

// expect checks the refusal: a substring of one of the messages, none for an admitted object.
func expect(t *testing.T, got []string, refused string) {
	t.Helper()
	if refused == "" {
		if len(got) != 0 {
			t.Fatalf("refused: %v", got)
		}
		return
	}
	for _, m := range got {
		if strings.Contains(m, refused) {
			return
		}
	}
	t.Fatalf("want a refusal containing %q, got %v", refused, got)
}

// TestTheMaintenanceWindowAdmitsOnlyAWellFormedDeclaration holds the rules of a new window: start
// and reason are required, end is later than start, settle is 0s to 24h and defaults to 10m, the
// reason is one bounded line, the name a DNS label. Each refusal has its admitted twin beside it.
func TestTheMaintenanceWindowAdmitsOnlyAWellFormedDeclaration(t *testing.T) {
	s := windowSchema(t)
	long := strings.Repeat("a", 256)
	for _, c := range []struct {
		name, objName, spec string
		refused             string // a substring of a refusal; empty when admitted
	}{
		{"an open window", "nightly", start + why, ""},
		{"a closed window", "nightly", start + later + why, ""},
		{"a backfilled past window", "past", "start: \"2020-01-01T00:00:00Z\"\nend: \"2020-01-01T02:00:00Z\"\n" + why, ""},
		{"an offset time", "nightly", "start: \"2026-12-18T02:49:00+01:00\"\n" + why, ""},
		{"no start", "nightly", why, "spec.start: Required"},
		{"no reason", "nightly", start, "spec.reason: Required"},
		{"an end equal to the start", "nightly", start + "end: \"2026-12-18T01:49:00Z\"\n" + why, "end must be later than start"},
		{"an end before the start", "nightly", start + "end: \"2026-12-17T07:02:00Z\"\n" + why, "end must be later than start"},
		{"an end one second after the start", "nightly", start + "end: \"2026-12-18T01:49:01Z\"\n" + why, ""},
		{"an end 100 days after the start: there is no upper bound", "nightly", start + "end: \"2027-03-28T01:49:00Z\"\n" + why, ""},
		{"a mistyped end in 2099 is admitted, and corrected by moving it earlier", "nightly", start + "end: \"2099-12-18T07:02:00Z\"\n" + why, ""},
		{"settle 0s", "nightly", start + later + why + "settle: 0s\n", ""},
		{"settle 24h", "nightly", start + later + why + "settle: 24h\n", ""},
		{"settle 1h30m", "nightly", start + later + why + "settle: 1h30m\n", ""},
		{"settle 24h1s", "nightly", start + later + why + "settle: 24h1s\n", "settle is from 0s to 24h"},
		{"settle 25h", "nightly", start + later + why + "settle: 25h\n", "settle is from 0s to 24h"},
		{"a negative settle", "nightly", start + later + why + "settle: -5m\n", "should match"},
		{"a settle that is not a duration", "nightly", start + later + why + "settle: soon\n", "should match"},
		{"a reason of one character", "nightly", start + "reason: x\n", ""},
		{"a reason of 256 characters", "nightly", start + "reason: " + long + "\n", ""},
		{"a reason of 257 characters", "nightly", start + "reason: " + long + "a\n", "may not be more than 256"},
		{"an empty reason", "nightly", start + "reason: \"\"\n", "at least 1 chars"},
		{"a reason with a newline", "nightly", start + "reason: \"line one\\nline two\"\n", "should match"},
		{"a reason with a tab", "nightly", start + "reason: \"a\\tb\"\n", "should match"},
		{"a reason with an escape", "nightly", start + "reason: \"a\\u001bb\"\n", "should match"},
		{"a reason with a C1 control", "nightly", start + "reason: \"a\\u0085b\"\n", "should match"},
		{"a reason with accents", "nightly", start + "reason: \"aggiornamento programmato è pronto\"\n", ""},
		{"a name of 63 characters", strings.Repeat("a", 63), start + why, ""},
		{"a name of 64 characters", strings.Repeat("a", 64), start + why, "the name is a DNS label"},
		{"a name with a dot", "night.ly", start + why, "the name is a DNS label"},
		{"a name with a capital", "Nightly", start + why, "the name is a DNS label"},
		{"a name ending in a dash", "nightly-", start + why, "the name is a DNS label"},
		{"a name with a digit and dashes", "a-1-b", start + why, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			expect(t, s.admit(t, windowObject(t, c.objName, c.spec), nil), c.refused)
		})
	}
}

func TestTheMaintenanceWindowSettleDefaultsToTenMinutes(t *testing.T) {
	s := windowSchema(t)
	obj := windowObject(t, "nightly", start+why)
	structuraldefaulting.Default(obj, s.structural)
	if got := obj["spec"].(map[string]any)["settle"]; got != "10m" {
		t.Fatalf("settle %v, want 10m", got)
	}
	if got := DefaultSettle; got != 10*time.Minute {
		t.Fatalf("DefaultSettle %s", got)
	}
}

// TestTheMaintenanceWindowCannotBeRewritten holds the transition rules: start and reason are
// immutable, end is set when absent and then only moved earlier (never later, never removed), settle is fixed once end is set. The
// open window being closed, and an open window's settle changing, are admitted as controls.
func TestTheMaintenanceWindowCannotBeRewritten(t *testing.T) {
	s := windowSchema(t)
	const open = start + why
	for _, c := range []struct {
		name, old, new string
		refused        string
	}{
		{"an update that changes nothing", open, open, ""},
		{"closing an open window", open, open + later, ""},
		{"closing it and setting its settle in the same update", open, open + later + "settle: 30m\n", ""},
		{"an open window's settle may change", open + "settle: 5m\n", open + "settle: 30m\n", ""},
		{"a closed window with the same end", open + later, open + later, ""},
		{"moving start", open, "start: \"2026-12-18T01:50:00Z\"\n" + why, "start is immutable"},
		{"moving start of a closed window", open + later, "start: \"2026-12-17T01:49:00Z\"\n" + why + later, "start is immutable"},
		{"changing the reason", open, start + "reason: something else\n", "reason is immutable"},
		// The end rule: set when absent, then only earlier. Equal is allowed: an update that leaves
		// the end as it is (a no-op, or one that changes nothing else) is not a move later, and
		// refusing it would make every other update of a closed window fail.
		{"moving an end later", open + later, open + "end: \"2026-12-18T08:00:00Z\"\n", "end can only move earlier"},
		{"moving an end one second later", open + later, open + "end: \"2026-12-18T07:02:01Z\"\n", "end can only move earlier"},
		{"moving an end earlier", open + later, open + "end: \"2026-12-18T06:00:00Z\"\n", ""},
		{"moving an end one second earlier", open + later, open + "end: \"2026-12-18T07:01:59Z\"\n", ""},
		{"moving a far-future end to the right time", open + "end: \"2099-12-18T07:02:00Z\"\n", open + later, ""},
		{"moving an end to the start", open + later, open + "end: \"2026-12-18T01:49:00Z\"\n", "end must be later than start"},
		{"moving an end before the start", open + later, open + "end: \"2026-12-17T00:00:00Z\"\n", "end must be later than start"},
		{"the same end in another spelling", open + later, open + "end: \"2026-12-18T08:02:00+01:00\"\n", ""},
		{"closing an open window 40 days old", "start: \"2026-11-09T01:49:00Z\"\n" + why, "start: \"2026-11-09T01:49:00Z\"\n" + why + "end: \"2026-12-19T09:00:00Z\"\n", ""},
		{"closing an open window a year old", "start: \"2025-12-19T01:49:00Z\"\n" + why, "start: \"2025-12-19T01:49:00Z\"\n" + why + "end: \"2026-12-19T09:00:00Z\"\n", ""},
		{"removing an end", open + later, open, "end can only move earlier"},
		{"a moved end that is also before the start", open + later, open + "end: \"2026-12-18T00:00:00Z\"\n", "end must be later than start"},
		{"changing settle after the end", open + later + "settle: 5m\n", open + later + "settle: 30m\n", "settle cannot change once end is set"},
		{"removing settle after the end is a change to the default", open + later + "settle: 5m\n", open + later, "settle cannot change once end is set"},
		{"setting end in the past of its own start", open, open + "end: \"2026-12-18T01:00:00Z\"\n", "end must be later than start"},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := windowObject(t, "nightly", c.old)
			obj := windowObject(t, "nightly", c.new)
			expect(t, s.admit(t, obj, old), c.refused)
		})
	}
}

// at builds a time for the tests of the rule.
func at(h, m int) time.Time { return time.Date(2026, 12, 18, h, m, 0, 0, time.UTC) }

func window(name string, start time.Time, end *time.Time, settle time.Duration) MaintenanceWindow {
	w := MaintenanceWindow{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: MaintenanceWindowSpec{Start: metav1.NewTime(start), Reason: "r", Settle: &metav1.Duration{Duration: settle}}}
	if end != nil {
		e := metav1.NewTime(*end)
		w.Spec.End = &e
	}
	return w
}

func ptr(t time.Time) *time.Time { return &t }

// TestAWindowCoversAnAlertUntilItsIntervalHasPassedTheSettledEnd is the rule: a window with start
// 02:00, end 07:00 and settle 10m is in effect to 07:10, and an Alert with interval L is suppressed
// until 07:10 + L; the instant 07:10 + L is not suppressed. The open window, and the window that has
// not started, are the other edges.
func TestAWindowCoversAnAlertUntilItsIntervalHasPassedTheSettledEnd(t *testing.T) {
	closed := window("w", at(2, 0), ptr(at(7, 0)), 10*time.Minute)
	open := window("o", at(2, 0), nil, 10*time.Minute)
	for _, c := range []struct {
		name string
		w    MaintenanceWindow
		now  time.Time
		l    time.Duration
		want bool
	}{
		{"before the start", closed, at(1, 59), 5 * time.Minute, false},
		{"at the start", closed, at(2, 0), 5 * time.Minute, true},
		{"inside", closed, at(4, 0), 5 * time.Minute, true},
		{"at the end", closed, at(7, 0), 5 * time.Minute, true},
		{"in the settle period", closed, at(7, 9), 5 * time.Minute, true},
		{"after the settle period, within one interval", closed, at(7, 14), 5 * time.Minute, true},
		{"one second before the settled end plus the interval", closed, at(7, 14).Add(59 * time.Second), 5 * time.Minute, true},
		{"at the settled end plus the interval", closed, at(7, 15), 5 * time.Minute, false},
		{"after it", closed, at(7, 16), 5 * time.Minute, false},
		{"a long interval, 11 hours after", closed, at(18, 0), 12 * time.Hour, true},
		{"a long interval, 13 hours after", closed, at(20, 0), 12 * time.Hour, false},
		{"open, long after the start", open, at(23, 0), time.Minute, true},
		{"open, before the start", open, at(1, 0), time.Minute, false},
		{"settle 0s, at the end plus the interval", window("z", at(2, 0), ptr(at(7, 0)), 0), at(7, 5), 5 * time.Minute, false},
		{"settle 0s, within the interval", window("z", at(2, 0), ptr(at(7, 0)), 0), at(7, 4), 5 * time.Minute, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.w.Covers(c.now, c.l); got != c.want {
				t.Fatalf("Covers = %v, want %v", got, c.want)
			}
		})
	}
	gone := closed
	now := metav1.Now()
	gone.DeletionTimestamp = &now
	if gone.Covers(at(4, 0), time.Minute) {
		t.Error("a window being deleted covers")
	}
}

func TestTheLatestEffectiveEndWinsAndTiesGoByName(t *testing.T) {
	early := window("early", at(1, 0), ptr(at(5, 0)), 10*time.Minute)
	late := window("late", at(2, 0), ptr(at(7, 0)), 10*time.Minute)
	open := window("open", at(3, 0), nil, 10*time.Minute)
	tieB := window("b", at(2, 0), ptr(at(6, 0)), 10*time.Minute)
	tieA := window("a", at(3, 0), ptr(at(6, 0)), 10*time.Minute)
	// the same effective end by a longer end and a shorter settle
	viaSettle := window("c", at(1, 0), ptr(at(5, 50)), 20*time.Minute)
	for _, c := range []struct {
		name string
		ws   []MaintenanceWindow
		now  time.Time
		want string
	}{
		{"one window", []MaintenanceWindow{early}, at(4, 0), "early"},
		{"two cover it, the later end wins", []MaintenanceWindow{early, late}, at(4, 0), "late"},
		{"the order of the list does not matter", []MaintenanceWindow{late, early}, at(4, 0), "late"},
		{"an open window is the latest", []MaintenanceWindow{late, open, early}, at(4, 0), "open"},
		{"a tie goes by name", []MaintenanceWindow{tieB, tieA}, at(4, 0), "a"},
		{"a tie goes by name, reversed", []MaintenanceWindow{tieA, tieB}, at(4, 0), "a"},
		{"a tie by effective end, not by end", []MaintenanceWindow{tieB, viaSettle}, at(4, 0), "b"},
		{"only the one still covering", []MaintenanceWindow{early, late}, at(6, 0), "late"},
		{"none", []MaintenanceWindow{early, late}, at(8, 0), ""},
		{"none at all", nil, at(4, 0), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := ""
			if w := Suppressing(c.ws, c.now, 5*time.Minute); w != nil {
				got = w.Name
			}
			if got != c.want {
				t.Fatalf("Suppressing = %q, want %q", got, c.want)
			}
		})
	}
}

func TestAWindowsPhaseAndItsNextEdge(t *testing.T) {
	closed := window("w", at(2, 0), ptr(at(7, 0)), 10*time.Minute)
	open := window("o", at(2, 0), nil, 10*time.Minute)
	for _, c := range []struct {
		name  string
		w     MaintenanceWindow
		now   time.Time
		phase string
		edge  time.Time // zero: none
	}{
		{"scheduled", closed, at(1, 0), WindowScheduled, at(2, 0)},
		{"at the start", closed, at(2, 0), WindowActive, at(7, 0)},
		{"active", closed, at(5, 0), WindowActive, at(7, 0)},
		{"at the end", closed, at(7, 0), WindowSettling, at(7, 10)},
		{"settling", closed, at(7, 5), WindowSettling, at(7, 10)},
		{"at the settled end", closed, at(7, 10), WindowEnded, time.Time{}},
		{"ended", closed, at(9, 0), WindowEnded, time.Time{}},
		{"an open window scheduled", open, at(1, 0), WindowScheduled, at(2, 0)},
		{"an open window is active with no edge", open, at(9, 0), WindowActive, time.Time{}},
		{"no settle ends at the end", window("z", at(2, 0), ptr(at(7, 0)), 0), at(7, 0), WindowEnded, time.Time{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.w.PhaseAt(c.now); got != c.phase {
				t.Errorf("phase %s, want %s", got, c.phase)
			}
			edge, ok := c.w.NextEdge(c.now)
			if ok != !c.edge.IsZero() || !edge.Equal(c.edge) {
				t.Errorf("edge %v %v, want %v", edge, ok, c.edge)
			}
		})
	}
	late := closed
	late.CreationTimestamp = metav1.NewTime(at(3, 0))
	if !late.WasDeclaredLate() {
		t.Error("created after its start, not declared late")
	}
	early := closed
	early.CreationTimestamp = metav1.NewTime(at(1, 0))
	if early.WasDeclaredLate() {
		t.Error("created before its start, declared late")
	}
}

// TestOpensIncidentsReadsTheWindowsAfterTheOlderReasons: the precedence is AggregatedValue, then
// Paused, then MaintenanceWindow; an Ignore Alert never reads a window; the message is exact.
func TestOpensIncidentsReadsTheWindowsAfterTheOlderReasons(t *testing.T) {
	inside := []MaintenanceWindow{window("nightly", at(2, 0), ptr(at(7, 0)), 10*time.Minute)}
	now := at(4, 0)
	paused := map[string]string{AnnotationPaused: "true"}
	for _, c := range []struct {
		what        string
		spec        AlertSpec
		annotations map[string]string
		windows     []MaintenanceWindow
		now         time.Time
		status      metav1.ConditionStatus
		reason      string
		message     string // exact, when set
	}{
		{"no window", logCount, nil, nil, now, metav1.ConditionTrue, "CountsRecords", ""},
		{"inside a window", logCount, nil, inside, now, metav1.ConditionFalse, "MaintenanceWindow", "suppressed for maintenance: nightly"},
		{"the policy says Suppress", withPolicy(logCount, MaintenanceSuppress), nil, inside, now, metav1.ConditionFalse, "MaintenanceWindow", "suppressed for maintenance: nightly"},
		{"the policy says Ignore", withPolicy(logCount, MaintenanceIgnore), nil, inside, now, metav1.ConditionTrue, "CountsRecords", ""},
		{"a window that has not started", logCount, nil, inside, at(1, 0), metav1.ConditionTrue, "CountsRecords", ""},
		{"a window long over", logCount, nil, inside, at(9, 0), metav1.ConditionTrue, "CountsRecords", ""},
		{"paused beats the window", logCount, paused, inside, now, metav1.ConditionFalse, "Paused", ""},
		{"an aggregated value beats the window", metric, nil, inside, now, metav1.ConditionFalse, "AggregatedValue", ""},
		{"an aggregated value beats pause and window", metric, paused, inside, now, metav1.ConditionFalse, "AggregatedValue", ""},
		{"an opted-in metric is suppressed by the window like a count", metricOpens, nil, inside, now, metav1.ConditionFalse, "MaintenanceWindow", "suppressed for maintenance: nightly"},
		{"an opted-in metric with no window opens", metricOpens, nil, nil, now, metav1.ConditionTrue, "AggregatedEvidence", ""},
		{"an opted-in metric: paused beats the window", metricOpens, paused, inside, now, metav1.ConditionFalse, "Paused", ""},
		{"a 1d alert a day after the window", withInterval(logCount, "1d"), nil, inside, at(7, 0).Add(23 * time.Hour), metav1.ConditionFalse, "MaintenanceWindow", "suppressed for maintenance: nightly"},
		{"a 1m alert 12 minutes after the end", withInterval(logCount, "1m"), nil, inside, at(7, 12), metav1.ConditionTrue, "CountsRecords", ""},
	} {
		got := specAlert(home, c.spec, c.annotations).OpensIncidents(home, c.now, c.windows)
		if got.Status != c.status || string(got.Reason) != c.reason || (c.message != "" && got.Message != c.message) {
			t.Errorf("%s: %s %s %q, want %s %s %q", c.what, got.Status, got.Reason, got.Message, c.status, c.reason, c.message)
		}
	}
}

func withPolicy(s AlertSpec, p string) AlertSpec { s.MaintenancePolicy = p; return s }

func withInterval(s AlertSpec, i string) AlertSpec { s.Interval = i; return s }

// The interval table is the CRD's enum.
func TestEveryIntervalTheCRDAdmitsHasADuration(t *testing.T) {
	crd := alertCRD(t)
	enum := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["interval"].Enum
	if len(enum) != len(intervalDurations) {
		t.Fatalf("enum %d values, table %d", len(enum), len(intervalDurations))
	}
	for _, e := range enum {
		v := strings.Trim(string(e.Raw), `"`)
		d, ok := intervalDurations[v]
		if want, err := time.ParseDuration(strings.Replace(v, "d", "h", 1)); err != nil || !ok || (v != "1d" && d != want) {
			t.Errorf("interval %s: %v %v", v, d, ok)
		}
	}
	if d := specAlert(home, AlertSpec{}, nil).IntervalDuration(); d != 5*time.Minute {
		t.Errorf("no interval: %s, want the default 5m", d)
	}
}
