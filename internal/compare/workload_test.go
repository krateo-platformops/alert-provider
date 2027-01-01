package compare

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestTheLabelsNameTheWorkloadTheSameWay(t *testing.T) {
	for _, g := range []string{RowGroup, TraceRowGroup} {
		if !strings.Contains(g, "' in namespace '") {
			t.Errorf("a group does not say \"in namespace\": %s", g)
		}
		if strings.ContainsAny(g, "[=") {
			t.Errorf("HyperDX nulls a group holding [ or =: %s", g)
		}
	}
	if !strings.Contains(TraceRowGroup, "concat('service ', ServiceName, ' in namespace ',") || !strings.Contains(RowGroup, "concat('service ', ServiceName, ' in namespace ',") {
		t.Error("spans and logs do not start with \"service <name> in namespace <ns>\"")
	}
	if !strings.Contains(RowGroup, "'involvedObject', 'name'), ' in namespace '") {
		t.Error("an event does not name its object as \"<Kind> <name> in namespace <ns>\"")
	}
}

func TestWorkloadOfReadsEveryLabelForm(t *testing.T) {
	for _, c := range []struct {
		record string
		want   Workload
		ok     bool
	}{
		{"service cart in namespace mobile: POST /order Error timeout", Workload{"mobile", "cart"}, true},
		{"service cart in namespace mobile, pod cart-7d9f8c9b5-x2k4q", Workload{"mobile", "cart"}, true},
		{"Pod cart-7d9f8c9b5-x2k4q in namespace mobile: Unhealthy readiness probe failed", Workload{"mobile", "cart"}, true},
		{"Pod cart-queue-7d9f8c9b5-x2k4q in namespace mobile: BackOff", Workload{"mobile", "cart-queue"}, true},
		{"Pod cart-queue in namespace mobile: BackOff", Workload{"mobile", "cart-queue"}, true}, // "queue" has vowels: a name
		{"Pod agent-x2k4q in namespace mobile: Failed", Workload{"mobile", "agent"}, true},      // a DaemonSet's pod
		{"Pod db-0 in namespace mobile: Failed", Workload{"mobile", "db"}, true},                // a StatefulSet's pod
		{"ReplicaSet cart-7d9f8c9b5 in namespace mobile: FailedCreate", Workload{"mobile", "cart"}, true},
		{"Deployment cart in namespace mobile: ScalingReplicaSet", Workload{"mobile", "cart"}, true},
		{"service  in namespace mobile: x", Workload{}, false},
		{"service cart in namespace : x", Workload{}, false},
		{"Pod mobile/cart-7d9f8c9b5-x2k4q: BackOff", Workload{}, false}, // the label of an older version
		{"", Workload{}, false},
	} {
		got, ok := WorkloadOf(c.record)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: got %v %v, want %v %v", c.record, got, ok, c.want, c.ok)
		}
	}
}

func TestWorkloadsOfKeepsTheOrderTheNamespaceAndTheBound(t *testing.T) {
	rows := []Row{{Record: "service a in namespace x: e"}, {Record: "service b in namespace y: e"}, {Record: "service a in namespace x: f"},
		{Record: "unlabelled"}, {Record: "service c in namespace x: e"}}
	eq(t, "all", FormatWorkloads(WorkloadsOf(rows, "", 10), 0), "x/a,y/b,x/c")
	eq(t, "x only", FormatWorkloads(WorkloadsOf(rows, "x", 10), 0), "x/a,x/c")
	eq(t, "bounded", FormatWorkloads(WorkloadsOf(rows, "", 2), 0), "x/a,y/b")
	eq(t, "round trip", FormatWorkloads(ParseWorkloads("x/a, y/b,bad,/z,w/"), 0), "x/a,y/b")
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func incidentAbout(cause string, workloads ...string) map[string]any {
	meta := map[string]any{"name": "i-1", "creationTimestamp": "2026-12-24T10:00:00Z"}
	if len(workloads) > 0 {
		meta["annotations"] = map[string]any{AnnotationWorkloads: strings.Join(workloads, ",")}
	}
	return map[string]any{"metadata": meta, "status": map[string]any{"state": "Open", "rootCause": map[string]any{"statement": cause}}}
}

const dbCause = "The database password in the shared credentials Secret was rotated and the pods kept the old one, so every login is refused."

// The wrong "same" answers of the 0.2.114 measurement, with other names: the same error in another namespace, or in another
// workload of the same namespace. None names a shared cause, so none stands.
// MUTATION: returning true when the shared cause is empty fails every row here.
func TestASameAnswerForAnotherWorkloadOrNamespaceIsOverruled(t *testing.T) {
	inc := incidentAbout("Release 1.5 of the cart service never ran its schema migration, so the table cart_items_v2 is missing.", "mobile/cart")
	for name, rows := range map[string][]Row{
		"same name, other namespace":     {{Record: "service cart in namespace shop: GET /items Error relation cart_items_v2 does not exist", Count: 3}},
		"other workload, same namespace": {{Record: "service ledger in namespace mobile: GET /rows Error relation ledger_items_v2 does not exist", Count: 3}},
		"a pod of another workload":      {{Record: "Pod ledger-7d9f8c9b5-x2k4q in namespace mobile: BackOff", Count: 3}},
		"the known workload and another": {{Record: "service cart in namespace mobile: GET /items Error", Count: 5}, {Record: "service ledger in namespace mobile: GET /rows Error", Count: 1}},
		"a span and a log of two others": {{Record: "service ledger in namespace mobile: GET /rows Error", Count: 2}, {Record: "service media in namespace shop, pod media-1", Count: 1}},
	} {
		if d := Decide(Alert{}, inc, rows, Answer{Match: "i-1", Reason: "the same error"}); d.Match || len(d.Extra) != 0 || d.Reason != ReasonWorkloadsDiffer {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestASameAnswerForTheSameWorkloadStands(t *testing.T) {
	inc := incidentAbout(dbCause, "mobile/cart")
	for _, rec := range []string{
		"service cart in namespace mobile: POST /order Error",
		"Pod cart-7d9f8c9b5-x2k4q in namespace mobile: Unhealthy",
		"Pod cart-7d9f8c9b5-zzzzz in namespace mobile: Unhealthy", // another pod of it
	} {
		if d := Decide(Alert{}, inc, []Row{{Record: rec}}, Answer{Match: "i-1"}); !d.Match || len(d.Extra) != 0 || d.Reason != ReasonSameWorkload {
			t.Errorf("%q: %+v", rec, d)
		}
	}
}

func TestASharedCauseFoundInTheRootCauseLetsAnotherWorkloadStand(t *testing.T) {
	inc := incidentAbout(dbCause, "mobile/cart")
	rows := []Row{{Record: "service ledger in namespace mobile: POST /pay Error login refused"}}
	phrase := "database password in the shared credentials Secret was rotated"
	d := Decide(Alert{}, inc, rows, Answer{Match: "i-1", SharedCause: phrase})
	extra := d.Extra
	if !d.Match || FormatWorkloads(extra, 0) != "mobile/ledger" || d.Reason != ReasonSharedCause {
		t.Fatalf("%+v", d)
	}
	// case and spacing do not matter
	if d := Decide(Alert{}, inc, rows, Answer{Match: "i-1", SharedCause: "  The Database   password in the shared credentials secret was rotated "}); !d.Match {
		t.Error("a quote that differs in case and spacing is refused")
	}
	eq(t, "added", AddWorkloads(inc, extra), "mobile/cart,mobile/ledger")
}

// MUTATION: dropping the substring check, the length check or the name check fails the row of it.
func TestASharedCauseThatIsNotOneIsRefused(t *testing.T) {
	rows := []Row{{Record: "service ledger in namespace mobile: POST /pay Error"}}
	for name, c := range map[string]struct{ cause, phrase string }{
		"empty":             {dbCause, ""},
		"not in the cause":  {dbCause, "a certificate expired for every client of the mesh"},
		"too short":         {dbCause, "was rotated"},
		"names a workload":  {"Deployment mobile/cart requests 483Gi of memory per pod, more than any node has left.", "Deployment mobile/cart requests 483Gi of memory per pod"},
		"names the new one": {"The ledger and cart pods lost their database login after the password was rotated.", "the ledger and cart pods lost their database login"},
		"names a namespace": {"Every pod in namespace mobile lost its database login after the password was rotated.", "pod in namespace mobile lost its database login"},
	} {
		if d := Decide(Alert{}, incidentAbout(c.cause, "mobile/cart"), rows, Answer{Match: "i-1", SharedCause: c.phrase}); d.Match {
			t.Errorf("%s: %q stands", name, c.phrase)
		}
	}
}

func TestWithoutWorkloadsOrLabelsNothingIsJudged(t *testing.T) {
	rows := []Row{{Record: "service ledger in namespace mobile: x"}}
	if d := Decide(Alert{}, incidentAbout(dbCause), rows, Answer{Match: "i-1"}); !d.Match || d.Reason != ReasonNoWorkloads {
		t.Error("an incident of an older version is judged")
	}
	if d := Decide(Alert{}, incidentAbout(dbCause, "mobile/cart"), []Row{{Record: "Pod mobile/ledger-1: BackOff"}}, Answer{Match: "i-1"}); !d.Match {
		t.Error("records without a readable workload are judged")
	}
}

func madeUpWorkloads(n int, name string) []Workload {
	ws := make([]Workload, n)
	for i := range ws {
		ws[i] = Workload{"team", fmt.Sprintf("%s-%d", name, i)}
	}
	return ws
}

func annotated(text string) map[string]any {
	inc := incidentAbout(dbCause)
	inc["metadata"].(map[string]any)["annotations"] = map[string]any{AnnotationWorkloads: text}
	return inc
}

// MUTATION: joining every workload in FormatWorkloads fails the rows with more than 20.
func TestTheWorkloadsAreCutAtAWholeEntryAndSayHowManyMore(t *testing.T) {
	long := strings.Repeat("n", 240)
	for _, c := range []struct {
		n     int
		name  string
		named int
	}{{1, "w", 1}, {20, "w", 20}, {21, "w", 20}, {50, "w", 20}, {5000, "w", 20}, {1, long, 1}, {50, long, 7}, {5000, long, 7}} {
		ws := madeUpWorkloads(c.n, c.name)
		text := FormatWorkloads(ws, 0)
		if len(text) > MaxWorkloadsText {
			t.Errorf("%d workloads: %d bytes", c.n, len(text))
		}
		got := ParseWorkloads(text)
		if !slices.Equal(got, ws[:c.named]) {
			t.Errorf("%d workloads: %d named, want the first %d whole", c.n, len(got), c.named)
		}
		line := workloadsLine(got, moreOfIncident(annotated(text)))
		if len(line) > MaxWorkloadsText+500 {
			t.Errorf("%d workloads: the prompt's line has %d bytes", c.n, len(line))
		}
		marker := fmt.Sprintf("and %d more", c.n-c.named)
		if cut := c.n > c.named; strings.HasSuffix(text, ","+marker) != cut || strings.HasSuffix(line, "; "+marker) != cut ||
			strings.Contains(text, " more") != cut {
			t.Errorf("%d workloads: want %q only when some are left out: ...%s", c.n, marker, text[max(0, len(text)-40):])
		}
	}
	// A name that does not fit leaves room for the others.
	eq(t, "one too long", FormatWorkloads([]Workload{{"x", strings.Repeat("n", 3000)}, {"x", "a"}}, 0), "x/a,and 1 more")
	// An annotation someone made longer is bounded in the prompt too.
	parts := make([]string, 5000)
	for i, w := range madeUpWorkloads(5000, "w") {
		parts[i] = w.String()
	}
	if p := Prompt(Alert{Name: "a", Where: "1=1"}, []map[string]any{annotated(strings.Join(parts, ","))}, nil); !strings.Contains(p, "; and 4980 more") ||
		strings.Contains(p, "w-20 in namespace") {
		t.Error("the prompt's line is not bounded")
	}
}

func TestAddWorkloadsIsBoundedAndDeduplicated(t *testing.T) {
	ws := madeUpWorkloads(MaxWorkloads+3, "w")
	inc := annotated(FormatWorkloads(ws[:MaxWorkloads-1], 0))
	eq(t, "known", AddWorkloads(inc, ws[:2]), FormatWorkloads(ws[:MaxWorkloads-1], 0))
	full := AddWorkloads(inc, ws[2:])
	eq(t, "full", full, FormatWorkloads(ws[:MaxWorkloads], 0)+",and 3 more")
	// The same records again do not raise the number, and fewer do not lower it.
	eq(t, "again", AddWorkloads(annotated(full), ws[2:]), full)
	eq(t, "fewer", AddWorkloads(annotated(full), ws[MaxWorkloads:MaxWorkloads+1]), full)
}

// A workload on the list is known. One that is not on it is another workload only when the list is complete: a full list, or
// one that leaves some out, cannot say so, and the answer stands.
func TestOnlyACompleteListSaysThatAWorkloadIsAnotherOne(t *testing.T) {
	long := strings.Repeat("n", 240)
	for _, c := range []struct {
		name     string
		n        int
		workload string
		record   string
		match    bool
		reason   string
	}{
		{"complete, on it", MaxWorkloads - 1, "w", "w-3", true, ReasonSameWorkload},
		{"complete, not on it", MaxWorkloads - 1, "w", "other", false, ReasonWorkloadsDiffer},
		{"full, on it", MaxWorkloads, "w", "w-3", true, ReasonSameWorkload},
		{"full, not on it", MaxWorkloads, "w", "other", true, ReasonListFull},
		{"cut at the number, on it", 5000, "w", "w-3", true, ReasonSameWorkload},
		{"cut at the number, not on it", 5000, "w", "other", true, ReasonListFull},
		{"cut at the length, on it", 50, long, long + "-3", true, ReasonSameWorkload},
		{"cut at the length, not on it", 50, long, "other", true, ReasonListFull},
	} {
		inc := annotated(FormatWorkloads(madeUpWorkloads(c.n, c.workload), 0))
		d := Decide(Alert{}, inc, []Row{{Record: "service " + c.record + " in namespace team: boom"}}, Answer{Match: "inc"})
		if d.Match != c.match || d.Reason != c.reason || len(d.Extra) != 0 {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

func TestTheIncidentShowsItsWorkloadsInTheLabelsForm(t *testing.T) {
	p := Prompt(Alert{Name: "a", Where: "1=1"}, []map[string]any{incidentAbout(dbCause, "mobile/cart", "shop/ledger")}, nil)
	if !strings.Contains(p, "Workloads: cart in namespace mobile; ledger in namespace shop") {
		t.Errorf("no workloads line: %s", p)
	}
	if strings.Contains(Prompt(Alert{Name: "a", Where: "1=1"}, []map[string]any{incidentAbout(dbCause)}, nil), "Workloads:") {
		t.Error("a workloads line without workloads")
	}
	for _, want := range []string{`"shared_cause"`, "same workload in the same namespace", "another namespace"} {
		if !strings.Contains(p, want) && !strings.Contains(Instruction, want) {
			t.Errorf("the instruction lacks %q", want)
		}
	}
}

func TestParseAnswerReadsTheSharedCause(t *testing.T) {
	names := []string{"a", "b"}
	a, err := ParseAnswer("```json\n{\"match\": 2, \"reason\": \"r\", \"shared_cause\": \"  the password was rotated \"}\n```", names)
	if err != nil || a != (Answer{Match: "b", Reason: "r", SharedCause: "the password was rotated"}) {
		t.Errorf("%v %v", a, err)
	}
	a, _ = ParseAnswer(`{"match": 1, "reason": "r", "shared_cause": null}`, names)
	eq(t, "null", a.SharedCause, "")
	a, _ = ParseAnswer(`{"match": null, "reason": "r", "shared_cause": "ignored"}`, names)
	eq(t, "no match keeps none", a.SharedCause+a.Match, "")
	if _, err := ParseAnswer(`{"reason": "r"}`, names); !IsNoVerdict(err) {
		t.Error("an answer without match is a verdict")
	}
}

// Records as the HyperDX expressions produce them (RowGroup for an event and a log, TraceRowGroup for a span), the examples
// agentiko-slm's measurement uses; WorkloadOf reads each back.
func TestTheExampleLabelsAreReadBack(t *testing.T) {
	for _, c := range []struct {
		expression, record string
		want               Workload
	}{
		{"TraceRowGroup", "service cart in namespace mobile: POST /order STATUS_CODE_ERROR connection refused", Workload{"mobile", "cart"}},
		{"RowGroup, a log", "service cart in namespace mobile, pod cart-7d9f8c9b5-x2k4q", Workload{"mobile", "cart"}},
		{"RowGroup, an event", "Pod cart-7d9f8c9b5-x2k4q in namespace mobile: Unhealthy Readiness probe failed: connection refused", Workload{"mobile", "cart"}},
	} {
		if got, ok := WorkloadOf(c.record); !ok || got != c.want {
			t.Errorf("%s: %q read as %v %v", c.expression, c.record, got, ok)
		}
	}
}

// The causes that really are shared. The incident is about one workload, the new records are another's, and the right answer
// is "same"; each stands when the answer quotes the cause, which the check must not split.
// MUTATION: refusing every quote that names an incident workload fails the database row.
func TestARealSharedCauseStands(t *testing.T) {
	for name, c := range map[string]struct {
		cause, phrase string
		rows          []Row
		have          string
	}{
		"a node that is down": {"Node worker-7 went NotReady, so every pod it ran stopped answering.", "Node worker-7 went NotReady",
			[]Row{{Record: "Pod ledger-7d9f8c9b5-x2k4q in namespace mobile: NodeNotReady node worker-7 is not ready"}}, "mobile/cart"},
		"an expired shared certificate": {"The shared client certificate of the mesh expired, so every TLS handshake between services fails.",
			"shared client certificate of the mesh expired", []Row{{Record: "service ledger in namespace mobile: GET /rows STATUS_CODE_ERROR x509 certificate has expired"}}, "mobile/cart"},
		"a database several services use": {"The database orders-db ran out of connections, so every service that uses it is refused.",
			"The database orders-db ran out of connections", []Row{{Record: "service ledger in namespace mobile: GET /rows STATUS_CODE_ERROR dial tcp orders-db:5432: connection refused"}}, "mobile/orders-db"},
	} {
		d := Decide(Alert{}, incidentAbout(c.cause, c.have), c.rows, Answer{Match: "i-1", SharedCause: c.phrase})
		if !d.Match || d.Reason != ReasonSharedCause {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// A quote that names the incident's workload stands only when the new records' text mentions that workload: not in the label,
// not in a record about that workload itself, not as a bare short word.
func TestAQuoteNamingTheIncidentsWorkloadNeedsTheRecordsToMentionIt(t *testing.T) {
	cause := "The database orders-db ran out of connections, so every service that uses it is refused."
	phrase := "The database orders-db ran out of connections"
	for name, c := range map[string]struct {
		rows  []Row
		stand bool
	}{
		"mentioned with its port":     {[]Row{{Record: "service ledger in namespace mobile: GET /rows STATUS_CODE_ERROR dial tcp orders-db:5432: refused"}}, true},
		"mentioned as a host":         {[]Row{{Record: "service ledger in namespace mobile: GET /rows STATUS_CODE_ERROR lookup orders-db.mobile.svc failed"}}, true},
		"a long name as a bare word":  {[]Row{{Record: "service ledger in namespace mobile: GET /rows STATUS_CODE_ERROR orders-db refused the login"}}, true},
		"not mentioned":               {[]Row{{Record: "service ledger in namespace mobile: GET /rows STATUS_CODE_ERROR connection refused"}}, false},
		"only in its own label":       {[]Row{{Record: "service ledger in namespace mobile, pod orders-db-0"}}, false},
		"a substring of another name": {[]Row{{Record: "service ledger in namespace mobile: x STATUS_CODE_ERROR old-orders-db-copy refused"}}, false},
		"the record is about it":      {[]Row{{Record: "service orders-db in namespace mobile: x STATUS_CODE_ERROR orders-db:5432 refused"}}, true},
	} {
		d := Decide(Alert{}, incidentAbout(cause, "mobile/orders-db"), c.rows, Answer{Match: "i-1", SharedCause: phrase})
		// "the record is about it": the records' workload is the incident's own, so nothing differs and the answer stands
		if d.Match != c.stand {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// The short-name trap: a workload called cart, api or web is an ordinary word, so a bare word does not count; with a port or a
// host it does. A record about the incident's own workload never counts for it.
func TestAShortWorkloadNameCountsOnlyWithHostContext(t *testing.T) {
	cause := "The cart service ran out of memory and was killed, so every caller that depends on cart is refused."
	phrase := "every caller that depends on cart is refused"
	have := "logistics/cart"
	for name, c := range map[string]struct {
		record string
		stand  bool
	}{
		"a bare word in a path": {"service ledger in namespace logistics: GET /cart/items STATUS_CODE_ERROR the cart is empty", false},
		"a bare word in a text": {"service ledger in namespace logistics: GET /rows STATUS_CODE_ERROR cart refused", false},
		"with a port":           {"service ledger in namespace logistics: GET /rows STATUS_CODE_ERROR dial tcp cart:8080: connection refused", true},
		"as a service host":     {"service ledger in namespace logistics: GET /rows STATUS_CODE_ERROR lookup cart.logistics.svc: no route", true},
		"cart of another place": {"service cart in namespace mobile: GET /items STATUS_CODE_ERROR cart:8080 refused", false},
	} {
		d := Decide(Alert{}, incidentAbout(cause, have), []Row{{Record: c.record}}, Answer{Match: "i-1", SharedCause: phrase})
		if d.Match != c.stand {
			t.Errorf("%s: %+v", name, d)
		}
	}
}
