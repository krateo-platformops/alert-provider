package compare

import "testing"

func recs(texts ...string) []Row {
	rows := make([]Row, len(texts))
	for i, t := range texts {
		rows[i] = Row{Record: t, Count: 3}
	}
	return rows
}

const (
	notFoundRecord = `Pod planner-lk98k75gb8-kww4d in namespace partners: Failed Failed to pull image "registry.example/partners/planner:6.30.19": rpc error: code = NotFound desc = failed to pull and unpack image: failed to resolve reference: not found`
	unauthRecord   = `Pod orders-cf79hkbkc8-smt7z in namespace forecast: Failed Failed to pull image "registry.example/forecast/orders:3.8.2": failed to authorize: failed to fetch oauth token: unexpected status from GET request to https://registry.example/token: 401 Unauthorized`
	dnsRecord      = `Pod invoices-lhg7ff97bc-hfz7z in namespace shop: Failed Failed to pull image "registry-2.8.8.invalid/shop/invoices:stable": failed to do request: Head "https://registry-2.8.8.invalid/v2/x": dial tcp: lookup registry-2.8.8.invalid on 10.96.0.10:53: no such host`
	selectorRecord = `Pod indexer-4f47fd4jdf-nz4vv in namespace archive: FailedScheduling 0/11 nodes are available: 11 node(s) didn't match Pod's node affinity/selector. preemption: 0/11 nodes are available.`
	memoryRecord   = `Pod indexer-4f47fd4jdf-nz4vv in namespace archive: FailedScheduling 0/11 nodes are available: 11 Insufficient memory.`
	timeoutProbe   = `Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: Get "http://10.244.9.229:8080/ready": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`
	refusedProbe   = `Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: Get "http://10.244.9.229:8081/ready": dial tcp 10.244.9.229:8081: connect: connection refused`
)

// The same workload failing again for a reason of another known kind: each row is a pair the kinds tell apart.
// MUTATION: returning false from KindsDiffer, or reading the kinds from the record's label, fails the rows of it.
func TestAKnownDifferentKindOnTheSameWorkloadIsADifferentFault(t *testing.T) {
	for name, c := range map[string]struct {
		statement string
		rows      []Row
	}{
		"pull: the name does not resolve, now the tag is not found": {"The image names the registry host registry-6.30.19.invalid, a typing error: the name does not resolve in DNS, so no layer is ever downloaded.", recs(notFoundRecord)},
		"pull: the tag was never pushed, now unauthorized":          {`Deployment feeds was rolled out with the image tag 5.3.0, which was never pushed to the registry, so the kubelet gets "not found" on every pull.`, recs(unauthRecord)},
		"pull: the tag was never pushed, now the host is unknown":   {"The image tag 2.8.8 was never pushed to the registry.", recs(dnsRecord)},
		"pull: unauthorized, now not found":                         {"The pull secret holds a password that has expired, so the registry refuses its pulls with 401 Unauthorized.", recs(notFoundRecord)},
		"scheduling: memory, now node affinity":                     {"Deployment indexer requests 786Gi of memory per pod, more than any node of the cluster has left, so its pods stay Pending.", recs(selectorRecord)},
		"scheduling: a volume, now node affinity":                   {"PersistentVolumeClaim thumbnails-data names a StorageClass that does not exist and stays unbound.", recs(selectorRecord)},
		"scheduling: a gpu, now memory":                             {"The pods ask for one nvidia.com/gpu each and the cluster has no GPU node.", recs(memoryRecord)},
		"probe: connection refused, now a timeout":                  {"The readiness probe calls port 8081, but the process listens on 8080, so every probe is answered with connection refused.", recs(timeoutProbe)},
		"probe: a timeout, now connection refused":                  {"The pods answer the readiness probe after the deadline: the endpoint is slow and the probe request timed out.", recs(refusedProbe)},
	} {
		if !KindsDiffer(c.statement, c.rows) {
			t.Errorf("%s: the kinds are not told apart", name)
		}
	}
}

// Nothing is judged, and the answer stands as before: a shared kind, a kind that is unknown on either side, records of no single
// family, a statement that names several kinds of which one is the records'.
// MUTATION: judging on an unknown kind, or on records of several families, fails the rows of it.
func TestWhereTheKindsAreNotBothKnownOrDoNotDifferNothingIsJudged(t *testing.T) {
	for name, c := range map[string]struct {
		statement string
		rows      []Row
	}{
		"pull: both not found":                        {`The tag 6.30.19 was never pushed, so the kubelet gets "not found" on every pull.`, recs(notFoundRecord)},
		"pull: both unauthorized":                     {"The pull secret holds an expired password, so every pull is refused with 401.", recs(unauthRecord)},
		"scheduling: both memory":                     {"The pods request 786Gi of memory per pod.", recs(memoryRecord)},
		"probe: both timeouts":                        {"The readiness endpoint is slow, so the probe request timed out.", recs(timeoutProbe)},
		"the statement names several kinds, one fits": {"A typing error in the host, which does not resolve in DNS, and the tag was never pushed.", recs(notFoundRecord)},
		"the statement has no known kind":             {"Someone changed the object by hand and the new revision does not start.", recs(notFoundRecord)},
		"the records have no known kind":              {"The tag was never pushed to the registry.", recs(`Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image "r/a:1": something odd`)},
		"the records are of no family":                {"The tag was never pushed to the registry.", recs("service cart in namespace mobile: POST /order Error timeout")},
		"the records are of two families":             {"The image tag was never pushed.", recs(notFoundRecord, selectorRecord)},
		"no records":                                  {"The image tag was never pushed.", nil},
	} {
		if KindsDiffer(c.statement, c.rows) {
			t.Errorf("%s: judged different", name)
		}
	}
	// the label is not read: a pod called gpu-worker, short of memory, against a statement about a gpu is a difference of the
	// text (memory vs device), and the name alone never adds the device kind
	if !KindsDiffer("The cluster has no GPU node.", recs("Pod gpu-worker-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/4 nodes are available: 4 Insufficient memory.")) {
		t.Error("a pod called gpu-worker counts as a device failure")
	}
}

// Decide holds a "same" answer for the incident's own workload to the kinds, and leaves the other ways of standing alone.
func TestDecideOverrulesASameAnswerForAnotherKindOfCauseOnlyOnTheOwnWorkload(t *testing.T) {
	inc := incidentAbout(`Deployment partners/planner names the registry host registry-6.30.19.invalid, a typing error: the name does not resolve in DNS.`, "partners/planner")
	d := Decide(Alert{}, inc, recs(notFoundRecord), Answer{Match: "i-1", Reason: "the same image"})
	if d.Match || d.Reason != ReasonKindDiffers || len(d.Extra) != 0 {
		t.Errorf("another kind: %+v", d)
	}
	// the same kind stands
	same := incidentAbout(`Deployment partners/planner was rolled out with a tag that was never pushed: not found.`, "partners/planner")
	if d := Decide(Alert{}, same, recs(notFoundRecord), Answer{Match: "i-1"}); !d.Match || d.Reason != ReasonSameWorkload {
		t.Errorf("the same kind: %+v", d)
	}
	// an incident or records that name no workload are not judged
	bare := incidentAbout(`The name does not resolve in DNS.`)
	if d := Decide(Alert{}, bare, recs(notFoundRecord), Answer{Match: "i-1"}); !d.Match || d.Reason != ReasonNoWorkloads {
		t.Errorf("no workloads: %+v", d)
	}
	// another workload with a shared cause that holds stands, whatever kinds
	shared := incidentAbout(`Deployment partners/planner names the registry host registry-6.30.19.invalid, a typing error. The central image registry certificate of the whole platform expired and every pull fails.`, "partners/planner")
	if d := Decide(Alert{}, shared, recs(unauthRecord), Answer{Match: "i-1", SharedCause: "The central image registry certificate of the whole platform expired"}); !d.Match || d.Reason != ReasonSharedCause {
		t.Errorf("shared cause: %+v", d)
	}
	// no incident named: unchanged
	if d := Decide(Alert{}, inc, recs(notFoundRecord), Answer{}); d.Match || d.Reason != ReasonNoIncident {
		t.Errorf("no incident: %+v", d)
	}
}

// A fault that changes its text ("connection refused", then "deadline exceeded", then "connection refused" again) must not open an
// incident at every change. The model always names the newest incident, the worst case for it: with Decide alone every change
// opens one; with DecideAmong the second text opens one incident more and from then on each text finds its own.
// MUTATION: Decide in place of DecideAmong in the loop fails the count.
func TestAFaultThatChangesItsTextOpensAtMostOneIncidentMore(t *testing.T) {
	const refused = "Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: Get \"http://10.244.9.229:8081/ready\": dial tcp 10.244.9.229:8081: connect: connection refused"
	const timeout = "Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: Get \"http://10.244.9.229:8080/ready\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
	cause := map[string]string{refused: "The readiness probe of notifier is answered with connection refused.", timeout: "The readiness probe of notifier is not answered in time: context deadline exceeded."}
	run := func(among bool) (incidents int, joinedBy map[string]int) {
		var open []map[string]any
		joinedBy = map[string]int{}
		for round := 0; round < 12; round++ {
			text := refused
			if round%2 == 1 {
				text = timeout
			}
			rows := recs(text)
			if len(open) == 0 {
				open = append(open, namedIncident("i-0", cause[text], "reports/notifier"))
				continue
			}
			newest := open[len(open)-1]
			var d Decision
			chosen := newest
			if among {
				d, chosen = DecideAmong(Alert{}, newest, open, rows, Answer{Match: incidentName(newest)})
			} else {
				d = Decide(Alert{}, newest, rows, Answer{Match: incidentName(newest)})
			}
			if d.Match {
				joinedBy[incidentName(chosen)]++
				continue
			}
			open = append(open, namedIncident("i-"+string(rune('0'+len(open))), cause[text], "reports/notifier"))
		}
		return len(open), joinedBy
	}
	if n, _ := run(false); n <= 2 {
		t.Fatalf("without the lookup among the incidents the test shows nothing: %d incidents", n)
	}
	n, joined := run(true)
	eq(t, "incidents", n, 2)
	if joined["i-0"] == 0 || joined["i-1"] == 0 {
		t.Errorf("each text did not find its incident: %v", joined)
	}
}

func namedIncident(name, cause string, workloads ...string) map[string]any {
	inc := incidentAbout(cause, workloads...)
	inc["metadata"].(map[string]any)["name"] = name
	return inc
}

// The lookup stands only for an incident about the same workloads that does not differ in kind; an incident about another
// workload, or one of another kind again, is not chosen, and the firing opens its own.
func TestTheLookupAmongIncidentsNeedsTheSameWorkloadsAndAKindThatFits(t *testing.T) {
	const refused = "Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: dial tcp 10.244.9.229:8081: connect: connection refused"
	picked := namedIncident("i-1", "The probe request hits its deadline: context deadline exceeded.", "reports/notifier")
	otherWorkload := namedIncident("i-2", "The probe is answered with connection refused.", "reports/ledger")
	otherKind := namedIncident("i-3", "The probe is answered with HTTP status code 503.", "reports/notifier")
	noWorkloads := namedIncident("i-4", "The probe is answered with connection refused.")
	d, chosen := DecideAmong(Alert{}, picked, []map[string]any{picked, otherWorkload, otherKind, noWorkloads}, recs(refused), Answer{Match: "i-1"})
	if d.Match || d.Reason != ReasonKindDiffers || incidentName(chosen) != "i-1" {
		t.Errorf("%+v %s", d, incidentName(chosen))
	}
	fits := namedIncident("i-5", "The probe is answered with connection refused.", "reports/notifier")
	d, chosen = DecideAmong(Alert{}, picked, []map[string]any{picked, otherWorkload, otherKind, fits}, recs(refused), Answer{Match: "i-1"})
	if !d.Match || d.Reason != ReasonOtherIncident || incidentName(chosen) != "i-5" {
		t.Errorf("%+v %s", d, incidentName(chosen))
	}
	// an answer that is not overruled for its kind is returned as Decide has it
	d, chosen = DecideAmong(Alert{}, fits, []map[string]any{picked, fits}, recs(refused), Answer{Match: "i-5"})
	if !d.Match || d.Reason != ReasonSameWorkload || incidentName(chosen) != "i-5" {
		t.Errorf("%+v %s", d, incidentName(chosen))
	}
}

// An incident about the same workload whose cause has no known kind (a CPU limit) does not take a pull that fails for a new reason,
// not even when the incident the model named is overruled: the firing opens its own. Only a known kind shared with the records is
// proof.
// MUTATION: choosing the first incident that Decide calls the same workload fails this.
func TestAnIncidentWithoutAKnownKindDoesNotTakeANewFault(t *testing.T) {
	const unauthorized = "Pod web-7d9f8c9b5-x2k4q in namespace shop reports: Failed to pull image: pull access denied, 401 unauthorized"
	named := namedIncident("i-1", "The image tag was never pushed: manifest unknown, not found.", "shop/web")
	cpu := namedIncident("i-2", "The container is throttled: its CPU limit is too low for the load.", "shop/web")
	for _, others := range [][]map[string]any{{named, cpu}, {cpu, named}} {
		d, chosen := DecideAmong(Alert{}, named, others, recs(unauthorized), Answer{Match: "i-1"})
		if d.Match || d.Reason != ReasonKindDiffers || incidentName(chosen) != "i-1" {
			t.Errorf("%+v %s", d, incidentName(chosen))
		}
	}
	// the same with an incident whose cause names a kind of another family
	sched := namedIncident("i-3", "The Pod does not fit: insufficient memory on every node.", "shop/web")
	d, chosen := DecideAmong(Alert{}, named, []map[string]any{named, sched}, recs(unauthorized), Answer{Match: "i-1"})
	if d.Match || incidentName(chosen) != "i-1" {
		t.Errorf("%+v %s", d, incidentName(chosen))
	}
}

// An incident still Analyzing has no analysis, so it is never among the incidents compared (Comparable); the writer gives it the
// firing when the comparison finds none.
func TestAnIncidentStillAnalyzingIsNotComparedWith(t *testing.T) {
	inc := namedIncident("i-9", "", "shop/web")
	inc["status"] = map[string]any{"state": "Analyzing"}
	if Comparable(inc) {
		t.Error("an incident still Analyzing is comparable")
	}
}

// Of two incidents that both fit, the newest takes the firing, whatever the order they are listed in.
// MUTATION: taking the first that fits fails one of the two orders.
func TestOfTwoIncidentsThatFitTheNewestIsChosen(t *testing.T) {
	const refused = "Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: dial tcp 10.244.9.229:8081: connect: connection refused"
	picked := namedIncident("i-1", "The probe request hits its deadline: context deadline exceeded.", "reports/notifier")
	older := namedIncident("i-2", "The probe is answered with connection refused.", "reports/notifier")
	newer := namedIncident("i-3", "The probe is answered with connection refused.", "reports/notifier")
	older["metadata"].(map[string]any)["creationTimestamp"] = "2026-12-24T11:00:00Z"
	newer["metadata"].(map[string]any)["creationTimestamp"] = "2026-12-24T12:00:00Z"
	for _, others := range [][]map[string]any{{picked, older, newer}, {newer, older, picked}} {
		d, chosen := DecideAmong(Alert{}, picked, others, recs(refused), Answer{Match: "i-1"})
		if !d.Match || d.Reason != ReasonOtherIncident || incidentName(chosen) != "i-3" {
			t.Errorf("%+v %s", d, incidentName(chosen))
		}
	}
}
