package incident

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

const sharedCause = "The database password in the shared credentials Secret was rotated and the pods kept the old one."

// seededAbout is an open incident about workloads, with a root cause.
func (c *writerCase) seededAbout(name, cause, workloads string) {
	c.kube.put(ns, name, alertName, seed{state: "Open", rootCause: cause})
	if workloads != "" {
		c.kube.annotate(ns, name, compare.AnnotationWorkloads, workloads)
	}
}

// The incident a firing opens says which workloads its records are about, in the order of the records.
func TestTheOpeningFiringStampsTheWorkloads(t *testing.T) {
	c := newCase(t)
	c.records = []compare.Row{{Record: "service cart in namespace mobile: POST /order Error", Count: 4},
		{Record: "Pod ledger-7d9f8c9b5-x2k4q in namespace shop: BackOff", Count: 2}, {Record: "unlabelled record", Count: 1}}
	c.fire(fireOpt{})
	eq(t, "workloads", annotation(c.opened(), compare.AnnotationWorkloads), "mobile/cart,shop/ledger")
}

func TestNoWorkloadsAreStampedWhenTheRecordsNameNone(t *testing.T) {
	c := newCase(t)
	c.fire(fireOpt{})
	eq(t, "workloads", annotation(c.opened(), compare.AnnotationWorkloads), "")
}

// A model's "same" for an incident about another workload, with no shared cause, is overruled: the firing opens its own
// incident, names the other in related-to, and the log carries the fixed reason.
// MUTATION: dropping the vetting in pick fails every check here.
func TestASameAnswerForAnotherWorkloadOpensAnIncidentOfItsOwn(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-cart", "Release 1.5 never ran its migration, so cart_items_v2 is missing.", "mobile/cart")
	c.records = []compare.Row{{Record: "service cart in namespace shop: GET /items Error", Count: 3}}
	c.match = alertName + "-cart"
	c.fire(fireOpt{})
	eq(t, "covered", c.took(alertName+"-cart"), 0)
	n := c.opened(alertName + "-cart")
	eq(t, "related-to", annotation(n, AnnotationRelatedTo), alertName+"-cart")
	eq(t, "workloads", annotation(n, compare.AnnotationWorkloads), "shop/cart")
	eq(t, "old unchanged", annotation(c.kube.get(ns, alertName+"-cart"), compare.AnnotationWorkloads), "mobile/cart")
	if !c.logged(compare.ReasonWorkloadsDiffer) {
		t.Error("the fixed reason is not logged")
	}
}

// The opposite: the same workload, another pod, is covered, and nothing is added.
func TestASameAnswerForTheSameWorkloadCovers(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-cart", "Release 1.5 never ran its migration, so cart_items_v2 is missing.", "mobile/cart")
	c.records = []compare.Row{{Record: "Pod cart-7d9f8c9b5-x2k4q in namespace mobile: Unhealthy", Count: 3}}
	c.match = alertName + "-cart"
	c.fire(fireOpt{})
	eq(t, "covered", c.took(alertName+"-cart"), 1)
	eq(t, "no second incident", c.kube.count(), 1)
	eq(t, "workloads", annotation(c.kube.get(ns, alertName+"-cart"), compare.AnnotationWorkloads), "mobile/cart")
}

// A shared cause quoted from the root cause lets the incident take another workload's firing, and the workload is added, so
// the next firing of the outage needs no quote.
// MUTATION: not adding the workloads fails the last check.
func TestASharedCauseQuotedFromTheRootCauseCoversAndAddsTheWorkload(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-db", sharedCause, "mobile/cart")
	c.records = []compare.Row{{Record: "service ledger in namespace mobile: POST /pay Error", Count: 3}}
	c.match = alertName + "-db"
	c.shared = "database password in the shared credentials Secret was rotated"
	c.fire(fireOpt{})
	eq(t, "covered", c.took(alertName+"-db"), 1)
	eq(t, "no second incident", c.kube.count(), 1)
	eq(t, "workloads", annotation(c.kube.get(ns, alertName+"-db"), compare.AnnotationWorkloads), "mobile/cart,mobile/ledger")
	// the next firing, with no quote, stands
	c.shared = ""
	c.fire(fireOpt{})
	eq(t, "covered again", c.took(alertName+"-db"), 2)
}

// A quote that is not in the root cause does not stand.
func TestAQuoteThatIsNotInTheRootCauseIsOverruled(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-db", sharedCause, "mobile/cart")
	c.records = []compare.Row{{Record: "service ledger in namespace mobile: POST /pay Error", Count: 3}}
	c.match = alertName + "-db"
	c.shared = "an expired certificate shared by every client"
	c.fire(fireOpt{})
	eq(t, "covered", c.took(alertName+"-db"), 0)
	eq(t, "related-to", annotation(c.opened(alertName+"-db"), AnnotationRelatedTo), alertName+"-db")
}

// An incident an older version opened has no workloads and keeps covering, as before.
func TestAnIncidentWithoutWorkloadsIsNotHeldToThem(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-old", "Release 1.5 never ran its migration.", "")
	c.records = []compare.Row{{Record: "service ledger in namespace mobile: GET /rows Error", Count: 3}}
	c.match = alertName + "-old"
	c.fire(fireOpt{})
	eq(t, "covered", c.took(alertName+"-old"), 1)
	eq(t, "workloads", annotation(c.kube.get(ns, alertName+"-old"), compare.AnnotationWorkloads), "")
}

// The comparison shows the incident's workloads.
func TestThePromptNamesTheIncidentsWorkloads(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-cart", "A cause.", "mobile/cart")
	c.records = []compare.Row{{Record: "service cart in namespace mobile: GET /items Error", Count: 3}}
	c.fire(fireOpt{})
	if len(c.prompts) != 1 || !strings.Contains(c.prompts[0], "Workloads: cart in namespace mobile") {
		t.Errorf("prompts %q", c.prompts)
	}
}

// A tenant's incident is stamped with that namespace's workloads only, never another's name.
func TestATenantsWorkloadsAreOfItsOwnNamespace(t *testing.T) {
	c := newCase(t)
	in := []compare.Workload{{Namespace: "tenant-a", Name: "cart"}, {Namespace: "tenant-b", Name: "cart"}, {Namespace: ns, Name: "x"}}
	eq(t, "tenant", compare.FormatWorkloads(c.w.ownWorkloads("tenant-a", in)), "tenant-a/cart")
	eq(t, "home", compare.FormatWorkloads(c.w.ownWorkloads(ns, in)), "tenant-a/cart,tenant-b/cart,"+ns+"/x")
}

// The model names the newest incident, whose cause is of another kind than the records': the answer is overruled for the kind, and
// another open incident about the same workload shows the records' kind, so the firing belongs to that one and opens nothing.
// MUTATION: Decide in place of DecideAmong in vetted opens a third incident and fails the counts.
func TestAFaultThatChangedItsTextIsCoveredByTheIncidentOfThatText(t *testing.T) {
	c := newCase(t)
	c.seededAbout(alertName+"-refused", "The readiness probe of notifier is answered with connection refused.", "reports/notifier")
	c.seededAbout(alertName+"-deadline", "The readiness probe of notifier is not answered in time: context deadline exceeded.", "reports/notifier")
	c.records = []compare.Row{{Record: "Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: dial tcp 10.244.9.229:8081: connect: connection refused", Count: 3}}
	c.match = alertName + "-deadline"
	c.fire(fireOpt{})
	eq(t, "covered by the incident of that text", c.took(alertName+"-refused"), 1)
	eq(t, "not by the one the model named", c.took(alertName+"-deadline"), 0)
	eq(t, "no third incident", c.kube.count(), 2)
	if !c.logged(compare.ReasonOtherIncident) {
		t.Error("the fixed reason is not logged")
	}
	// with no incident of the records' kind the firing opens its own, and names the one the model named
	c = newCase(t)
	c.seededAbout(alertName+"-deadline", "The readiness probe of notifier is not answered in time: context deadline exceeded.", "reports/notifier")
	c.records = []compare.Row{{Record: "Pod notifier-klm8bhhcck-kvc85 in namespace reports: Unhealthy Readiness probe failed: dial tcp 10.244.9.229:8081: connect: connection refused", Count: 3}}
	c.match = alertName + "-deadline"
	c.fire(fireOpt{})
	eq(t, "covered", c.took(alertName+"-deadline"), 0)
	eq(t, "related-to", annotation(c.opened(alertName+"-deadline"), AnnotationRelatedTo), alertName+"-deadline")
	if !c.logged(compare.ReasonKindDiffers) {
		t.Error("the fixed reason is not logged")
	}
}
