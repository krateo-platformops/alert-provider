package alert

import (
	"context"
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// An Alert whose query keeps failing is reported on its own: an incident in its namespace, once the query has been failing for
// EvaluatingOptions.AlertAfter. The platform incident (evaluating.go) answers for an outage of most Alerts, so while it is open
// no Alert is reported on its own and the wait of each starts again when it is over. While its majority is only counting towards
// it none is reported either, but the waits go on: when the majority ends before the incident opened, nobody was told, and an Alert
// that has waited long enough is reported at its next pass.
//
// At most MaxOwnIncidents Alerts of a namespace have an incident of their own. When more of them fail at the same time (a
// column that is gone breaks every Alert that reads it), one incident stands for all those that have none.
//
// What starts a wait again: a pass that finds the Alert evaluated, a push of a changed spec (the failure was the old query's), a
// declared maintenance window, a pause, and the closing of its incident by somebody else. The start is on the Alert
// (setEvaluating), so a restart of the provider does not lose it.

// MaxOwnIncidents is how many failing Alerts of one namespace are reported each on its own.
const MaxOwnIncidents = 3

// reading is what a pass found out about the evaluation of one Alert; the zero value is a pass that learnt nothing.
type reading struct {
	// kind is the type of the newest query failure, last its time, since the time the Alert has been failing; kind is empty when
	// there is none.
	kind        string
	last, since time.Time
	// evaluated: HyperDX reports its failures and has none of a query.
	evaluated bool
	// excused: the Alert is paused or a declared maintenance window explains it. covered: the platform incident is open and answers
	// for it; pending: it may be about to (evaluating.covers).
	excused, covered, pending bool
}

// noteOwn hands what the pass found to the incident of this Alert alone.
func (e *external) noteOwn(ctx context.Context, a *v1alpha1.Alert, r reading) {
	r.excused = a.Paused() || a.SuppressedBy(e.maint.at, e.maint.windows) != nil
	r.covered, r.pending = e.eval.covers()
	e.own.note(ctx, a, r, e.maint.at)
}

// failingAlert is what is remembered of one Alert.
type failingAlert struct {
	name, namespace, severity, kind string
	failing, excused, paused        bool
	// since is where the wait counts from, last the newest failure, at the last pass.
	since, last, at time.Time
	good            goodPasses
}

// goodPasses counts passes, at least a gap apart, that found everything evaluated.
type goodPasses struct {
	n    int
	last time.Time
}

// enough counts a pass at the instant at and says whether it is the second.
func (g *goodPasses) enough(at time.Time, gap time.Duration) bool {
	if g.last.IsZero() || at.Sub(g.last) >= gap {
		g.n++
		g.last = at
	}
	return g.n >= 2
}

// subject is what an incident stands for: an Alert, or with an empty alert the several of a namespace.
type subject struct{ namespace, alert string }

// unevaluated decides when these incidents open and close. Apart from the start of a failure its state is in memory; open
// incidents are found by their label.
type unevaluated struct {
	after         time.Duration
	interval, ttl time.Duration
	// settle is how long after its start this process opens none and closes none for several: until then it has not seen every
	// Alert, so it knows neither a majority nor how many fail.
	settle time.Duration
	out    *incident.NotEvaluated
	log    logging.Logger

	// mu is held over the calls to the API server as well: the Alerts reconcile one at a time.
	mu      sync.Mutex
	start   time.Time
	seen    map[types.UID]*failingAlert
	listed  bool // the incidents a previous process left are known
	open    map[subject]incident.OpenNotEvaluated
	looked  map[string]time.Time   // when the open incidents of a namespace were last read
	several map[string]*goodPasses // per namespace, for the incident that stands for several
	lastErr string
}

func newUnevaluated(opt EvaluatingOptions, interval time.Duration, log logging.Logger) *unevaluated {
	if opt.AlertAfter <= 0 || opt.Alerts == nil {
		return nil
	}
	return &unevaluated{after: max(opt.AlertAfter, MinEvaluatingWindow), interval: interval, settle: max(2*interval, MinEvaluatingWindow),
		// An Alert is remembered through the longest hold of HyperDX's rate limit, in which no pass reads it.
		ttl: 3*interval + MinEvaluatingWindow + MaxThrottle,
		out: opt.Alerts, log: log, seen: map[types.UID]*failingAlert{}, open: map[subject]incident.OpenNotEvaluated{},
		looked: map[string]time.Time{}, several: map[string]*goodPasses{}}
}

// forget drops an Alert that was deleted. Its incident stays known: incident-provider closes it when the Alert is gone, and an
// Alert made again under the same name meanwhile closes it once it is evaluated.
func (t *unevaluated) forget(uid types.UID) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.seen, uid)
	t.mu.Unlock()
}

// note records what a pass at the instant at found for a, and opens or closes the incident that stands for it.
func (t *unevaluated) note(ctx context.Context, a *v1alpha1.Alert, r reading, at time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.start.IsZero() {
		t.start = at
	}
	f := t.record(a, r, at)
	if r.kind == "" && !r.evaluated {
		return
	}
	if err := t.find(ctx); err != nil {
		t.say("cannot look for the incidents of Alerts that are not evaluated", err)
		return
	}
	if r.evaluated {
		t.evaluated(ctx, f, at)
		return
	}
	t.failed(ctx, f, r, at)
}

// record keeps what the pass found, and moves the start of the wait.
func (t *unevaluated) record(a *v1alpha1.Alert, r reading, at time.Time) *failingAlert {
	for uid, s := range t.seen {
		if at.Sub(s.at) > t.ttl {
			delete(t.seen, uid)
		}
	}
	f := t.seen[a.UID]
	if f == nil {
		f = &failingAlert{}
		t.seen[a.UID] = f
	}
	f.name, f.namespace, f.severity, f.excused, f.paused, f.at = a.Name, a.Namespace, a.Spec.Severity, r.excused, a.Paused(), at
	switch {
	case r.kind != "":
		if !f.failing {
			f.since = r.since
		}
		if p := a.Status.LastPushedAt; p != nil && p.After(f.since) {
			f.since = p.Time // what failed before the push was the old query
		}
		f.failing, f.kind, f.last, f.good = true, r.kind, r.last, goodPasses{}
	case r.evaluated:
		f.failing = false
	}
	if r.excused || r.covered {
		f.since = at
	}
	return f
}

// find reads, once per process, the incidents a previous one left open. A failed read is tried again on the next pass.
func (t *unevaluated) find(ctx context.Context) error {
	if t.listed {
		return nil
	}
	open, err := t.out.List(ctx, "")
	if err != nil {
		return err
	}
	for _, o := range open {
		t.open[subject{o.Namespace, o.Alert}] = o
	}
	t.listed = true
	return nil
}

// failed acts on an Alert whose query is failing.
func (t *unevaluated) failed(ctx context.Context, f *failingAlert, r reading, at time.Time) {
	if err := t.look(ctx, f.namespace, at); err != nil {
		t.say("cannot look for the incidents of Alerts that are not evaluated", err)
		return
	}
	if _, own := t.open[subject{f.namespace, f.name}]; own {
		return
	}
	if !f.paused {
		delete(t.several, f.namespace) // the incident for several stands for this one
	}
	if _, ok := t.open[subject{namespace: f.namespace}]; ok {
		return
	}
	// A failure newer than the start: one failed query, of an Alert that is evaluated once an hour say, is not one that keeps
	// failing.
	if r.excused || r.covered || r.pending || at.Sub(t.start) < t.settle || at.Sub(f.since) < t.after || !f.last.After(f.since) {
		return
	}
	u := incident.Unevaluated{Namespace: f.namespace, Alert: f.name, Severity: f.severity, Kinds: []string{f.kind}, For: t.after}
	if all, without := t.failing(f.namespace); all > MaxOwnIncidents {
		u.Severity, u.Kinds = "", nil
		for _, o := range without {
			u.Several = append(u.Several, o.name)
			u.Severity = higher(u.Severity, o.severity)
			if !slices.Contains(u.Kinds, o.kind) {
				u.Kinds = append(u.Kinds, o.kind)
			}
		}
		slices.Sort(u.Several)
		slices.Sort(u.Kinds)
	}
	o, err := t.out.Open(ctx, u)
	if err != nil {
		t.say("cannot open the incident of an Alert that is not evaluated", err)
		return
	}
	t.open[subject{o.Namespace, o.Alert}], t.looked[o.Namespace] = o, at
}

// failing counts the Alerts of a namespace whose query is failing with no excuse, and returns those without an incident of
// their own.
func (t *unevaluated) failing(namespace string) (all int, without []*failingAlert) {
	for _, s := range t.seen {
		if s.namespace != namespace || !s.failing || s.excused {
			continue
		}
		all++
		if _, own := t.open[subject{namespace, s.name}]; !own {
			without = append(without, s)
		}
	}
	return all, without
}

// severities from the lowest; an Alert without one is under them all.
var severities = []string{"Low", "Medium", "High", "Critical"}

func higher(a, b string) string {
	if slices.Index(severities, b) > slices.Index(severities, a) {
		return b
	}
	return a
}

// look reads the open incidents of a namespace again, at most once an interval and only while one is thought open. One that is
// over was closed by somebody else while the query goes on failing: the wait of the Alerts it stood for starts again, and the
// incident opens again at its end.
func (t *unevaluated) look(ctx context.Context, namespace string, at time.Time) error {
	known := false
	for s := range t.open {
		known = known || s.namespace == namespace
	}
	if !known || at.Sub(t.looked[namespace]) < t.interval {
		return nil
	}
	open, err := t.out.List(ctx, namespace)
	if err != nil {
		return err
	}
	t.looked[namespace] = at
	now := map[subject]incident.OpenNotEvaluated{}
	for _, o := range open {
		now[subject{o.Namespace, o.Alert}] = o
	}
	for s := range t.open {
		if _, still := now[s]; s.namespace != namespace || still {
			continue
		}
		for _, f := range t.seen {
			_, own := t.open[subject{f.namespace, f.name}]
			if f.namespace == namespace && (f.name == s.alert || (s.alert == "" && !own)) {
				f.since = at
			}
		}
		delete(t.open, s)
	}
	for s, o := range now {
		t.open[s] = o
	}
	return nil
}

// evaluated acts on an Alert whose query works: its own incident closes on the second such pass, as the platform incident
// does, and the one for several on the second pass that finds none of those it stands for failing. A paused Alert does not keep
// it open.
func (t *unevaluated) evaluated(ctx context.Context, f *failingAlert, at time.Time) {
	gap := t.interval / 2
	if s := (subject{f.namespace, f.name}); t.isOpen(s) && f.good.enough(at, gap) {
		t.close(ctx, s)
	}
	s := subject{namespace: f.namespace}
	if !t.isOpen(s) || at.Sub(t.start) < t.settle {
		return
	}
	for _, o := range t.seen {
		if o.namespace == f.namespace && o.failing && !o.paused && !t.isOpen(subject{o.namespace, o.name}) {
			return
		}
	}
	if t.several[f.namespace] == nil {
		t.several[f.namespace] = &goodPasses{}
	}
	if t.several[f.namespace].enough(at, gap) && t.close(ctx, s) {
		delete(t.several, f.namespace)
	}
}

func (t *unevaluated) isOpen(s subject) bool {
	_, ok := t.open[s]
	return ok
}

// close closes the incident of s; a failed write is tried again on the next pass.
func (t *unevaluated) close(ctx context.Context, s subject) bool {
	if err := t.out.Close(ctx, t.open[s]); err != nil {
		t.say("cannot close the incident of an Alert that is not evaluated", err)
		return false
	}
	delete(t.open, s)
	return true
}

// say logs a failure when its text changes, not on every Alert's every pass.
func (t *unevaluated) say(what string, err error) {
	if line := incident.Because(what, err); line != t.lastErr {
		t.lastErr = line
		t.log.Info("[reconciler] " + line)
	}
}
