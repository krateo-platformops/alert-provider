package incident

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// An incident with no analysis closes by itself once its alert has been back to normal for
// Config.RecoveredAfter: where no analysis agent runs, nothing but a person closes an incident, and
// every one of them would stay Open for good. It is the same close a failed analysis gets, one patch
// with spec.closed and AnnotationClosedReason, now ClosedAlertRecovered; incident-provider turns it
// into Closed and records resolution.by alert-recovered. The incident stays in the history.
const (
	ClosedAlertRecovered = "alert-recovered"
	// AnnotationRecoveredSince, on an incident closed as recovered, is when its alert has been OK
	// since (RFC 3339).
	AnnotationRecoveredSince = "observability.krateo.io/recovered-since"
)

// Recovered is what the pass over an Alert that is back to normal hands to the writer.
type Recovered struct {
	// Namespace and Name are the Alert's.
	Namespace, Name string
	// Since is when the Alert turned OK (status.stateSince), and At the instant the pass judged.
	Since, At time.Time
	// Severity is the Alert's spec.severity now.
	Severity string
	// Evidence is asked once there is an incident that could close, and answers nil only when data
	// arrived in every piece of the recovery time: an OK that nobody measured (a collector that
	// stopped reads as an empty window, which an `above` rule takes for 0) is not a recovery. The
	// error says what was missing, or that the question failed or timed out. Nil, or an error,
	// leaves every incident open.
	Evidence func(ctx context.Context) error
	// Because is the sentence written beside the close: when the Alert read OK and what held data,
	// in times and counts only. Empty writes none.
	Because string
	// Series is set for an Alert whose incidents are per series (a metric Alert that opens
	// incidents and carries the marker): the incidents of a group may then close too, on the
	// proof below. Nil keeps them for a person, as before.
	Series *Series
	// NoOpen is called when the list of the Alert's incidents found none open: the Alert's record
	// of its series can be dropped.
	NoOpen func()
}

// Series is what the pass over a metric Alert says of the record of its series (status.alertedSeries):
// Evidence has checked each series in it.
type Series struct {
	// TrackedSince is when the record began (status.seriesTrackedSince). An incident opened before it
	// has no record of the series that breached: a person closes it.
	TrackedSince time.Time
	// Unproven, when not empty, says why the record cannot vouch for the Alert (the CRD keeps none, or
	// more series breached than it holds): nothing is closed, and the log says why once per incident.
	Unproven string
	// Recorded are the groups of the record, as GroupKey hashes (GroupAll for an Alert that is not
	// grouped), as the incidents' label carries them. An incident whose group is not in it was
	// opened for a series the record never saw (the status write failed, a restart came between,
	// the list was dropped as a firing came in): nothing vouches for that series.
	Recorded map[string]bool
}

// AnnotationClosedBecause, on an incident this provider closed as recovered, says why it did: when
// its alert read OK and what held data (see Recovered.Because). Times and counts only.
const AnnotationClosedBecause = "observability.krateo.io/closed-because"

func labelsOf(obj map[string]any) map[string]any {
	l, _ := metadata(obj)["labels"].(map[string]any)
	return l
}

// blocks says why an incident of a group may not be closed on this Alert's record, "" when it may.
func (s *Series) blocks(incident map[string]any) string {
	if s.Unproven != "" {
		return s.Unproven
	}
	if created, ok := timestamp(metadata(incident)["creationTimestamp"]); !ok || created.Before(s.TrackedSince) {
		return "the incident was opened before the series of its alert were recorded"
	}
	if g, _ := labelsOf(incident)[LabelGroup].(string); !s.Recorded[g] {
		return "its series is not in the alert's record"
	}
	return ""
}

// ResolutionReader reads the values the Incident CRD admits for status.resolution.by, nil when the
// CRD declares no enum. An error means the CRD could not be read.
type ResolutionReader interface {
	ResolutionBy(ctx context.Context) ([]string, error)
}

// WithResolutionReader has w check, before it closes an incident as recovered, that the Incident
// CRD this cluster serves knows the resolution ClosedAlertRecovered. Without it nothing is closed
// as recovered.
func (w *Writer) WithResolutionReader(r ResolutionReader) *Writer {
	w.resolution = r
	return w
}

// recoveredCRDTTL is how long a reading of the Incident CRD holds: a CRD upgrade is picked up
// within it, and a CRD that could not be read is asked again after it.
const recoveredCRDTTL = 10 * time.Minute

// recoveredRecheck is how soon an alert whose last list left only incidents that may not be closed
// (a Critical one, one a person touched, one still analysing) is listed again, unless a firing
// writes to it first. Without it such an incident would cost a live list every pass for good.
const recoveredRecheck = 10 * time.Minute

// quietMark says an alert need not be listed: the firing count it was found at, and until when
// (forever: until a firing writes to it).
type quietMark struct {
	gen     uint64
	until   time.Time
	forever bool
}

// knowsRecovered says the Incident CRD admits resolution.by alert-recovered. It is judged once per
// recoveredCRDTTL and logged when the answer changes, so a CRD that does not know the value is said
// once and not at every pass. An unreadable CRD, a CRD with no enum and one whose enum lacks the
// value all answer no: with no enum there is no way to tell that incident-provider records the value,
// and closing for nothing would label a recovery as the user's close.
func (w *Writer) knowsRecovered(ctx context.Context) bool {
	if w.resolution == nil {
		return false
	}
	w.mu.Lock()
	if !w.crdAt.IsZero() && w.now().Sub(w.crdAt) < recoveredCRDTTL {
		known := w.crdKnows
		w.mu.Unlock()
		return known
	}
	w.mu.Unlock()
	// The read is not made under the lock: a firing waits on it.
	values, err := w.resolution.ResolutionBy(ctx)
	known, note := false, ""
	switch {
	case err != nil:
		note = fmt.Sprintf("the Incident CRD could not be read (%s)", pyfmt.Cut(err.Error(), 200))
	case len(values) == 0:
		note = "the Incident CRD declares no enum for status.resolution.by"
	case !slices.Contains(values, ClosedAlertRecovered):
		note = "the Incident CRD's status.resolution.by does not admit " + ClosedAlertRecovered + " (" + strings.Join(values, ", ") + ")"
	default:
		known = true
	}
	w.mu.Lock()
	w.crdAt, w.crdKnows = w.now(), known
	changed := note != w.crdNote
	w.crdNote = note
	w.mu.Unlock()
	if changed {
		if known {
			w.log.Info("[incident] the Incident CRD admits resolution.by " + ClosedAlertRecovered + ": incidents without an analysis close when their alert recovers")
		} else {
			w.log.Info("[incident] incidents of recovered alerts are NOT closed: " + note + "; update the Incident CRD (incident-provider)")
		}
	}
	return known
}

// severityRank orders the severities of an Alert, highest first. Anything else, and none, is not in
// it and counts as the highest: an unknown severity is never closed on its own.
var severityRank = map[string]int{"Critical": 3, "High": 2, "Medium": 1, "Low": 0}

// recoverable says an incident of a recovered alert may close: BOTH its status.severity and its
// severity label are there and are High, Medium or Low (one missing, or another value, Critical
// included, is not closable: the incident-provider closes on what the two say), and the Alert's own
// severity, when it has one, is known too and counts for the highest: nothing Critical anywhere.
func recoverable(incident map[string]any, alertSeverity string, groupsToo bool) bool {
	labels, _ := metadata(incident)["labels"].(map[string]any)
	// An incident of one group of an aggregated alert is not closed here unless its alert records
	// its series (groupsToo, see Series): the alert is OK when no group breaches, and that includes
	// a group that is gone (a claim deleted), which is not a recovery. Without the record a person
	// closes it.
	if _, grouped := labels[LabelGroup]; grouped && !groupsToo {
		return false
	}
	top := -1
	for _, s := range []string{str(status(incident), "severity"), str(labels, LabelSeverity)} {
		r, known := severityRank[s]
		if s == "" || !known || r >= severityRank["Critical"] {
			return false
		}
		top = max(top, r)
	}
	if alertSeverity != "" {
		r, known := severityRank[alertSeverity]
		if !known {
			return false
		}
		top = max(top, r)
	}
	return top < severityRank["Critical"]
}

// leftoverReason is the closed-reason of an OPEN incident that carries one this provider writes
// itself: a leftover (an incident cannot be reopened, so one that carries it was closed once by
// this provider, or the annotation was written by hand). While it stays, incident-provider refuses
// every close, a person's too. Any other value is left alone.
func leftoverReason(obj map[string]any) string {
	switch r := str(annotations(obj), AnnotationClosedReason); r {
	case ClosedAlertRecovered, ClosedAnalysisFailed:
		return r
	}
	return ""
}

// noAnalysis says the incident is Open with no analysis and nothing to run: no scripts of either
// shape, no root cause, and the writer's own account that no agent analysed it. A person's
// incident, one closed in spec, and one a failed analysis left (it has status.error and is closed or
// superseded by the failed-analysis rules) are not.
func noAnalysis(obj map[string]any) bool {
	s, _ := state(obj)
	st := status(obj)
	cond, unavailable := condition(st, ConditionAnalysisUnavailable)
	return s == "Open" && !closedInSpec(obj) && !humanIncident(obj) && unavailable && cond["status"] == "True" &&
		st["howToFix"] == nil && st["confinedHowToFix"] == nil && spec(obj)["confinedHowToFix"] == nil &&
		!pyfmt.Truthy(st["rootCause"])
}

// touched says a person acted on the incident: they asked for a reanalysis (open, or answered) or
// applied a fix. Such an incident is theirs to move on.
func touched(obj map[string]any) bool {
	sp := spec(obj)
	return pyfmt.Truthy(sp["applied"]) || sp["reanalysis"] != nil || status(obj)["reanalysis"] != nil
}

// firstClose is the first incident closed as recovered: where it is and when it was closed.
type firstClose struct {
	ns, name string
	at       time.Time
	// unclear says the patch ended without an answer (a time-out, a lost connection): the incident
	// may or may not be closed, and the read-back decides which.
	unclear bool
	// notedAt is when the log last told that the resolution is late (zero: not yet). The line is
	// repeated once a day while the state lasts, because logs are kept for 7 days and the
	// standstill shows nowhere else.
	notedAt time.Time
	// checkedAt is when a remembered close was last read back (see checkRecent).
	checkedAt time.Time
}

// ResolutionWrongText is the log line, fixed and the same in docs/overview.md, that says an incident
// closed as recovered did not come back with resolution.by alert-recovered, after which this process
// closes no more. It is written at the error level, with the incident and the value as fields, at
// the pass that reads the wrong value, not at some later one.
const ResolutionWrongText = "[incident] ERROR incidents are no longer closed as recovered: an incident closed as recovered carries a resolution.by other than " + ClosedAlertRecovered + ", so incident-provider does not record the reason (set closedReason.writers there, then restart alert-provider)"

// recentLimit is how many closes the process remembers to read back (the oldest drops out), and
// recentKeep how long one is remembered when its resolution never shows. An entry younger than
// recentEvery is read in every pass, an older one at most that often.
const (
	recentLimit = 32
	recentKeep  = 24 * time.Hour
	recentEvery = time.Minute
)

// gateRecheck is how soon an alert whose incidents could close, but whose pass was held back by the
// first place of the process, is listed again: the next pass, not recoveredRecheck later.
const gateRecheck = 20 * time.Second

// resolutionNoteAfter is how long the first close may show no resolution before the log says so, once.
// An EMPTY resolution.by is never a reason to switch closing off: incident-provider may hold an
// annotated close for minutes (its policy not there yet, or its controller started without
// writers), so the read-back keeps waiting, closes nothing more meanwhile, and only another VALUE
// of resolution.by switches closing off.
const resolutionNoteAfter = 10 * time.Minute

// noteEvery is how often the "still no resolution" line is repeated while the state lasts.
const noteEvery = 24 * time.Hour

// unclearWait is how long an incident left open after an unclear answer may still be one whose
// close lands: the API server's own limit for a request is 60 seconds. Closed counts at once; open
// counts as "never landed" only this long after the close was sent.
const unclearWait = 2 * time.Minute

// refusedFor is how long a final refusal (403, 422) holds besides a change of the incident: the
// reason can be a setting that an administrator corrects.
const refusedFor = 24 * time.Hour

// mayCloseMore says whether this pass may close, and whether it is the FIRST close of the process,
// which is closed alone and read back before any other. The first place is RESERVED here, under the
// lock and before the patch, so that several alerts that recover at once cannot each be told "yes":
// whoever finds it taken, or its incident not read back yet, closes nothing in this pass. A
// reservation is given back with releaseFirst when the pass does not close after all (no evidence, a
// firing meanwhile, a refused patch).
//
// Once an incident has been closed first, its status.resolution.by is read: alert-recovered
// verifies the process for good (and then every pass may close); no resolution yet waits, with one
// log line after resolutionNoteAfter and never a switch-off; another VALUE switches closing off
// with an error in the log; an incident that no longer exists (a person deleted it, or a clean-up
// did) decides nothing: the next close is the first again and is checked. After an unclear answer to
// the close, closed counts at once and open counts as "never landed" only unclearWait after the
// close was sent. Any other read error waits, and is logged once. The check is per process: a
// restart asks again, unless an incident closed earlier already shows the history (see useHistory).
//
// Every ending (verified, off, the place freed) acts under the lock and only while
// w.firstClose is still prior: two passes that read the same incident cannot undo each other.
func (w *Writer) mayCloseMore(ctx context.Context) (ok, first bool) {
	w.mu.Lock()
	off, verified, pending, prior := w.closeOff, w.closeVerified, w.firstPending, w.firstClose
	unclear := prior != nil && prior.unclear // copied here: another pass sets it under the lock
	w.mu.Unlock()
	switch {
	case off || pending:
		return false, false
	case verified:
		return true, false
	case prior == nil:
		return w.reserveFirst(), true
	}
	obj, err := w.kube.Get(ctx, prior.ns, prior.name)
	switch {
	case err != nil && code(err) == 404:
		if w.freeFirst(prior) {
			w.log.Info(fmt.Sprintf("[incident] %s/%s: the first incident closed as recovered is gone before it was read back; the next close is the first one again and is checked", prior.ns, prior.name))
		}
		return w.reserveFirst(), true
	case err != nil:
		note := pyfmt.Cut(err.Error(), 200)
		w.mu.Lock()
		said := w.readBackNote == note
		w.readBackNote = note
		w.mu.Unlock()
		if !said {
			w.log.Info(fmt.Sprintf("[incident] %s/%s: the first incident closed as recovered could not be read back (%s); no more are closed until it is", prior.ns, prior.name, note))
		}
		return false, false
	}
	w.mu.Lock()
	w.readBackNote = ""
	w.mu.Unlock()
	if unclear {
		if !closedInSpec(obj) {
			if w.now().Sub(prior.at) < unclearWait {
				return false, false // it may still land
			}
			// It never landed: nothing is decided, and the next close is the first again.
			if w.freeFirst(prior) {
				w.log.Info(fmt.Sprintf("[incident] %s/%s: the first close ended without an answer and the incident is still open after %s; the next close is the first again and is checked", prior.ns, prior.name, unclearWait))
			}
			return w.reserveFirst(), true
		}
		w.mu.Lock()
		if w.firstClose == prior {
			prior.unclear = false
		}
		w.mu.Unlock()
	}
	res, _ := status(obj)["resolution"].(map[string]any)
	by := str(res, "by")
	switch {
	case by == ClosedAlertRecovered:
		w.mu.Lock()
		verifiedNow := false
		if w.firstClose == prior {
			w.closeVerified, w.firstClose = true, nil
			verifiedNow = true
		}
		ok := w.closeVerified && !w.closeOff
		w.mu.Unlock()
		if verifiedNow {
			w.log.Info("[incident] the first incident closed as recovered carries resolution.by " + ClosedAlertRecovered + ": incidents without an analysis close when their alert recovers")
		}
		return ok, false
	case by == "":
		// No resolution yet: wait, also when the incident already shows state Closed. Freeing the
		// place then would allow one unchecked close after another.
		w.mu.Lock()
		say := w.firstClose == prior && w.now().Sub(prior.at) >= resolutionNoteAfter && (prior.notedAt.IsZero() || w.now().Sub(prior.notedAt) >= noteEvery)
		if say {
			prior.notedAt = w.now()
		}
		w.mu.Unlock()
		if say {
			w.log.Info(fmt.Sprintf("[incident] %s/%s: the first incident closed as recovered still has no resolution.by after %s; incident-provider may hold the close (its policy not there yet, or its controller started without writers); no more are closed until it shows one", prior.ns, prior.name, resolutionNoteAfter))
		}
		return false, false
	}
	w.mu.Lock()
	switchOff := w.firstClose == prior && !w.closeVerified
	if switchOff {
		w.closeOff = true
	}
	w.mu.Unlock()
	if switchOff {
		w.wrongHistory(prior.ns, prior.name, by)
	}
	return false, false
}

// wrongHistory logs, at the error level, that an incident closed as recovered carries another
// resolution.by; the caller has switched closing off.
func (w *Writer) wrongHistory(ns, name, by string) {
	w.log.Error(errors.New("resolution.by is not "+ClosedAlertRecovered), ResolutionWrongText,
		"incident", ns+"/"+name, "resolutionBy", pyfmt.Cut(by, 40))
}

// trackClose remembers a close that is not the first of the process, to be read back (see
// checkRecent): the history of one right incident lets several alerts close in parallel, but it
// does not stop anybody looking at what the later ones recorded.
func (w *Writer) trackClose(ns, name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closeOff {
		return
	}
	w.recent = append(w.recent, &firstClose{ns: ns, name: name, at: w.now()})
	if len(w.recent) > recentLimit {
		w.recent = slices.Clone(w.recent[len(w.recent)-recentLimit:])
	}
}

// dropRecent forgets one remembered close.
func (w *Writer) dropRecent(e *firstClose) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.recent = slices.DeleteFunc(w.recent, func(x *firstClose) bool { return x == e })
}

// checkRecent reads back the remembered closes: with alert-recovered one is forgotten, an incident
// that is gone is forgotten (it decides nothing), an empty resolution waits (and is said once after
// resolutionNoteAfter), and another VALUE switches closing off at once, for every alert, with the
// error line. It does not depend on any alert's quiet mark, so the line comes with the first pass
// after the resolution is written, not ten minutes later.
//
// With wait false (the start of a pass) a pass finding another reader at work goes on at once, so a
// slow API server does not hold every alert behind one reader; after an own close (wait true) it
// waits its turn.
func (w *Writer) checkRecent(ctx context.Context, wait bool) {
	if wait {
		w.checkMu.Lock()
	} else if !w.checkMu.TryLock() {
		return
	}
	defer w.checkMu.Unlock()
	w.mu.Lock()
	if w.closeOff || len(w.recent) == 0 {
		w.mu.Unlock()
		return
	}
	list := slices.Clone(w.recent)
	w.mu.Unlock()
	for _, e := range list {
		now := w.now()
		w.mu.Lock()
		age, last := now.Sub(e.at), e.checkedAt
		w.mu.Unlock()
		if age >= recentKeep {
			w.dropRecent(e)
			continue
		}
		if age >= recentEvery && !last.IsZero() && now.Sub(last) < recentEvery {
			continue
		}
		obj, err := w.kube.Get(ctx, e.ns, e.name)
		w.mu.Lock()
		e.checkedAt = now
		w.mu.Unlock()
		if err != nil {
			if code(err) == 404 {
				w.dropRecent(e)
			}
			continue // another read error waits: the next pass reads again
		}
		res, _ := status(obj)["resolution"].(map[string]any)
		switch by := str(res, "by"); by {
		case ClosedAlertRecovered:
			w.dropRecent(e)
		case "":
			w.mu.Lock()
			say := age >= resolutionNoteAfter && e.notedAt.IsZero()
			if say {
				e.notedAt = now
			}
			w.mu.Unlock()
			if say {
				w.log.Info(fmt.Sprintf("[incident] %s/%s: an incident closed as recovered still has no resolution.by after %s; incident-provider may hold the close", e.ns, e.name, resolutionNoteAfter))
			}
		default:
			w.mu.Lock()
			off := !w.closeOff
			w.closeOff = true
			w.mu.Unlock()
			w.dropRecent(e)
			if off {
				w.wrongHistory(e.ns, e.name, by)
			}
			return
		}
	}
}

// readBackFirst reads the first close of the process back in every pass, quiet alert or not, so a
// wrong value is seen in the pass after it is written. It takes no place: one that mayCloseMore
// reserves on the way (the first incident gone) is given back.
func (w *Writer) readBackFirst(ctx context.Context) {
	w.mu.Lock()
	has := w.firstClose != nil && !w.closeOff && !w.closeVerified && !w.firstPending
	w.mu.Unlock()
	if !has {
		return
	}
	if ok, first := w.mayCloseMore(ctx); ok && first {
		w.releaseFirst()
	}
}

// freeFirst gives the first close's place up, but only while w.firstClose is still prior and nothing
// has decided meanwhile; it reports whether it did.
func (w *Writer) freeFirst(prior *firstClose) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.firstClose != prior || w.closeVerified || w.closeOff {
		return false
	}
	w.firstClose = nil
	w.readBackNote = ""
	return true
}

// reserveFirst takes the first place of the process under the lock: true for one caller at a time,
// and only while nothing else holds it, has been closed first, or switched closing off.
func (w *Writer) reserveFirst() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closeOff || w.closeVerified || w.firstPending || w.firstClose != nil {
		return false
	}
	w.firstPending = true
	return true
}

// releaseFirst gives the first place back: this pass did not close after all.
func (w *Writer) releaseFirst() {
	w.mu.Lock()
	w.firstPending = false
	w.mu.Unlock()
}

// useHistory lets the history of the latest incident of this alert that the provider closed as
// recovered, already in the list, stand for the first check, but only a RIGHT one: with
// resolution.by alert-recovered the process is verified at once, so after a restart nothing waits
// for a new first close. A wrong history (user, from before closedReason.writers was set) or none
// decides nothing: whoever corrects the setting restarts the provider, and the incident closed
// under the old one would otherwise lock closing off for good. The first close of the process is
// then checked as usual, which costs at most one wrong history per restart.
func (w *Writer) useHistory(items []map[string]any) {
	w.mu.Lock()
	decided := w.closeOff || w.closeVerified || w.firstClose != nil || w.firstPending
	w.mu.Unlock()
	if decided {
		return
	}
	var latest, adopt map[string]any
	var latestAt time.Time
	for _, i := range items {
		ann, _ := metadata(i)["annotations"].(map[string]any)
		res, _ := status(i)["resolution"].(map[string]any)
		if str(ann, AnnotationClosedReason) != ClosedAlertRecovered {
			continue
		}
		if str(res, "by") == "" {
			// Closed by this provider and not yet read back: a restart between the write and the
			// read-back. It is adopted as the first close below, unless a right history shows. Only
			// while its state is not Closed yet: incident-provider writes the state Closed and the
			// resolution in the same status write, so a Closed incident without a resolution never
			// gets one, and adopting it would wait for ever.
			if st, _ := state(i); closedInSpec(i) && st != "Closed" && adopt == nil {
				adopt = i
			}
			continue
		}
		at, _ := timestamp(res["at"])
		if latest == nil || at.After(latestAt) {
			latest, latestAt = i, at
		}
	}
	if latest != nil {
		if res, _ := status(latest)["resolution"].(map[string]any); str(res, "by") == ClosedAlertRecovered {
			w.mu.Lock()
			w.closeVerified = true
			w.mu.Unlock()
			w.log.Info("[incident] an incident this provider closed as recovered earlier carries resolution.by " + ClosedAlertRecovered + ": no first check is needed")
			return
		}
	}
	if adopt == nil {
		return
	}
	m := metadata(adopt)
	ns, name := str(m, "namespace"), str(m, "name")
	w.mu.Lock()
	if w.closeOff || w.closeVerified || w.firstClose != nil || w.firstPending {
		w.mu.Unlock()
		return
	}
	w.firstClose = &firstClose{ns: ns, name: name, at: w.now()}
	w.mu.Unlock()
	w.log.Info(fmt.Sprintf("[incident] %s/%s: closed as recovered by this provider and not read back yet; it counts as the first close, and nothing more is closed until it shows its resolution", ns, name))
}

// RecoveredAfter is Config.RecoveredAfter: the pass over an Alert asks it before it hands anything
// over.
func (w *Writer) RecoveredAfter() time.Duration { return w.cfg.RecoveredAfter }

// CloseRecovered closes the incidents of an Alert that is back to normal (see Recovered): each Open
// one with no analysis that no person touched, whose severity is known and not Critical. It lists
// the Alert's incidents once, and not at all while the last list found none that could ever
// qualify and no firing has written to the alert since (see the quiet flag), so an Alert that is OK
// with nothing open costs nothing. A read or write that fails closes nothing and says so; the next
// pass tries again. It reports how many it closed.
func (w *Writer) CloseRecovered(ctx context.Context, r Recovered) int {
	if w.cfg.RecoveredAfter <= 0 || r.Since.IsZero() || r.At.Sub(r.Since) < w.cfg.RecoveredAfter {
		return 0
	}
	ns := r.Namespace
	if ns == "" {
		ns = w.cfg.Namespace
	}
	key := ns + "/" + r.Name
	log := logging.WithContext(w.log, ctx)

	// What the closes of this process recorded is read in every pass, whatever this alert's quiet
	// mark says: a wrong value switches closing off for all alerts at once.
	w.readBackFirst(ctx)
	w.checkRecent(ctx, false)

	w.mu.Lock()
	gen, quiet := w.fired[key], false
	if q, ok := w.quiet[key]; ok && q.gen == gen && (q.forever || w.now().Before(q.until)) {
		quiet = true
	}
	busy := w.closing[key] || w.firing[key]
	if !quiet && !busy {
		w.closing[key] = true
	}
	w.mu.Unlock()
	if quiet || busy {
		return 0
	}
	defer func() {
		w.mu.Lock()
		delete(w.closing, key)
		w.mu.Unlock()
	}()

	items, err := w.alertIncidents(ctx, ns, r.Name)
	if err != nil { // a failed read is never "recovered"
		log.Info(fmt.Sprintf("[incident] alert %s: incidents unread (%s); none closed as recovered", key, pyfmt.Cut(err.Error(), 200)))
		return 0
	}
	w.useHistory(items)
	w.pruneRefused(key, ns, items)
	if r.NoOpen != nil {
		open := false
		for _, i := range items {
			if !ended(i) {
				open = true
				break
			}
		}
		if !open {
			// Only if nothing fired since this pass began: an incident opened meanwhile is not in the
			// list just read, and the record of its series must stay.
			w.mu.Lock()
			unchanged := w.fired[key] == gen && !w.firing[key]
			w.mu.Unlock()
			if unchanged {
				r.NoOpen()
			}
		}
	}
	// The close is all or none for the group incidents of one Alert: the proof is the Alert's, so one
	// of them that the record cannot vouch for holds back the others.
	groupHold, groupWhy := false, ""
	if r.Series != nil {
		for _, i := range items {
			if _, grouped := labelsOf(i)[LabelGroup]; !grouped || !noAnalysis(i) || touched(i) || !recoverable(i, r.Severity, true) {
				continue
			}
			if why := r.Series.blocks(i); why != "" {
				groupHold, groupWhy = true, why
				break
			}
		}
	}
	var candidates, leftovers []map[string]any
	possible := false
	for _, i := range items {
		// An incident with no state yet (the incident controller has not set it) may still become
		// closable: it counts as possible, so the alert is looked at again.
		if s, _ := state(i); s == "" || s == "Analyzing" || noAnalysis(i) {
			possible = true // it may become closable: keep looking
		}
		if !noAnalysis(i) || touched(i) || !recoverable(i, r.Severity, r.Series != nil) {
			continue
		}
		name := ns + "/" + str(metadata(i), "name")
		if _, grouped := labelsOf(i)[LabelGroup]; grouped && r.Series != nil {
			if groupHold {
				why := groupWhy
				w.mu.Lock()
				said := w.noEvidenceSaid[name+"|series"]
				w.noEvidenceSaid[name+"|series"] = true
				w.mu.Unlock()
				if !said {
					log.Info(fmt.Sprintf("[incident] %s: not closed, alert %s reads OK but %s; a person closes it", name, r.Name, why))
				}
				continue
			}
		}
		if reason := str(annotations(i), AnnotationClosedReason); reason != "" && leftoverReason(i) == "" {
			continue // a reason this provider does not write: left alone
		}
		if leftoverReason(i) != "" {
			leftovers = append(leftovers, i)
			continue
		}
		w.mu.Lock()
		rf, refused := w.refused[name]
		if refused && (rf.rv != str(metadata(i), "resourceVersion") || w.now().Sub(rf.at) >= refusedFor) {
			delete(w.refused, name) // it changed, or the day is over: try again
			refused = false
		}
		w.mu.Unlock()
		if !refused {
			candidates = append(candidates, i)
		}
	}
	// A leftover is not closed in this pass: its annotation is removed, in a patch of its own tied to
	// the version listed, and from the next pass on it is an ordinary incident.
	removed := false
	for _, i := range leftovers {
		name := str(metadata(i), "name")
		reason := leftoverReason(i)
		ann := map[string]any{AnnotationClosedReason: nil}
		if reason == ClosedAlertRecovered {
			ann[AnnotationRecoveredSince] = nil
			ann[AnnotationClosedBecause] = nil
		}
		meta := map[string]any{"annotations": ann}
		if rv := str(metadata(i), "resourceVersion"); rv != "" {
			meta["resourceVersion"] = rv
		}
		if err := w.kube.Patch(ctx, ns, name, map[string]any{"metadata": meta}); err != nil {
			log.Info(fmt.Sprintf("[incident] %s/%s: the leftover closed-reason %s could not be removed (%s)", ns, name, reason, pyfmt.Cut(err.Error(), 200)))
			continue
		}
		removed = true
		log.Info(fmt.Sprintf("[incident] %s/%s: an open incident carried closed-reason %s, which stops every close: removed, it is closed in a later pass if it still qualifies", ns, name, reason))
	}
	w.mu.Lock()
	w.quiet[key] = quietMark{gen: gen, until: w.now().Add(recoveredRecheck), forever: !possible}
	w.mu.Unlock()
	if removed { // look again at the next pass, not after the recheck time
		w.mu.Lock()
		delete(w.quiet, key)
		w.mu.Unlock()
	}
	if !possible {
		return 0
	}
	if len(candidates) == 0 || !w.knowsRecovered(ctx) {
		return 0
	}
	ok, first := w.mayCloseMore(ctx)
	if !ok {
		// Held back by the first place (or its read-back): this alert still has what to close, so it
		// is not "nothing to do" for recoveredRecheck. It is listed again at the next pass, unless
		// closing is off for good.
		w.mu.Lock()
		if q, has := w.quiet[key]; has && q.gen == gen && !w.closeOff {
			q.until, q.forever = w.now().Add(gateRecheck), false
			w.quiet[key] = q
		}
		w.mu.Unlock()
		return 0
	}
	// The first place, if this pass holds it, goes back unless a close lands (see below).
	holding := first
	defer func() {
		if holding {
			w.releaseFirst()
		}
	}()
	// Only now, with an incident that could close, is the evidence asked for: data in every piece of
	// the judged window and the recovery time. Without it (none arrived, the question failed or
	// timed out, or there is no way to ask) every incident stays open, and the log says so once for each.
	var evErr error
	if r.Evidence == nil {
		evErr = errors.New("no way to ask whether data arrived")
	} else if err := r.Evidence(ctx); err != nil {
		evErr = err
	}
	if evErr != nil {
		for _, i := range candidates {
			name := ns + "/" + str(metadata(i), "name")
			w.mu.Lock()
			said := w.noEvidenceSaid[name]
			w.noEvidenceSaid[name] = true
			w.mu.Unlock()
			if !said {
				log.Info(fmt.Sprintf("[incident] %s: not closed, alert %s reads OK but there is no evidence that data arrived (%s); it stays open", name, r.Name, pyfmt.Cut(evErr.Error(), 200)))
			}
		}
		return 0
	}
	// A firing that came in while the evidence was asked for may have written to the alert: close
	// nothing now, the next pass looks again (the quiet mark carries the count this pass started at).
	w.mu.Lock()
	changed := w.fired[key] != gen || w.firing[key]
	w.mu.Unlock()
	if changed {
		return 0
	}
	closed := 0
	for _, i := range candidates {
		name := str(metadata(i), "name")
		closeAnn := map[string]any{
			AnnotationClosedReason:   ClosedAlertRecovered,
			AnnotationRecoveredSince: pyfmt.Isoformat(r.Since),
		}
		if r.Because != "" {
			closeAnn[AnnotationClosedBecause] = r.Because
		}
		patchMeta := map[string]any{"annotations": closeAnn}
		// Conditioned on the version listed: a person who touched it meanwhile wins.
		if rv := str(metadata(i), "resourceVersion"); rv != "" {
			patchMeta["resourceVersion"] = rv
		}
		if err := w.kube.Patch(ctx, ns, name, map[string]any{"metadata": patchMeta, "spec": map[string]any{"closed": true}}); err != nil {
			switch c := code(err); {
			case c == 403 || c == 422:
				// The API refused (an admission policy): final for this version of the incident, no
				// attempt every ten minutes. Network errors and 409 are tried again as before.
				w.mu.Lock()
				w.refused[ns+"/"+name] = refusal{alert: key, rv: str(metadata(i), "resourceVersion"), at: w.now()}
				w.mu.Unlock()
				log.Info(fmt.Sprintf("[incident] %s/%s: not closed as recovered, the API refused it (%d: %s); tried again when the incident changes, or after 24 hours; if a setting was corrected, restart alert-provider to try at once", ns, name, c, pyfmt.Cut(err.Error(), 200)))
			case first && (c == 0 || c >= 500):
				// Unclear: the close may have landed. The place is kept and the incident read back.
				log.Info(fmt.Sprintf("[incident] %s/%s: the first close ended without a clear answer (%s); the incident is read back before another is closed", ns, name, pyfmt.Cut(err.Error(), 200)))
				w.mu.Lock()
				w.firstClose = &firstClose{ns: ns, name: name, at: w.now(), unclear: true}
				w.firstPending = false
				w.mu.Unlock()
				holding = false
				return closed
			default:
				log.Info(fmt.Sprintf("[incident] %s/%s: not closed as recovered (%s)", ns, name, pyfmt.Cut(err.Error(), 200)))
			}
			continue
		}
		closed++
		log.Info(fmt.Sprintf("[incident] %s/%s: closed, alert %s has been OK since %s", ns, name, r.Name, pyfmt.Isoformat(r.Since)))
		if !first {
			// Verified by an earlier history: this close is read back too, now and in later passes.
			w.trackClose(ns, name)
			w.checkRecent(ctx, true)
			w.mu.Lock()
			off := w.closeOff
			w.mu.Unlock()
			if off {
				break
			}
		}
		// The first one closed is read back before another is: if its history does not say
		// alert-recovered, at most this one has a wrong history. Its place was reserved above, so no
		// other alert closed first meanwhile.
		if first {
			w.mu.Lock()
			w.firstClose = &firstClose{ns: ns, name: name, at: w.now()}
			w.firstPending = false
			w.mu.Unlock()
			holding = false
			break
		}
	}
	return closed
}

// refusal is a final refusal of a close: the alert whose incident it was, the version of the
// incident it concerned and when it came.
type refusal struct {
	alert string
	rv    string
	at    time.Time
}

// pruneRefused drops the refusals of the alert's incidents that are not in its list any more.
func (w *Writer) pruneRefused(alert, ns string, items []map[string]any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.refused) == 0 {
		return
	}
	listed := map[string]bool{}
	for _, i := range items {
		listed[ns+"/"+str(metadata(i), "name")] = true
	}
	for name, rf := range w.refused {
		if rf.alert == alert && !listed[name] {
			delete(w.refused, name)
		}
	}
}
