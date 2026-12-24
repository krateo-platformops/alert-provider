package alert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/alert-provider/apis/alert/v1alpha1"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/incident"
)

// A metric Alert's incident closes by recovery only on proof that every series that breached has data
// again (see evidence.go, checkSeries). The provider cannot ask HyperDX which series breached after
// the fact, so each pass records them: status.alertedSeries, with when each last breached, for an
// Alert that carries the ok-means-recovered marker and opens incidents. The record is dropped when
// the Alert has no open incident and reads OK.

// tracksSeries says the pass records the Alert's series.
func tracksSeries(a *v1alpha1.Alert) bool {
	return a.IsMetric() && a.Spec.OpensIncident && a.OKMeansRecovered()
}

// TrackSeries is status.alertedSeries after a pass at now, from the list before it. Each breaching
// group is in it: a group already there keeps its entry, and its time moves to now only when the one
// recorded is refresh old or older (a steady breach must not write the status every pass); a new
// one is appended while there is room. A group that finds the list full, or a status.groups that
// was truncated, makes the list full: the second value, which only dropping the list clears. Sorted
// by group.
func TrackSeries(prev []v1alpha1.AlertedSeries, full bool, now time.Time, refresh time.Duration,
	breaching []v1alpha1.AlertGroup, truncated int32) ([]v1alpha1.AlertedSeries, bool) {
	list := make([]v1alpha1.AlertedSeries, len(prev))
	copy(list, prev)
	at := metav1.NewTime(now.UTC().Truncate(time.Second))
	for _, g := range breaching {
		found := false
		for i := range list {
			if !sameGroup(list[i].Group, g.Group) {
				continue
			}
			found = true
			if now.Sub(list[i].LastBreachAt.Time) >= refresh {
				list[i].LastBreachAt = at
			}
			break
		}
		if found {
			continue
		}
		if len(list) >= v1alpha1.MaxGroups {
			full = true
			continue
		}
		var group map[string]string
		if len(g.Group) > 0 {
			group = make(map[string]string, len(g.Group))
			for k, v := range g.Group {
				group[k] = v
			}
		}
		list = append(list, v1alpha1.AlertedSeries{Group: group, LastBreachAt: at})
	}
	if truncated > 0 {
		full = true
	}
	sort.SliceStable(list, func(i, j int) bool { return groupText(list[i].Group) < groupText(list[j].Group) })
	if len(list) == 0 {
		list = nil
	}
	return list, full
}

// groupText orders groups: key=value pairs sorted by key.
func groupText(g map[string]string) string {
	keys := make([]string, 0, len(g))
	for k := range g {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + g[k] + "\x00")
	}
	return b.String()
}

// track records the pass's series on a, after status.groups and the state of the pass are set. An
// Alert that does not track clears what it may have kept (the marker or opensIncident was taken
// off).
func (e *external) track(a *v1alpha1.Alert) {
	st := &a.Status
	if !tracksSeries(a) {
		st.AlertedSeries, st.AlertedSeriesFull, st.SeriesTrackedSince = nil, false, nil
		return
	}
	now := clock()
	// The record means something only under the spec it was made under: a changed meaning (another
	// groupBy, labels or metric) starts it again, and older incidents then fail the age check.
	digest := e.specDigest(a)
	if st.SeriesTrackedSince == nil || st.SeriesTrackedSince.IsZero() ||
		(digest != "" && st.SeriesSpecDigest != digest) {
		t := metav1.NewTime(now.UTC().Truncate(time.Second))
		st.SeriesTrackedSince = &t
		st.AlertedSeries, st.AlertedSeriesFull = nil, false
	}
	if digest != "" {
		st.SeriesSpecDigest = digest
	}
	var breaching []v1alpha1.AlertGroup
	switch {
	case a.Grouped():
		breaching = st.Groups
	case st.State == "ALERT":
		breaching = []v1alpha1.AlertGroup{{}}
	}
	switch {
	case e.firings == nil:
	case st.State == "ALERT" || len(breaching) > 0:
		// A firing: whatever the writer found before, an incident can be open now.
		e.firings.forgetNoOpen(a.UID)
	case st.State == "OK" && e.firings.takeNoOpen(a.UID):
		st.AlertedSeries, st.AlertedSeriesFull = nil, false
	}
	piece, _ := evidencePiece(a)
	st.AlertedSeries, st.AlertedSeriesFull = TrackSeries(st.AlertedSeries, st.AlertedSeriesFull, now, piece, breaching, st.GroupsTruncated)
}

// trackedOf is the series of the record, as the evidence reads them: group values in groupBy order.
func trackedOf(a *v1alpha1.Alert) []trackedSeries {
	var out []trackedSeries
	for _, s := range a.Status.AlertedSeries {
		ts := trackedSeries{lastBreach: s.LastBreachAt.Time}
		for _, k := range a.Spec.GroupBy {
			ts.group = append(ts.group, s.Group[k])
		}
		out = append(out, ts)
	}
	return out
}

// seriesProof is what the writer needs to judge the series of a metric Alert's incidents.
//
// digest is the digest of this pass (specDigest). The proof itself compares it with the one the
// record was made under, so the guard does not hang on the order of the calls in a pass: whether the
// track step ran before this judgement or not, a record made under another meaning (or one that
// cannot be compared) vouches for nothing.
func seriesProof(a *v1alpha1.Alert, digest string) *incident.Series {
	p := &incident.Series{}
	switch {
	case a.Status.SeriesTrackedSince == nil || a.Status.SeriesTrackedSince.IsZero():
		p.Unproven = "the Alert's status keeps no record of its series (the Alert CRD of this cluster predates it)"
	case a.Status.AlertedSeriesFull:
		p.Unproven = fmt.Sprintf("more series breached than the %d the record holds", v1alpha1.MaxGroups)
	case digest == "":
		p.Unproven = "this pass has no select to compare the record's meaning with"
	case a.Status.SeriesSpecDigest == "":
		p.Unproven = "the record carries no digest of the meaning it was made under"
	case a.Status.SeriesSpecDigest != digest:
		p.Unproven = "the alert's meaning changed since its series were recorded"
	default:
		p.TrackedSince = a.Status.SeriesTrackedSince.Time
		p.Recorded = map[string]bool{}
		for _, s := range a.Status.AlertedSeries {
			p.Recorded[incident.GroupKey(s.Group)] = true
		}
	}
	return p
}

// closedBecause is the sentence written beside closed-reason: times and counts, no value from the
// Alert's data.
func closedBecause(a *v1alpha1.Alert, ev *evidenceQuery, from, at, since time.Time, tracked int) string {
	if ev == nil {
		return ""
	}
	start, end, _ := ev.window(from, at)
	s := fmt.Sprintf("The alert read OK from %s; every %s piece of the last %d minutes held data",
		since.UTC().Format(time.RFC3339), ev.piece, int(end.Sub(start)/time.Minute))
	if tracked > 0 {
		s += fmt.Sprintf(", for each of the %d series that breached", tracked)
	}
	return s + "."
}

// specDigest is the digest of what decides which series the Alert has and what a point of one
// means: the source, the select the tile aggregates (metric, aggregation, labels, value
// expression, formula, groupBy keys in order), the Alert's own groupBy and metricRef, and its
// comparator (above or below turns what "OK" means around). Not the interval, and the threshold only
// where the select carries it (a below or below_or_equal Alert's formula). "" when
// the pass has no select to read (then the record is neither kept as proven nor dropped here).
func (e *external) specDigest(a *v1alpha1.Alert) string {
	if e.tileSource == nil {
		return ""
	}
	b, err := json.Marshal(struct {
		Source     string
		Select     hyperdx.Select
		GroupBy    []string
		Metric     *v1alpha1.MetricRef
		Comparator string
	}{hyperdx.ID(e.tileSource), e.sel, a.Spec.GroupBy, a.Spec.MetricRef, a.Spec.ThresholdType})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}
