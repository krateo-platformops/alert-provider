package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

const (
	// AnnotationAlertRule, on an incident a firing opened, is the digest of the rule the Alert had then (RuleDigest). An open
	// incident whose digest differs from the Alert's now cannot cover its firing: the rule that opened it is not the rule
	// that fires. An incident without it (opened by an older version) is never judged different, and never gets it later:
	// nobody knows the rule of that time.
	AnnotationAlertRule = "observability.krateo.io/alert-rule"
	// AnnotationRelatedTo, on a new incident, names the newest open incident of the same Alert that was opened under another
	// rule, which therefore could not cover this firing.
	AnnotationRelatedTo = "observability.krateo.io/related-to"
	// AnnotationCoveredFirings, on an open incident, says which firings it covered: {"total": N, "last": [{"alert", "at"}]},
	// the last coveredLast of them, newest last. total counts every cover recorded, the ones before the last coveredLast too.
	// It is written together with the cover time (see recordCover), so at most once per CoverWindow/coverStampsPerWindow,
	// with the covers since the previous write counted in; covers a restart loses before a write are not counted.
	AnnotationCoveredFirings = "observability.krateo.io/covered-firings"
	coveredLast              = 10
)

// RuleDigest is the digest of what the Alert asks: the `where`, the threshold, the comparator and the source. A change of
// its description, display name, severity, interval, runbook or any other text does not change it.
func RuleDigest(a compare.Alert) string {
	typ := a.ThresholdType
	if typ == "" {
		typ = "above" // unset reads as above everywhere else
	}
	h := sha256.New()
	for _, part := range []string{a.Where, a.Threshold, typ, a.Source} {
		h.Write([]byte(strconv.Itoa(len(part)) + ":" + part + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// splitByRule separates the incidents opened under another rule than digest (they carry a digest and it differs) from the
// rest: the ones that carry the same digest and the ones that carry none.
func splitByRule(items []map[string]any, digest string) (same, other []map[string]any) {
	for _, i := range items {
		if d, ok := annotations(i)[AnnotationAlertRule].(string); ok && d != "" && d != digest {
			other = append(other, i)
			continue
		}
		same = append(same, i)
	}
	return same, other
}

// coveredEntry is one cover in AnnotationCoveredFirings.
type coveredEntry struct {
	Alert string `json:"alert"`
	At    string `json:"at"`
}

type coveredFirings struct {
	Total int            `json:"total"`
	Last  []coveredEntry `json:"last"`
}

// addCovers is AnnotationCoveredFirings' value after n more covers, the newest at at, on top of the annotation as it was.
func addCovers(prev any, n int, alert string, at time.Time) string {
	var c coveredFirings
	if s, ok := prev.(string); ok {
		_ = json.Unmarshal([]byte(s), &c) // an unreadable value starts again
	}
	c.Total += n
	c.Last = append(c.Last, coveredEntry{Alert: alert, At: at.UTC().Format(time.RFC3339)})
	if len(c.Last) > coveredLast {
		c.Last = c.Last[len(c.Last)-coveredLast:]
	}
	b, _ := json.Marshal(c)
	return strings.TrimSpace(string(b))
}
