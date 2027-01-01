package hyperdx

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/krateo-platformops/alert-provider/internal/pyfmt"
)

// maxReasons is how many characters of reasons an error carries.
const maxReasons = 300

var (
	// reasonsHead begins HyperDX's validation answer; the issues follow, each "path: rule", with "; " between them.
	reasonsHead = regexp.MustCompile(`^(Body|Params|Query) validation failed: `)
	// fieldPath is a path of what the provider sends: a field of an alert, a dashboard or a webhook, and the fields below it.
	fieldPath = regexp.MustCompile(`^(alerts?|body|channel|containers|dashboardId|description|filters|groupBy|id|interval|message|name|` +
		`numConsecutiveWindows|savedFilterValues|savedQuery|savedQueryLanguage|savedSearchId|scheduleOffsetMinutes|scheduleStartAt|series|` +
		`service|source|sourceId|tags|threshold|thresholdMax|thresholdType|tileId|tiles|url)(\.[A-Za-z0-9_]{1,40}){0,12}$`)
	// knownRules are the words of a rule, without the value HyperDX adds after some of them (received 'x').
	knownRules = regexp.MustCompile(`^(Required|` +
		`(String|Array|Number|Date) must (contain|be) [a-z ]*[0-9.]+( (character|element)\(s\))?|` +
		`Expected [a-z]+, received [a-z]+|` +
		`Invalid (enum value|literal value|discriminator value|input|url|uuid|date|datetime|email|regex)|Invalid$|` +
		`Unrecognized key\(s\) in object|` +
		`Could not find the following [A-Za-z ]+ IDs|` +
		`(Dashboard|Tile|Saved search|Connection|Source|Webhook) not found$|` +
		`Invalid (dashboard|saved search|connection|source|webhook) ID$|Invalid ObjectId( or \$variable reference)?$|` +
		`Alerts are not supported on (PromQL tiles|tiles that use a data source or connection variable)$|` +
		`Alerts on [A-Za-z ]+ tiles are only supported for Line, Stacked Bar, or Number display types$|` +
		`Raw SQL alert query is invalid|` +
		`Webhook URL (is not set|is invalid|must use HTTP or HTTPS|resolves to a private or reserved address\.)$|A webhook with this service and name already exists$|` +
		`[A-Z][A-Za-z ]+ tiles require an? [A-Za-z, ]+ source|Tiles with formulas require an? [A-Za-z, ]+ source)`)
)

// reasons is why HyperDX refused what it was sent, by field and rule: "tiles.0.config.select.0.where: String must contain at
// most 10000 character(s)". The text goes to
// the log, the status and the conditions. A known path and the words of a known rule are taken from HyperDX's answer; any other
// answer is named by its length. "" for a status that says nothing about the content.
func reasons(code int, answer []byte) string {
	if len(answer) == 0 || (code != http.StatusBadRequest && code != http.StatusUnprocessableEntity) {
		return ""
	}
	var said struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(answer, &said)
	other := fmt.Sprintf("a rule this provider does not know (an answer of %d characters)", pyfmt.Len(string(answer)))
	var out []string
	for _, issue := range strings.Split(said.Message, "; ") {
		issue = reasonsHead.ReplaceAllString(issue, "")
		path, rule, ok := strings.Cut(issue, ": ")
		if ok && fieldPath.MatchString(path) {
			path += ": "
		} else {
			path, rule = "", issue
		}
		if rule = knownRules.FindString(rule); rule == "" {
			rule = other
		}
		if r := path + rule; !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return pyfmt.Cut(strings.Join(out, "; "), maxReasons)
}
