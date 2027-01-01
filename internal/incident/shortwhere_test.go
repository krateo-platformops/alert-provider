package incident

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

func TestALongConditionIsShortAndMarkedInTheRootCausePrompts(t *testing.T) {
	long := strings.Repeat("a", compare.MaxWhere/2) + strings.Repeat("Z", 60000) + strings.Repeat("e", compare.MaxWhere/2)
	for name, prompt := range map[string]func(string) string{
		"rows":       func(w string) string { return BuildPrompt("x", "ALERT", w, "m", "", "logs") },
		"aggregated": func(w string) string { return BuildAggregatedPrompt("x", "the rule", "g", "1", "", w, "m", "") },
	} {
		p := prompt(long)
		if len(p) > len(prompt("w"))+compare.MaxWhere+400 {
			t.Errorf("%s: the prompt has %d bytes", name, len(p))
		}
		if !strings.Contains(p, "do not run it as it stands") || strings.Contains(p, "ZZ") || !strings.Contains(p, "aaa … eee") {
			t.Errorf("%s: not marked as shortened", name)
		}
		if strings.Contains(p, "That query is your entry point") {
			t.Errorf("%s: a piece of a condition is called a query to start from", name)
		}
		if w := strings.Repeat("a", compare.MaxWhere); !strings.Contains(prompt(w), "`"+w+"`") || strings.Contains(prompt(w), "do not run it") {
			t.Errorf("%s: a condition at the limit is changed", name)
		}
	}
}
