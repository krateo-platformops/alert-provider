package compare

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestAConditionUpToTheLimitIsQuotedWhole(t *testing.T) {
	for _, w := range []string{"", "a = 1", strings.Repeat("é", MaxWhere)} {
		if text, note := ShortWhere(w); text != w || note != "" {
			t.Errorf("%d characters: changed, note %q", utf8.RuneCountInString(w), note)
		}
	}
}

func TestALongConditionIsShortAndMarkedInTheComparison(t *testing.T) {
	half := MaxWhere / 2
	where := strings.Repeat("a", half) + strings.Repeat("Z", 60000) + strings.Repeat("é", half)
	p := Prompt(Alert{Name: "a", Where: where}, nil, nil)
	if short := Prompt(Alert{Name: "a", Where: "w"}, nil, nil); len(p) > len(short)+2*MaxWhere+400 {
		t.Errorf("the prompt has %d bytes", len(p))
	}
	if !strings.Contains(p, "`"+strings.Repeat("a", half)+" … "+strings.Repeat("é", half)+"` (the first 3000 and the last 3000 of 66000 characters;") ||
		!strings.Contains(p, "do not run it as it stands") || strings.Contains(p, "ZZ") {
		t.Errorf("not marked as shortened: %q", p)
	}
}
