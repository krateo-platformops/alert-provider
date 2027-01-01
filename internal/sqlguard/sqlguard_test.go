package sqlguard

import (
	"strings"
	"testing"
)

// Plain row expressions, in the forms the platform's own alerts and the docs use.
func TestPlainRowExpressionsPass(t *testing.T) {
	for _, e := range []string{
		"ServiceName = 'shop' AND SeverityText = 'error'",
		"ResourceAttributes['telemetry.source'] = 'k8s-events' AND JSONExtractString(Body, 'object', 'reason') = 'FailedScheduling'",
		"ResourceAttributes['telemetry.source'] = 'k8s-events' AND JSONExtractString(Body, 'object', 'reason') = 'Failed' AND Body LIKE '%pull image%'",
		"SeverityText IN ('error', 'fatal') AND NOT (Body LIKE '%healthz%' OR Body LIKE '%ping%')",
		"hasAllTokens(lower(Body), ['reconciler', 'alert', 'refused']) AND match(JSONExtractString(Body, 'msg'), '^[[]reconciler[]] Alert')",
		"Timestamp >= now() - INTERVAL 1 DAY AND toUInt32OrZero(LogAttributes['code']) >= 500",
		"if(JSONExtractFloat(Body, 'cost') > 0.5, 1, 0)",
		"JSONExtractFloat(Body, 'usage', 'total_tokens') * 0.002",
		"Body LIKE '%it''s%' AND Body NOT LIKE '%\\'x\\'%'",
		"SpanAttributes['http.status_code'] IN ['500', '502']",
		"`ServiceName` = 'a'",
		"Duration > 5 * 1000000000",
		"CASE WHEN SeverityText = 'error' THEN 1 WHEN SeverityText = 'warn' THEN 0.5 ELSE 0 END",
		"ServiceName IS NOT NULL AND SeverityText IS NULL",
		"Duration BETWEEN 1 AND 5 AND ServiceName NOT IN ('a', 'b')",
		"Body NOT LIKE '%x%' AND Body NOT ILIKE '%y%'",
		"-Duration < -5 AND NOT ServiceName = 'a'",
		"toStartOfInterval(Timestamp, INTERVAL 5 MINUTE) > now() - INTERVAL '1' HOUR",
		"JSONExtractString(Body, 'a')[1] = 'x' AND LogAttributes['a']['b'] = 'c'",
	} {
		if why := Check(e); why != "" {
			t.Errorf("refused %q: %s", e, why)
		}
	}
}

// Each kind of text that is no row expression, with the reason it is refused for.
func TestAnotherTextIsRefusedWithItsReason(t *testing.T) {
	for name, c := range map[string]struct{ expr, why string }{
		"brackets that close too early":    {"a = 1) AND (b = 2", ReasonBrackets},
		"a closing bracket first":          {") a = 1", ReasonBrackets},
		"an open bracket never closed":     {"ServiceName = 'a' AND (", ReasonBrackets},
		"crossed brackets":                 {"([1)]", ReasonBrackets},
		"a subquery":                       {"a = (SELECT max(b) FROM c)", ReasonSubquery},
		"a subquery behind IN":             {"a IN (select b from c)", ReasonInList},
		"WITH":                             {"a = (WITH 1 AS x SELECT x)", ReasonSubquery},
		"exists":                           {"exists(SELECT 1)", ReasonSubquery},
		"a union":                          {"1 UNION ALL SELECT 1", ReasonSubquery},
		"a query keyword":                  {"a = 1 FROM t", ReasonSubquery},
		"a line comment":                   {"ServiceName = 'a' -- note", ReasonComment},
		"a line comment after an operator": {"1 =-- note", ReasonComment},
		"a block comment":                  {"ServiceName = 'a' /* note */", ReasonComment},
		"a hash comment":                   {"ServiceName = 'a' # note", ReasonComment},
		"a semicolon":                      {"ServiceName = 'a';", ReasonSemicolon},
		"a function not on the list":       {"myFunction(Body) = 1", ReasonFunction},
		"a function not on the list, inside another": {"lower(myFunction(Body)) = 'x'", ReasonFunction},
		"a name before a bracket":                    {"ServiceName (1) = 1", ReasonFunction},
		"IN a name":                                  {"ServiceName IN names", ReasonInList},
		"IN a name in brackets":                      {"ServiceName IN (names)", ReasonInList},
		"IN with a call":                             {"ServiceName IN (lower('A'))", ReasonInList},
		"GLOBAL IN":                                  {"ServiceName GLOBAL IN names", ReasonSubquery},
		"notIn as a call":                            {"notIn(ServiceName, names)", ReasonFunction},
		"in as a call":                               {"in(ServiceName, names)", ReasonOrder},
		"an alias with AS":                           {"(1 AS a) = 1", ReasonAlias},
		"an alias with AS, quoted":                   {"(1 AS `a`) = 1", ReasonAlias},
		"a name next to a name":                      {"ServiceName a = 'x'", ReasonOrder},
		"a quoted name next to a value":              {"(1 `a`) = 1", ReasonOrder},
		"a value next to a name":                     {"'a' ServiceName = 'a'", ReasonOrder},
		"an operator with nothing after it":          {"ServiceName =", ReasonOrder},
		"two operators":                              {"ServiceName = = 'a'", ReasonOrder},
		"a comma outside brackets":                   {"ServiceName = 'a', 1", ReasonOrder},
		"an empty bracket that is no call":           {"() = 1", ReasonOrder},
		"INTERVAL without a unit":                    {"Timestamp > now() - INTERVAL 1", ReasonOrder},
		"INTERVAL with a name":                       {"Timestamp > now() - INTERVAL x DAY", ReasonOrder},
		"WHEN outside CASE":                          {"1 = 1 WHEN 2", ReasonOrder},
		"CASE never closed":                          {"CASE WHEN 1 = 1 THEN 2", ReasonOrder},
		"a lambda":                                   {"x -> 1", ReasonCharacter},
		"a query parameter":                          {"x = {p:String}", ReasonCharacter},
		"a qualified name":                           {"a.b = 'x'", ReasonQualified},
		"a quoted name called":                       {"`lower`('H') = 'h'", ReasonQuoted},
		"a text not closed":                          {"Body = 'abc", ReasonUnterminated},
		"an escape at the end":                       {"Body = 'abc\\", ReasonUnterminated},
		"a character outside ASCII":                  {"Body = \u201ca\u201d", ReasonCharacter},
		"a full-width semicolon":                     {"1 = 1\uff1b", ReasonCharacter},
		"a cast with ::":                             {"x::String = 'a'", ReasonCharacter},
		"empty":                                      {"   ", ReasonEmpty},
		"SETTINGS":                                   {"1 = 1 SETTINGS a = 1", ReasonSubquery},
		"LIMIT":                                      {"1 = 1 LIMIT 1", ReasonSubquery},
	} {
		if got := Check(c.expr); got != c.why {
			t.Errorf("%s: %q gave %q, want %q", name, c.expr, got, c.why)
		}
	}
	if got := Check("a = '" + strings.Repeat("x", MaxLength) + "'"); got != ReasonLength {
		t.Errorf("a long text gave %q", got)
	}
}

func TestWordsInsideAQuotedTextAreText(t *testing.T) {
	for _, e := range []string{"Body = 'SELECT 1; -- /* # ) ('", "Body = 'it''s'", `Body = '\\'`} {
		if why := Check(e); why != "" {
			t.Errorf("refused %q: %s", e, why)
		}
	}
}

func TestTheReasonNamesNoValue(t *testing.T) {
	for _, e := range []string{"some_function('some-value')", "Body = 'some-value"} {
		for _, value := range []string{"some-value", "some_function"} {
			if why := Check(e); why == "" || strings.Contains(why, value) {
				t.Errorf("%q: the reason is %q", e, why)
			}
		}
	}
}
