// Package sqlguard decides whether the text of an Alert's where, value or evidenceWhere is a plain row expression: the one
// an Alert outside the platform namespaces may have.
//
// It reads the text as tokens (quotes understood) and accepts what is on its lists. A refusal says only which class of
// text was refused, never the text.
package sqlguard

import (
	"strings"
)

// Reasons are fixed sentences: they name a class, never a value of the Alert.
const (
	ReasonEmpty        = "the expression is empty"
	ReasonUnterminated = "a quoted text is not closed"
	ReasonBrackets     = "the brackets do not balance"
	ReasonComment      = "a comment"
	ReasonSemicolon    = "a semicolon"
	ReasonSubquery     = "a query keyword (SELECT, FROM, JOIN, WITH, UNION and the like)"
	ReasonFunction     = "a function that is not on the allowed list"
	ReasonInList       = "IN with anything but a list of literals"
	ReasonCharacter    = "a character that is not part of a row expression"
	ReasonQuoted       = "a quoted name that is called as a function"
	ReasonLength       = "the expression is too long"
	ReasonQualified    = "a name qualified with a table"
	ReasonAlias        = "an alias (AS)"
	ReasonOrder        = "words and values in an order that is not a row expression"
)

// MaxLength is the longest text that is read.
const MaxLength = 4096

// functions are the scalar functions of a row expression. Case does not matter.
var functions = set(
	// logic and comparison
	"xor", "equals", "notequals", "less", "greater", "lessorequals", "greaterorequals", "if", "multiif",
	"coalesce", "ifnull", "nullif", "isnull", "isnotnull", "assumenotnull", "tonullable",
	// strings
	"lower", "upper", "lowerutf8", "upperutf8", "length", "lengthutf8", "empty", "notempty", "concat", "substring", "substr",
	"left", "right", "trim", "trimleft", "trimright", "replaceone", "replaceall", "replaceregexpone", "replaceregexpall",
	"startswith", "endswith", "position", "positioncaseinsensitive", "positionutf8", "like", "notlike", "ilike", "match",
	"extract", "extractall", "hastoken", "hastokencaseinsensitive", "hasalltokens", "hasanytokens", "hassubstr",
	"splitbychar", "splitbystring", "tostring", "format", "reverse", "ngramdistance",
	// JSON
	"jsonextractstring", "jsonextractint", "jsonextractuint", "jsonextractfloat", "jsonextractbool", "jsonextractraw",
	"jsonextractkeys", "jsonextractarrayraw", "jsonextract", "jsonhas", "jsonlength", "jsontype", "jsonextractkeysandvalues",
	"simplejsonextractstring", "simplejsonhas", "visitparamextractstring", "isvalidjson",
	// maps, arrays, tuples
	"arrayelement", "mapcontains", "mapkeys", "mapvalues", "has", "hasall", "hasany", "arraylength", "indexof",
	"tuple", "array", "tupleelement",
	// numbers and conversion
	"toint8", "toint16", "toint32", "toint64", "touint8", "touint16", "touint32", "touint64", "tofloat32", "tofloat64",
	"toint32orzero", "toint64orzero", "touint32orzero", "touint64orzero", "tofloat64orzero", "tofloat32orzero",
	"toint64ornull", "touint64ornull", "tofloat64ornull", "tobool", "abs", "round", "floor", "ceil", "plus", "minus", "multiply",
	"divide", "modulo", "intdiv", "greatest", "least", "isnan", "isinf",
	// time
	"now", "today", "todatetime", "todatetime64", "todate", "tostartofinterval", "tostartofminute", "tostartofhour",
	"tostartofday", "tounixtimestamp", "tounixtimestamp64milli", "datediff", "dateadd", "datesub", "tointervalsecond",
	"tointervalminute", "tointervalhour", "tointervalday", "parsedatetimebesteffort", "parsedatetimebesteffortornull",
	"fromunixtimestamp", "fromunixtimestamp64milli",
)

// words are the keywords an expression may hold outside a function call. Anything else that is not followed by a bracket is
// a column or a name.
var words = set("and", "or", "not", "in", "like", "ilike", "between", "is", "null", "true", "false", "case", "when", "then",
	"else", "end", "interval")

// units follow INTERVAL <number>.
var units = set("second", "seconds", "minute", "minutes", "hour", "hours", "day", "days", "week", "weeks", "month", "months",
	"year", "years")

// reserved are the other keywords of SQL: none is part of a row expression.
var reserved = set("select", "from", "with", "join", "union", "intersect", "except", "limit", "offset", "format", "settings",
	"into", "outfile", "group", "order", "having", "window", "prewhere", "sample", "final", "global", "any", "all", "array_",
	"insert", "update", "delete", "alter", "drop", "create", "attach", "detach", "rename", "truncate", "optimize", "system",
	"show", "describe", "desc", "explain", "grant", "revoke", "kill", "set", "use", "watch", "exists", "over", "values",
	"using", "on", "as", "left", "right", "inner", "outer", "cross", "natural", "asof", "semi", "anti", "lateral", "qualify", "fetch")

func isSpace(r rune) bool  { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }
func isDigit(r rune) bool  { return r >= '0' && r <= '9' }
func isLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

type kind int

const (
	kString kind = iota
	kNumber
	kIdent
	kQuotedIdent
	kOp
	kOpen
	kClose
	kComma
)

type token struct {
	kind kind
	text string // lower case for identifiers
}

// Check is "" for a plain row expression, or the fixed reason the text is refused.
func Check(expr string) string {
	if strings.TrimSpace(expr) == "" {
		return ReasonEmpty
	}
	if len(expr) > MaxLength {
		return ReasonLength
	}
	toks, why := tokenize(expr)
	if why != "" {
		return why
	}
	return check(toks)
}

func tokenize(s string) ([]token, string) {
	var out []token
	rs := []rune(s)
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case isSpace(r):
			i++
		case r == '\'':
			j := i + 1
			for ; j < len(rs); j++ {
				if rs[j] == '\\' {
					j++
					continue
				}
				if rs[j] == '\'' {
					if j+1 < len(rs) && rs[j+1] == '\'' {
						j++
						continue
					}
					break
				}
			}
			if j >= len(rs) {
				return nil, ReasonUnterminated
			}
			out = append(out, token{kString, ""})
			i = j + 1
		case r == '`' || r == '"':
			j := i + 1
			for ; j < len(rs) && rs[j] != r; j++ {
				if rs[j] == '\\' {
					j++
				}
			}
			if j >= len(rs) {
				return nil, ReasonUnterminated
			}
			out = append(out, token{kQuotedIdent, strings.ToLower(string(rs[i+1 : j]))})
			i = j + 1
		case r == '-' && i+1 < len(rs) && rs[i+1] == '-', r == '/' && i+1 < len(rs) && rs[i+1] == '*', r == '#':
			return nil, ReasonComment
		case r == ';':
			return nil, ReasonSemicolon
		case isDigit(r):
			j := i
			for j < len(rs) && (isDigit(rs[j]) || rs[j] == '.' || rs[j] == '_' || isLetter(rs[j])) {
				j++
			}
			out = append(out, token{kNumber, ""})
			i = j
		case isLetter(r) || r == '_':
			j := i
			for j < len(rs) && (isLetter(rs[j]) || isDigit(rs[j]) || rs[j] == '_' || rs[j] == '.') {
				j++
			}
			out = append(out, token{kIdent, strings.ToLower(string(rs[i:j]))})
			i = j
		case r == '(' || r == '[':
			out = append(out, token{kOpen, string(r)})
			i++
		case r == ')' || r == ']':
			out = append(out, token{kClose, string(r)})
			i++
		case r == ',':
			out = append(out, token{kComma, ","})
			i++
		case strings.ContainsRune("=<>!+-*/%|", r):
			op := string(r)
			if i+1 < len(rs) {
				if two := string(rs[i : i+2]); two == "<=" || two == ">=" || two == "!=" || two == "<>" || two == "==" || two == "||" || two == "->" {
					op = two
				}
			}
			if op == "->" || op == "!" {
				return nil, ReasonCharacter
			}
			out = append(out, token{kOp, op})
			i += len(op)
		default:
			return nil, ReasonCharacter
		}
	}
	return out, ""
}

// check reads the tokens in order. A row expression alternates operands and operators, with the exceptions CASE/WHEN/THEN/ELSE/END, INTERVAL n UNIT,
// IS [NOT] NULL, NOT IN/LIKE/ILIKE/BETWEEN and BETWEEN .. AND ..; each name that is called must be on the list.
func check(toks []token) string {
	var stack []string
	var calls []bool      // for each open bracket: is it the argument list of a call (only that may be empty)
	expectOperand := true // an operand (or a prefix) may come next; false: an operator, a comma or a closing bracket
	prevOpen := false     // the previous token opened a bracket: an empty list is ok
	callPending := false  // the previous token is a function name: its bracket holds arguments
	caseDepth := 0
	prevCase := false
	interval := 0 // 1: a value must follow INTERVAL, 2: a unit
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		wasOpen, wasCase := prevOpen, prevCase
		prevOpen, prevCase = false, false
		if interval > 0 {
			switch {
			case interval == 1 && (t.kind == kNumber || t.kind == kString):
				interval = 2
			case interval == 2 && t.kind == kIdent && units[t.text]:
				interval, expectOperand = 0, false
			default:
				return ReasonOrder
			}
			continue
		}
		switch t.kind {
		case kString, kNumber, kQuotedIdent:
			if !expectOperand {
				return ReasonOrder
			}
			if t.kind == kQuotedIdent && i+1 < len(toks) && toks[i+1].kind == kOpen && toks[i+1].text == "(" {
				return ReasonQuoted
			}
			expectOperand = false
		case kOpen:
			switch {
			case callPending && expectOperand == false:
				// the arguments of a call
			case t.text == "[" && !expectOperand:
				// an index of what came before
			case expectOperand:
				// a group, a tuple or an array
			default:
				return ReasonOrder
			}
			calls = append(calls, callPending)
			callPending = false
			stack = append(stack, t.text)
			expectOperand, prevOpen = true, true
		case kClose:
			want := "("
			if t.text == "]" {
				want = "["
			}
			if len(stack) == 0 || stack[len(stack)-1] != want {
				return ReasonBrackets
			}
			if expectOperand && !(wasOpen && calls[len(calls)-1]) {
				return ReasonOrder
			}
			stack = stack[:len(stack)-1]
			calls = calls[:len(calls)-1]
			expectOperand = false
		case kComma:
			if expectOperand || len(stack) == 0 {
				return ReasonOrder
			}
			expectOperand = true
		case kOp:
			switch {
			case expectOperand && (t.text == "-" || t.text == "+"): // a sign
			case expectOperand:
				return ReasonOrder
			default:
				expectOperand = true
			}
		case kIdent:
			name := t.text
			next := token{}
			if i+1 < len(toks) {
				next = toks[i+1]
			}
			call := next.kind == kOpen && next.text == "("
			switch {
			case name == "as":
				return ReasonAlias
			case name == "in":
				if expectOperand {
					return ReasonOrder
				}
				if why := checkIn(toks, i+1); why != "" {
					return why
				}
				expectOperand = true
			case name == "like" || name == "ilike" || name == "between" || name == "and" || name == "or" || name == "is":
				if expectOperand {
					return ReasonOrder
				}
				expectOperand = true
			case name == "not":
				// a prefix at an operand, else the NOT of NOT IN, NOT LIKE, NOT ILIKE and NOT BETWEEN
				if !expectOperand {
					if !(next.kind == kIdent && (next.text == "in" || next.text == "like" || next.text == "ilike" || next.text == "between")) {
						return ReasonOrder
					}
				}
			case name == "null" || name == "true" || name == "false":
				if !expectOperand {
					return ReasonOrder
				}
				expectOperand = false
			case name == "case":
				if !expectOperand {
					return ReasonOrder
				}
				caseDepth++
				prevCase = true
			case name == "when" || name == "then" || name == "else":
				if caseDepth == 0 || (expectOperand && !wasCase) {
					return ReasonOrder
				}
				expectOperand = true
			case name == "end":
				if caseDepth == 0 || expectOperand {
					return ReasonOrder
				}
				caseDepth--
			case name == "interval":
				if !expectOperand {
					return ReasonOrder
				}
				interval = 1
			case reserved[name] && !(call && functions[name]):
				return ReasonSubquery
			case call:
				if !functions[name] {
					return ReasonFunction
				}
				if !expectOperand {
					return ReasonOrder
				}
				callPending, expectOperand = true, false
			default:
				if strings.Contains(name, ".") {
					// a column is named without a table
					return ReasonQualified
				}
				if !expectOperand {
					return ReasonOrder
				}
				expectOperand = false
			}
		}
	}
	if len(stack) != 0 {
		return ReasonBrackets
	}
	if interval != 0 || caseDepth != 0 || expectOperand {
		return ReasonOrder
	}
	return ""
}

// checkIn holds what follows IN to a bracket and a list of literals.
func checkIn(toks []token, i int) string {
	if i >= len(toks) || toks[i].kind != kOpen {
		return ReasonInList
	}
	closeTo := "]"
	if toks[i].text == "(" {
		closeTo = ")"
	}
	for j := i + 1; j < len(toks); j++ {
		switch t := toks[j]; t.kind {
		case kString, kNumber, kComma:
		case kClose:
			if t.text == closeTo {
				return ""
			}
			return ReasonInList
		case kOp:
			if t.text != "-" {
				return ReasonInList
			}
		default:
			return ReasonInList
		}
	}
	return ReasonInList
}
