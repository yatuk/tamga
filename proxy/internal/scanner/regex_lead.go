package scanner

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

// ────────────────────────────────────────────────────────────────────────────
// Rules whose words stand behind a lead-in
// ────────────────────────────────────────────────────────────────────────────
//
// startStrings reads no start strings from some rules, and those were run on
// the whole of every text their gate let through. Some begin with so many
// words, or with words so short, that startSet gives up; openingStrings and
// shortOpenings read those word by word. Others do not begin with their verbs:
// "a sentence end, a quotation mark or a word for 'and', and then the verb",
// "any character that is no letter, and then the verb", "a verb stem with a
// prefix of the language in front".
//
// leadStarts splits such a rule into the lead-in and the rest, and reads the
// start strings of the rest. A match then starts at one of the places before
// such a string that the lead-in can reach back to: at most leadIn.runes
// characters, not counting those of the classes it repeats without a bound
// (the white space of \s*, the letters of \w*). Those places are what the
// rule is tried at (startPlan.find). They are a superset of the places where
// a match starts, and the text is not cut, so the result is that of the whole
// text whatever the length of a match.
// ────────────────────────────────────────────────────────────────────────────

const (
	// maxLeadRunes bounds a lead-in: a longer one is no lead-in.
	maxLeadRunes = 24
	// maxLeadPlaces bounds the places kept for one text: past it the rule
	// reads the whole text the plain way.
	maxLeadPlaces = 8 * maxStartHits
	// maxOpenings bounds the strings read from one rule.
	maxOpenings = 4 * maxStartStrings
)

// leadIn is what can stand in a match before its start string.
type leadIn struct {
	// runes is the most characters outside of loose.
	runes int
	// loose holds the classes the lead-in repeats without a bound, as
	// pairs of runes.
	loose []rune
	// textStart and lineStart say a match can also start at the start of
	// the text, or of a line, whatever stands there.
	textStart, lineStart bool
}

func (l leadIn) join(m leadIn) leadIn {
	return leadIn{runes: max(l.runes, m.runes), loose: append(slices.Clip(l.loose), m.loose...)}
}

// then is a lead-in made of l and then m.
func (l leadIn) then(m leadIn) leadIn {
	j := l.join(m)
	j.runes = l.runes + m.runes
	return j
}

// opening is a string matches start with. exact says a match so far is that
// string whole, so that what follows may be added to it.
type opening struct {
	s     string
	exact bool
	// after is OpBeginText or OpBeginLine when the string can only stand
	// at the start of the text or of a line, and 0 otherwise.
	after syntax.Op
}

// openingStrings returns lower-case strings one of which every match of n
// starts with, none shorter than least, or false.
func openingStrings(n *syntax.Regexp, least int) ([]string, bool) {
	var out []string
	for _, o := range openings(n) {
		if len(o.s) < least {
			return nil, false
		}
		out = append(out, o.s)
	}
	return withoutLonger(out), len(out) > 0
}

// shortOpenings is openingStrings for a rule with no longer ones: strings of
// any length, and the start of the text or of a line. A letter or a full stop
// stands in every sentence, but trying a rule at one character in twenty is
// still far less than trying it at each.
func shortOpenings(n *syntax.Regexp) (leadIn, []string, bool) {
	var lead leadIn
	var out []string
	for _, o := range openings(n) {
		switch {
		case o.after == syntax.OpBeginText:
			lead.textStart = true
		case o.after == syntax.OpBeginLine:
			lead.lineStart = true
		case o.s == "":
			return leadIn{}, nil, false
		default:
			out = append(out, o.s)
		}
	}
	return lead, withoutLonger(out), len(out) > 0 || lead.textStart || lead.lineStart
}

// withoutLonger sorts set and drops every string that starts with another one of
// it: both are found at the same places.
func withoutLonger(set []string) []string {
	slices.Sort(set)
	out := set[:0]
	for _, s := range set {
		if n := len(out); n == 0 || !strings.HasPrefix(s, out[n-1]) {
			out = append(out, s)
		}
	}
	return out
}

// unread is the opening of an expression that is not read: any string.
var unread = []opening{{}}

// openings returns what a match of n can start with.
func openings(n *syntax.Regexp) []opening {
	switch n.Op {
	case syntax.OpBeginText, syntax.OpBeginLine:
		return []opening{{exact: true, after: n.Op}}
	case syntax.OpEmptyMatch, syntax.OpEndLine, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []opening{{exact: true}}
	case syntax.OpLiteral, syntax.OpCharClass:
		set, _, ok := startSet(n)
		if !ok {
			return unread
		}
		out := make([]opening, len(set))
		for i, s := range set {
			out[i] = opening{s: s, exact: true}
		}
		return out
	case syntax.OpCapture:
		return openings(n.Sub[0])
	case syntax.OpQuest:
		return append(slices.Clone(openings(n.Sub[0])), opening{exact: true})
	case syntax.OpPlus, syntax.OpRepeat:
		if n.Op == syntax.OpRepeat && n.Min == 0 {
			return unread
		}
		out := slices.Clone(openings(n.Sub[0]))
		for i := range out {
			out[i].exact = false
		}
		return out
	case syntax.OpAlternate:
		var out []opening
		for _, sub := range n.Sub {
			if out = append(out, openings(sub)...); len(out) > maxOpenings {
				return unread
			}
		}
		return out
	case syntax.OpConcat:
		out := []opening{{exact: true}}
		for _, sub := range n.Sub {
			var next []opening
			var more []opening
			open := false
			for _, o := range out {
				if !o.exact {
					next = append(next, o)
					continue
				}
				if more == nil {
					more = openings(sub)
				}
				// The five kinds of white space after a word tell
				// nothing more about it.
				if len(o.s) >= minStartLen && len(more) > 4 {
					next = append(next, opening{s: o.s, after: o.after})
					continue
				}
				for _, m := range more {
					after := o.after
					if o.s == "" && after == 0 {
						after = m.after
					}
					next = append(next, opening{s: o.s + m.s, exact: m.exact, after: after})
					open = open || m.exact
				}
				if len(next) > maxOpenings {
					return unread
				}
			}
			if out = next; !open {
				break
			}
		}
		return out
	}
	return unread
}

// indexBehindLead chooses how a rule that startStrings does not read is tried.
// Start strings behind a lead-in of a few characters and white space are the
// best: they are whole words. A lead-in that takes in letters without a bound
// reaches back over the word in front, so the short openings go before it, and
// one that takes in letters and white space reaches back over the whole text,
// which is no better than the plain search.
func indexBehindLead(n *syntax.Regexp) (leadIn, []string, bool) {
	lead, words, ok := leadStarts(n)
	if ok && !lead.isLoose('e') {
		return lead, words, true
	}
	if short, openings, ok := shortOpenings(n); ok {
		return short, openings, true
	}
	return lead, words, ok && !lead.isLoose(' ')
}

// leadStarts returns strings one of which stands in every match of n, with
// nothing but the lead-in before it, or false.
func leadStarts(n *syntax.Regexp) (leadIn, []string, bool) {
	if set, ok := openingStrings(n, minStartLen); ok {
		return leadIn{}, set, true
	}
	switch n.Op {
	case syntax.OpCapture:
		return leadStarts(n.Sub[0])
	case syntax.OpAlternate:
		var lead leadIn
		var set []string
		for _, sub := range n.Sub {
			l, s, ok := leadStarts(sub)
			if !ok || len(set)+len(s) > maxOpenings {
				return leadIn{}, nil, false
			}
			lead, set = lead.join(l), append(set, s...)
		}
		return lead, withoutLonger(set), len(set) > 0
	case syntax.OpConcat:
		var lead leadIn
		for i, sub := range n.Sub {
			rest := &syntax.Regexp{Op: syntax.OpConcat, Sub: n.Sub[i:]}
			if set, ok := openingStrings(rest, minStartLen); ok {
				return lead, set, true
			}
			if l, set, ok := leadStarts(sub); ok {
				return lead.then(l), set, true
			}
			l, ok := leadOf(sub)
			if !ok {
				break
			}
			if lead = lead.then(l); lead.runes > maxLeadRunes {
				break
			}
		}
	}
	return leadIn{}, nil, false
}

// leadOf returns n read as a lead-in, or false when it repeats more than one
// character class without a bound.
func leadOf(n *syntax.Regexp) (leadIn, bool) {
	switch n.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return leadIn{}, true
	case syntax.OpLiteral:
		return leadIn{runes: len(n.Rune)}, true
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return leadIn{runes: 1}, true
	case syntax.OpCapture, syntax.OpQuest:
		return leadOf(n.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		switch sub := n.Sub[0]; {
		case sub.Op == syntax.OpCharClass:
			return leadIn{loose: sub.Rune}, true
		case sub.Op == syntax.OpLiteral && len(sub.Rune) == 1 && sub.Flags&syntax.FoldCase == 0:
			return leadIn{loose: []rune{sub.Rune[0], sub.Rune[0]}}, true
		}
		return leadIn{}, false
	case syntax.OpRepeat:
		l, ok := leadOf(n.Sub[0])
		if !ok || n.Max < 0 {
			return leadIn{}, false
		}
		l.runes *= n.Max
		return l, true
	case syntax.OpConcat, syntax.OpAlternate:
		var lead leadIn
		for _, sub := range n.Sub {
			l, ok := leadOf(sub)
			if !ok {
				return leadIn{}, false
			}
			if n.Op == syntax.OpConcat {
				lead = lead.then(l)
			} else {
				lead = lead.join(l)
			}
		}
		return lead, true
	}
	return leadIn{}, false
}

func (l *leadIn) isLoose(r rune) bool {
	for i := 0; i+1 < len(l.loose); i += 2 {
		if l.loose[i] <= r && r <= l.loose[i+1] {
			return true
		}
	}
	return false
}

// before returns the places a match can start at when its start string stands
// at one of the places at (in order, each once), in order; tooMany says there
// are more than maxLeadPlaces.
func (l *leadIn) before(text string, at []int) (places []int, tooMany bool) {
	if l.textStart || l.lineStart {
		places = append(places, 0)
	}
	if l.lineStart {
		for i := 0; i < len(text); i++ {
			if text[i] == '\n' {
				places = append(places, i+1)
			}
		}
	}
	for _, p := range at {
		places = append(places, p)
		for left := l.runes; p > 0; {
			r, size := utf8.DecodeLastRuneInString(text[:p])
			if !l.isLoose(r) {
				if left == 0 {
					break
				}
				left--
			}
			p -= size
			places = append(places, p)
			if len(places) > maxLeadPlaces {
				return nil, true
			}
		}
	}
	slices.Sort(places)
	return slices.Compact(places), false
}
