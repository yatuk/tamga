package scanner

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/coregx/ahocorasick"
)

// ────────────────────────────────────────────────────────────────────────────
// Where a rule's match can start
// ────────────────────────────────────────────────────────────────────────────
//
// Most language and intent rules begin with a list of verbs: every match
// starts with one of a few hundred short strings. A long request, a coding
// agent's few hundred tool descriptions joined, holds the rules' gate nouns
// ("instruction", "command") many times but those verbs seldom, and running
// a large alternation over the whole text cost seconds per request.
//
// startIndex reads from a rule's syntax the strings every match starts with
// (after zero-width assertions such as \b), finds where they stand in the
// lower-case text with one Aho-Corasick pass, and the rule is then run only
// on the text from each such place to startReach bytes after it, cut at white
// space. A rule whose start cannot be read this way (it may start with a
// class such as \w, or with a string shorter than minStartLen) has no index
// and is run on the whole text as before.
//
// The windows find what the whole text finds as long as no match runs longer
// than startReach bytes; the rules' gaps are a few words long (capped at 40
// to 120 characters) and stop at sentence ends. TestStartWindowsMatchWholeText
// holds that on every corpus the package tests with.
// ────────────────────────────────────────────────────────────────────────────

const (
	// minStartLen is the shortest start string worth an index: shorter
	// ones stand almost everywhere.
	minStartLen = 3
	// maxStartStrings bounds the strings read from one rule.
	maxStartStrings = 4096
	// startReach is the shortest text worth windows: below twice this the
	// rule reads the whole text.
	startReach = 1024
	// maxReach is the longest match a rule may have to get an index.
	maxReach = 4096
	// wordRunes is how long an unbounded run of a character class (\w*,
	// \pL+, \s+) is taken to be: a word, or the white space between two.
	// The window is widened to the next white space anyway, so a longer
	// word is still read whole.
	wordRunes = 64
	// maxStartHits bounds the places kept: past it the rule reads the
	// whole text.
	maxStartHits = 2048
)

// startIndex holds the start strings of one rule.
type startIndex struct {
	matcher *ahocorasick.Automaton
	// boundary says every match starts with \b: a start string found
	// where no word boundary is (inside "because") is no start.
	boundary bool
	// reach is the longest a match can run, in bytes (maxMatchLen).
	reach int
}

var (
	startMu    sync.Mutex
	startCache = map[*regexp.Regexp]*startIndex{}
)

// startsOf returns the index of re, built the first time it is asked for, or
// nil when re's starts cannot be read.
func startsOf(re *regexp.Regexp) *startIndex {
	startMu.Lock()
	defer startMu.Unlock()
	if ix, ok := startCache[re]; ok {
		return ix
	}
	var ix *startIndex
	tree := mustParse(re.String())
	reach, bounded := maxMatchLen(tree)
	if words, ok := startStrings(re.String()); ok && bounded && reach <= maxReach {
		if m, err := ahocorasick.NewBuilder().AddStrings(words).SetASCII(false).SetByteClasses(true).SetPrefilter(true).Build(); err == nil {
			ix = &startIndex{matcher: m, boundary: leadsWithBoundary(tree), reach: reach}
		}
	}
	startCache[re] = ix
	return ix
}

// startStrings returns lower-case strings one of which every match of expr
// starts with, or false.
func startStrings(expr string) ([]string, bool) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, false
	}
	set, _, ok := startSet(re.Simplify())
	if !ok || len(set) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range set {
		if len(s) < minStartLen {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, true
}

func mustParse(expr string) *syntax.Regexp {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return &syntax.Regexp{Op: syntax.OpNoMatch}
	}
	return re.Simplify()
}

// maxMatchLen returns the longest match of n in bytes, an unbounded run of
// one character class counted as wordRunes characters; false when n may run
// on without such a bound (a repeated group).
func maxMatchLen(n *syntax.Regexp) (int, bool) {
	switch n.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpNoMatch:
		return 0, true
	case syntax.OpLiteral:
		return len(string(n.Rune)) + 2*len(n.Rune), true // a folded rune may be longer
	case syntax.OpCharClass:
		if len(n.Rune) == 0 {
			return 0, true
		}
		top := n.Rune[len(n.Rune)-1]
		if top > unicode.MaxRune {
			top = unicode.MaxRune
		}
		return utf8.RuneLen(top), true
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax, true
	case syntax.OpCapture:
		return maxMatchLen(n.Sub[0])
	case syntax.OpQuest:
		return maxMatchLen(n.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		return runLen(n.Sub[0], -1)
	case syntax.OpRepeat:
		return runLen(n.Sub[0], n.Max)
	case syntax.OpConcat, syntax.OpAlternate:
		total := 0
		for _, sub := range n.Sub {
			l, ok := maxMatchLen(sub)
			if !ok {
				return 0, false
			}
			if n.Op == syntax.OpConcat {
				total += l
			} else {
				total = max(total, l)
			}
		}
		return total, true
	}
	return 0, false
}

// runLen is the longest of up to most repeats of sub (most < 0: unbounded,
// allowed only over one character class).
func runLen(sub *syntax.Regexp, most int) (int, bool) {
	l, ok := maxMatchLen(sub)
	if !ok {
		return 0, false
	}
	if most < 0 {
		switch sub.Op {
		case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpLiteral:
			if sub.Op == syntax.OpLiteral && len(sub.Rune) != 1 {
				return 0, false
			}
			return l * wordRunes, true
		}
		return 0, false
	}
	return l * most, true
}

// leadsWithBoundary reports whether every match of n starts with \b, before
// it reads any character.
func leadsWithBoundary(n *syntax.Regexp) bool {
	switch n.Op {
	case syntax.OpWordBoundary:
		return true
	case syntax.OpCapture:
		return leadsWithBoundary(n.Sub[0])
	case syntax.OpAlternate:
		for _, sub := range n.Sub {
			if !leadsWithBoundary(sub) {
				return false
			}
		}
		return len(n.Sub) > 0
	case syntax.OpConcat:
		for _, sub := range n.Sub {
			switch sub.Op {
			case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpEmptyMatch:
				continue
			}
			return leadsWithBoundary(sub)
		}
	}
	return false
}

// asciiWord is Go's \w, which \b reads.
func asciiWord(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// startSet returns the strings a match of n starts with. exact says that a
// match of n is always one of them whole, so what follows n may be added.
func startSet(n *syntax.Regexp) (set []string, exact, ok bool) {
	switch n.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []string{""}, true, true
	case syntax.OpLiteral:
		return []string{foldString(n.Rune)}, true, true
	case syntax.OpCharClass:
		var rs []string
		for i := 0; i+1 < len(n.Rune); i += 2 {
			if n.Rune[i+1]-n.Rune[i] > 8 {
				return nil, false, false
			}
			for r := n.Rune[i]; r <= n.Rune[i+1]; r++ {
				rs = append(rs, foldString([]rune{r}))
				if len(rs) > 16 {
					return nil, false, false
				}
			}
		}
		return dedupe(rs), true, len(rs) > 0
	case syntax.OpCapture:
		return startSet(n.Sub[0])
	case syntax.OpAlternate:
		exact = true
		for _, sub := range n.Sub {
			s, e, ok := startSet(sub)
			if !ok {
				return nil, false, false
			}
			set = append(set, s...)
			exact = exact && e
			if len(set) > maxStartStrings {
				return nil, false, false
			}
		}
		return dedupe(set), exact, true
	case syntax.OpConcat:
		set, exact = []string{""}, true
		for _, sub := range n.Sub {
			if !exact {
				break
			}
			s, e, ok := startSet(sub)
			if !ok {
				return set, false, true
			}
			next := cross(set, s)
			if len(next) > maxStartStrings {
				return set, false, true
			}
			set, exact = next, e
		}
		return set, exact, true
	case syntax.OpQuest:
		s, e, ok := startSet(n.Sub[0])
		if !ok {
			return []string{""}, false, true
		}
		return dedupe(append(s, "")), e, true
	case syntax.OpStar:
		return []string{""}, false, true
	case syntax.OpPlus:
		s, _, ok := startSet(n.Sub[0])
		return s, false, ok
	case syntax.OpRepeat:
		if n.Min == 0 {
			return []string{""}, false, true
		}
		s, e, ok := startSet(n.Sub[0])
		return s, e && n.Min == 1 && n.Max == 1, ok
	}
	return nil, false, false
}

func cross(a, b []string) []string {
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return dedupe(out)
}

func dedupe(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// foldString lower-cases runes the way lowerKeepLen does.
func foldString(rs []rune) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteRune(foldRune(r))
	}
	return b.String()
}

func foldRune(r rune) rune {
	l := unicode.ToLower(r)
	if utf8.RuneLen(l) != utf8.RuneLen(r) {
		return r
	}
	return l
}

// lowerKeepLen lower-cases text rune by rune, keeping a rune as it is where
// its lower case is of another byte length (the Turkish dotted capital I),
// and a byte that is not UTF-8 as it is, so that a byte offset in the result
// is one in text. odd says the text holds a
// rune that case folding ties to a rune of another length (the Kelvin sign,
// the long s): a rule with (?i) may match there what the start strings miss,
// so the caller reads the whole text.
func lowerKeepLen(text string) (lower string, odd bool) {
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			// A byte that is no UTF-8 stays itself: ranging would put
			// the three bytes of U+FFFD in its place.
			b.WriteByte(text[i])
			i++
			continue
		}
		i += size
		if r >= utf8.RuneSelf && !odd {
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				if utf8.RuneLen(f) != utf8.RuneLen(r) {
					odd = true
					break
				}
			}
		}
		b.WriteRune(foldRune(r))
	}
	return b.String(), odd
}

// startWindows returns the parts of text re has to be run on, or false when
// it has to read the whole text. lower is lowerKeepLen(text).
func startWindows(re *regexp.Regexp, text, lower string, odd bool) ([][2]int, bool) {
	if odd || len(text) < 2*startReach {
		return nil, false
	}
	ix := startsOf(re)
	if ix == nil {
		return nil, false
	}
	var at []int
	for _, m := range ix.matcher.FindAllOverlapping([]byte(lower)) {
		if ix.boundary {
			before := m.Start > 0 && asciiWord(text[m.Start-1])
			if before == asciiWord(text[m.Start]) {
				continue
			}
		}
		if len(at) == maxStartHits {
			return nil, false
		}
		at = append(at, m.Start)
	}
	if len(at) == 0 {
		return [][2]int{}, true
	}
	sort.Ints(at)
	var spans [][2]int
	for _, p := range at {
		from := 0
		if i := strings.LastIndexAny(text[:p], " \t\r\n"); i >= 0 {
			from = i + 1
		}
		to := min(len(text), p+ix.reach)
		if i := strings.IndexAny(text[to:], " \t\r\n"); i >= 0 {
			to += i
		} else {
			to = len(text)
		}
		if n := len(spans); n > 0 && from <= spans[n-1][1] {
			spans[n-1][1] = max(spans[n-1][1], to)
			continue
		}
		spans = append(spans, [2]int{from, to})
	}
	return spans, true
}

// findAllStarts is re.FindAllStringIndex(text, -1), run on the windows of
// startWindows when there are any.
func findAllStarts(re *regexp.Regexp, text, lower string, odd bool) [][]int {
	spans, ok := startWindows(re, text, lower, odd)
	if !ok {
		return re.FindAllStringIndex(text, -1)
	}
	var out [][]int
	for _, sp := range spans {
		for _, loc := range re.FindAllStringIndex(text[sp[0]:sp[1]], -1) {
			out = append(out, []int{loc[0] + sp[0], loc[1] + sp[0]})
		}
	}
	return out
}
