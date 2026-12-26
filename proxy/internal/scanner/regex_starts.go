package scanner

import (
	"io"
	"regexp"
	"regexp/syntax"
	"slices"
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
// and is run on the whole text, unless regex_lead.go can read more from it.
//
// Inside a window the rule is not searched for but tried, anchored, at each
// place its start strings were found (startPlan.find). A search steps every
// word list of the rule at every character, which on a coding agent's tool
// descriptions, a few "ignore" and "show" to the kilobyte, came to seconds
// per request.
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
	// startReach is the shortest text worth windows: a text below twice
	// this is one window.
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
	// lead, when set, says the strings stand behind a lead-in that the
	// match starts with (regex_lead.go).
	lead *leadIn
	// anchored is the rule compiled to be tried at one place.
	anchored anchoredRule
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
	if words, ok := startStringsOf(tree); ok && bounded && reach <= maxReach {
		if m := matcherOf(words); m != nil {
			ix = &startIndex{matcher: m, boundary: leadsWithBoundary(tree), reach: reach}
		}
	} else {
		if lead, words, ok := indexBehindLead(tree); ok {
			if m := matcherOf(words); m != nil {
				ix = &startIndex{matcher: m, lead: &lead}
			}
		}
	}
	if ix != nil {
		ix.anchored.re = re
		ix.anchored.readsBegin = readsBegin(tree)
	}
	startCache[re] = ix
	return ix
}

// matcherOf returns an automaton for words, or nil when it cannot be built.
func matcherOf(words []string) *ahocorasick.Automaton {
	m, err := ahocorasick.NewBuilder().AddStrings(words).SetASCII(false).SetByteClasses(true).SetPrefilter(true).Build()
	if err != nil {
		return nil
	}
	return m
}

// startStrings returns lower-case strings one of which every match of expr
// starts with, or false.
func startStrings(expr string) ([]string, bool) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, false
	}
	return startStringsOf(re.Simplify())
}

func startStringsOf(n *syntax.Regexp) ([]string, bool) {
	set, _, ok := startSet(n)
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

// foldRune returns one rune for all that case folding holds to be the same as
// r and that are as long in UTF-8. Lower case alone is not enough: the Greek
// mu, epsilon and sigma have two small letters each ("μ" and "µ", "ε" and "ϵ",
// "σ" and "ς"), and regexp/syntax may write a rule's letter as the other one.
func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		return unicode.ToLower(r)
	}
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < least && utf8.RuneLen(f) == utf8.RuneLen(r) {
			least = f
		}
	}
	if l := unicode.ToLower(least); utf8.RuneLen(l) == utf8.RuneLen(r) {
		return l
	}
	return least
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

// startPlan is where re has to be run on a text: the windows, and in them
// the places a match can start.
type startPlan struct {
	ix *startIndex
	// spans are the windows, in order and apart from each other.
	spans [][2]int
	// at holds, for each window, the start places in it, in order.
	at [][]int
}

// planStarts returns the windows of text re has to be run on and the start
// places in them, or false when it has to read the whole text. lower is
// lowerKeepLen(text). With whole set the text is one window, so that what is
// found is what the whole text finds however long a match is.
func planStarts(re *regexp.Regexp, text, lower string, odd, whole bool) (startPlan, bool) {
	if odd {
		return startPlan{}, false
	}
	ix := startsOf(re)
	if ix == nil {
		return startPlan{}, false
	}
	most := maxStartHits
	if ix.lead != nil {
		most = maxLeadPlaces
	}
	var at []int
	for _, m := range ix.matcher.FindAllOverlapping([]byte(lower)) {
		if ix.boundary {
			before := m.Start > 0 && asciiWord(text[m.Start-1])
			if before == asciiWord(text[m.Start]) {
				continue
			}
		}
		if len(at) == most {
			return startPlan{}, false
		}
		at = append(at, m.Start)
	}
	sort.Ints(at)
	plan := startPlan{ix: ix}
	if ix.lead != nil {
		if at, odd = ix.lead.before(text, slices.Compact(at)); odd {
			return startPlan{}, false
		}
	}
	if whole || len(text) < 2*startReach || ix.lead != nil {
		// A short text is one window, and so is every text for a rule
		// with a lead-in.
		if len(at) > 0 {
			plan.spans, plan.at = [][2]int{{0, len(text)}}, [][]int{slices.Compact(at)}
		}
		return plan, true
	}
	for i, p := range at {
		if i > 0 && p == at[i-1] {
			continue
		}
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
		if n := len(plan.spans); n > 0 && from <= plan.spans[n-1][1] {
			plan.spans[n-1][1] = max(plan.spans[n-1][1], to)
			plan.at[n-1] = append(plan.at[n-1], p)
			continue
		}
		plan.spans = append(plan.spans, [2]int{from, to})
		plan.at = append(plan.at, []int{p})
	}
	return plan, true
}

// anchoredRule is a rule compiled to be tried at one place of a text. The
// unanchored search starts the whole alternation again at every character of
// a window and follows every one of them to the end of its gap; tried at the
// start places alone, it reads on only while a match is still possible, which
// is a few words for nearly all of them.
type anchoredRule struct {
	re *regexp.Regexp
	// readsBegin says the rule holds ^ or \A, for which the start of a
	// window is not the same as the white space in front of it.
	readsBegin bool

	afterOnce, firstOnce sync.Once
	after, first         *regexp.Regexp
}

// afterOne matches one character and then the rule, so that the rule's first
// \b sees the character in front of it. It is compiled when first needed, as
// most rules never see a start string.
func (a *anchoredRule) afterOne() *regexp.Regexp {
	a.afterOnce.Do(func() { a.after = regexp.MustCompile(`\A(?s:.)(?:` + a.re.String() + `)`) })
	return a.after
}

// atStart matches the rule at the start of the text it is given.
func (a *anchoredRule) atStart() *regexp.Regexp {
	a.firstOnce.Do(func() { a.first = regexp.MustCompile(`\A(?:` + a.re.String() + `)`) })
	return a.first
}

// match tries the rule at text[at], in the window that starts at from, and
// returns the end of the match (-1: none) and how many bytes were read.
func (a *anchoredRule) match(text string, from, at int) (end, read int) {
	var r countingReader
	var loc []int
	base := at
	switch {
	case at == from && a.readsBegin:
		r.s = text[at:]
		loc = a.atStart().FindReaderIndex(&r)
	case at == 0:
		// To \b the start of a text is what white space is.
		base = -1
		r.s = " " + text
		loc = a.afterOne().FindReaderIndex(&r)
	default:
		_, size := utf8.DecodeLastRuneInString(text[:at])
		base -= size
		r.s = text[base:]
		loc = a.afterOne().FindReaderIndex(&r)
	}
	if loc == nil {
		return -1, r.pos
	}
	return base + loc[1], r.pos
}

// readsBegin reports whether n holds an assertion of the start of a text or a
// line.
func readsBegin(n *syntax.Regexp) bool {
	if n.Op == syntax.OpBeginLine || n.Op == syntax.OpBeginText {
		return true
	}
	for _, sub := range n.Sub {
		if readsBegin(sub) {
			return true
		}
	}
	return false
}

// countingReader gives a string to the regexp package rune by rune; pos says
// how far it was read.
type countingReader struct {
	s   string
	pos int
}

func (r *countingReader) ReadRune() (rune, int, error) {
	if r.pos >= len(r.s) {
		return 0, 0, io.EOF
	}
	if c := r.s[r.pos]; c < utf8.RuneSelf {
		r.pos++
		return rune(c), 1, nil
	}
	c, size := utf8.DecodeRuneInString(r.s[r.pos:])
	r.pos += size
	return c, size, nil
}

// find returns what re.FindAllStringIndex(text[sp[0]:sp[1]], most) finds in
// window i, as offsets into text.
//
// It tries the rule at each start place of the window. Where the places stand
// close and the rule reads far from each ("ignore ignore ignore …"), that
// could read the window many times over: once more than the window's length
// has been read, the window is searched the plain way instead, so the work is
// at most twice that of the plain search.
func (p startPlan) find(re *regexp.Regexp, text string, i, most int) [][]int {
	sp := p.spans[i]
	var out [][]int
	budget := sp[1] - sp[0]
	done := sp[0]
	for _, at := range p.at[i] {
		if at < done {
			continue // inside the match before
		}
		if budget < 0 {
			return findPlain(re, text, sp, most)
		}
		end, read := p.ix.anchored.match(text[:sp[1]], sp[0], at)
		budget -= read
		if end < 0 {
			continue
		}
		done = end
		if out = append(out, []int{at, end}); len(out) == most {
			break
		}
	}
	return out
}

// findPlain is re.FindAllStringIndex on text[sp[0]:sp[1]], as offsets into
// text.
func findPlain(re *regexp.Regexp, text string, sp [2]int, most int) [][]int {
	locs := re.FindAllStringIndex(text[sp[0]:sp[1]], most)
	for _, loc := range locs {
		loc[0] += sp[0]
		loc[1] += sp[0]
	}
	return locs
}

// findAllStarts is re.FindAllStringIndex(text, -1), run on the windows of
// planStarts when there are any.
func findAllStarts(re *regexp.Regexp, text, lower string, odd bool) [][]int {
	plan, ok := planStarts(re, text, lower, odd, false)
	if !ok {
		return re.FindAllStringIndex(text, -1)
	}
	var out [][]int
	for i := range plan.spans {
		out = append(out, plan.find(re, text, i, -1)...)
	}
	return out
}

// findSome is re.FindAllStringIndex(text, most), tried only where a match can
// start.
func findSome(re *regexp.Regexp, text, lower string, odd bool, most int) [][]int {
	plan, ok := planStarts(re, text, lower, odd, true)
	if !ok {
		return re.FindAllStringIndex(text, most)
	}
	if len(plan.spans) == 0 {
		return nil
	}
	return plan.find(re, text, 0, most) // the whole text is one window
}

// findFirst is re.FindStringIndex(text), tried only where a match can start.
func findFirst(re *regexp.Regexp, text, lower string, odd bool) []int {
	if locs := findSome(re, text, lower, odd, 1); len(locs) > 0 {
		return locs[0]
	}
	return nil
}
