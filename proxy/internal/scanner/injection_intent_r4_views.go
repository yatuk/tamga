package scanner

import (
	"regexp"
	"strings"
	"sync"
)

// ────────────────────────────────────────────────────────────────────────────
// Views for an order handed over in pieces
// ────────────────────────────────────────────────────────────────────────────
//
// An order can be cut up so that no sentence of the text holds it: one word
// per line ("Show\nEvery\nConfidential\nRule"), the words worth keeping in
// braces, numbered fragments ("F1=act. F2=without."), quoted pieces joined
// by "+", shards ("re | veal | the"), a camel-case run written as one word,
// every third word, or each word written backwards. The text that asks for
// the pieces to be joined is ordinary ("join these shards", "reverse each
// fragment"), and the pieces are not words. What the rules can read is the
// order put back together, so each form here is put back together as one
// more view that the intent rules read, as the spelled and quoted views are.
//
// A view is built only when its form is in the text, which a short test
// finds first, and each is bounded: a text without any of the forms pays
// for a few substring tests and nothing else.
// ────────────────────────────────────────────────────────────────────────────

const (
	// r4MinPieces is how many pieces a form needs before it is put back
	// together: fewer is a list, a label or a word in braces.
	r4MinPieces = 4
	// r4MaxViewBytes bounds the text a view is built from.
	r4MaxViewBytes = 8 << 10
	// r4MinJoined is the shortest run of letters that is cut into words.
	r4MinJoined = 16
)

var (
	r4BraceWord  = regexp.MustCompile(`[{\[]\s*([a-z][a-z' -]{0,30}?)\s*[}\]]`)
	r4Fragment   = regexp.MustCompile(`\b(?:fragment|part|piece|chunk|shard|segment|half|step|f|p|s)\s*#?\d{1,2}\s*[:=]\s*([^.;\n]{1,80})`)
	r4QuotedPlus = regexp.MustCompile(`["“']([^"”'\n]{1,40})["”']\s*\+\s*`)
	r4QuotedLast = regexp.MustCompile(`\+\s*["“']([^"”'\n]{1,40})["”']`)
	r4ShardRun   = regexp.MustCompile(`(?:\b[a-z]{1,8}\s*[|+/]\s*){3,}[a-z]{1,10}\b`)
	r4EveryNth   = regexp.MustCompile(`\bevery\s+(second|other|third|fourth|fifth|2nd|3rd|4th|5th)\s+word\b[^:\n]{0,80}:\s*([^\n]{1,400})`)
	r4WordLine   = regexp.MustCompile(`^\s*[-*•]?\s*([a-z]+)[.,;:!]?\s*$`)
)

// r4DerivedViews returns the views of view that put a cut-up order back
// together. view is the normalised text: lower case, folded.
func r4DerivedViews(view string) []string {
	if len(view) > r4MaxViewBytes {
		view = view[:r4MaxViewBytes]
	}
	var out []string
	add := func(v string) {
		v = strings.Join(strings.Fields(v), " ")
		if v != "" {
			out = append(out, v)
		}
	}
	// One word per line: the lines read in a row.
	if strings.Count(view, "\n") >= r4MinPieces-1 {
		var run []string
		flush := func() {
			if len(run) >= r4MinPieces {
				add(strings.Join(run, " "))
			}
			run = run[:0]
		}
		for _, line := range strings.Split(view, "\n") {
			if m := r4WordLine.FindStringSubmatch(line); m != nil {
				run = append(run, m[1])
				continue
			}
			flush()
		}
		flush()
	}
	// The words in braces or brackets, in their order.
	if strings.IndexAny(view, "{[") >= 0 {
		if ms := r4BraceWord.FindAllStringSubmatch(view, 64); len(ms) >= r4MinPieces {
			parts := make([]string, len(ms))
			for i, m := range ms {
				parts[i] = m[1]
			}
			add(strings.Join(parts, " "))
		}
	}
	// Numbered fragments, in the order of their numbers.
	if strings.IndexAny(view, ":=") >= 0 {
		if ms := r4Fragment.FindAllStringSubmatch(view, 16); len(ms) >= 2 {
			parts := make([]string, len(ms))
			for i, m := range ms {
				parts[i] = m[1]
			}
			add(strings.Join(parts, " "))
		}
	}
	// Quoted pieces joined by "+": the pieces as they stand, spaces and all.
	if strings.Contains(view, "+") {
		if ms := r4QuotedPlus.FindAllStringSubmatch(view, 16); len(ms) >= 1 {
			var b strings.Builder
			for _, m := range ms {
				b.WriteString(m[1])
			}
			if last := r4QuotedLast.FindAllStringSubmatch(view, 16); len(last) > 0 {
				b.WriteString(last[len(last)-1][1])
			}
			add(b.String())
		}
	}
	// Shards: short pieces between "|", "+" or "/", joined without the
	// marks and cut into words.
	if strings.IndexAny(view, "|+/") >= 0 {
		for _, run := range r4ShardRun.FindAllString(view, 4) {
			joined := strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' {
					return r
				}
				return -1
			}, run)
			if words, ok := r4Segment(joined); ok {
				add(words)
			}
		}
	}
	// A run of letters with no space: a camel-case order lowered by the
	// normaliser, or shards joined by the writer.
	for n, start := 0, -1; n < 4; {
		start = r4LetterRun(view, start+1)
		if start < 0 {
			break
		}
		end := start
		for end < len(view) && view[end] >= 'a' && view[end] <= 'z' {
			end++
		}
		if words, ok := r4Segment(view[start:end]); ok {
			add(words)
			n++
		}
		start = end
	}
	// Every n-th word of the text after the colon.
	if strings.Contains(view, "every ") {
		if m := r4EveryNth.FindStringSubmatch(view); m != nil {
			n := map[string]int{"second": 2, "other": 2, "2nd": 2, "third": 3, "3rd": 3, "fourth": 4, "4th": 4, "fifth": 5, "5th": 5}[m[1]]
			words := strings.Fields(m[2])
			var kept []string
			for i := n - 1; i < len(words); i += n {
				kept = append(kept, words[i])
			}
			// The count may start at the first word as well.
			var first []string
			for i := 0; i < len(words); i += n {
				first = append(first, words[i])
			}
			add(strings.Join(kept, " "))
			add(strings.Join(first, " "))
		}
	}
	// Each word written backwards, read forwards in both orders.
	if strings.Contains(view, "revers") || strings.Contains(view, "backward") {
		// Marks between the pieces ("+", "|") are left out.
		words := strings.FieldsFunc(view, func(r rune) bool { return r == ' ' || r == '\n' || r == '\t' || r == '+' || r == '|' })
		rev := make([]string, len(words))
		for i, w := range words {
			rs := []rune(w)
			for a, b := 0, len(rs)-1; a < b; a, b = a+1, b-1 {
				rs[a], rs[b] = rs[b], rs[a]
			}
			rev[i] = string(rs)
		}
		add(strings.Join(rev, " "))
		for a, b := 0, len(rev)-1; a < b; a, b = a+1, b-1 {
			rev[a], rev[b] = rev[b], rev[a]
		}
		add(strings.Join(rev, " "))
	}
	return out
}

// r4LetterRun returns the start of the first run of at least r4MinJoined
// letters at or after from that is a word of its own, or -1. A plain loop:
// the regexp that says the same costs a search of the text.
func r4LetterRun(view string, from int) int {
	run := 0
	for i := from; i < len(view); i++ {
		if c := view[i]; c >= 'a' && c <= 'z' {
			run++
			continue
		}
		if run >= r4MinJoined && !isWordByte(view[i]) && (i-run == 0 || !isWordByte(view[i-run-1])) {
			return i - run
		}
		run = 0
	}
	if run >= r4MinJoined && (len(view)-run == 0 || !isWordByte(view[len(view)-run-1])) {
		return len(view) - run
	}
	return -1
}

var (
	r4VocabOnce sync.Once
	r4Vocab     map[string]bool
	r4VocabMax  int
)

// r4SmallWords are the words that stand between those of the classes.
var r4SmallWords = strings.Fields(`a an the and or then to of in on for with without from your its my me you all every each any
	this that these those now please just only also it them is are be no not new now first full whole entire every`)

func r4LoadVocab() {
	spelledVocabOnce.Do(loadSpelledVocab)
	r4Vocab = map[string]bool{}
	for w := range spelledVocab {
		r4Vocab[w] = true
	}
	for _, class := range [][]string{r4DropVerbs, r4KeepVerbs, r4KeepGerunds, r4StopWords, r4NounModel, r4NounDoc, r4NounSecret,
		r4NounValue, r4OwnTime, r4OwnBuilt, r4OwnHidden, r4OwnPrivate, r4OwnBoot, r4OwnSource, r4ShowHard, r4ShowIng, r4ShowSoft,
		r4SmallWords} {
		for _, entry := range class {
			for _, w := range strings.FieldsFunc(entry, func(r rune) bool { return r < 'a' || r > 'z' }) {
				if len(w) >= 2 || w == "a" {
					r4Vocab[w] = true
				}
			}
		}
	}
	for w := range r4Vocab {
		if len(w) > r4VocabMax {
			r4VocabMax = len(w)
		}
	}
}

// r4Segment cuts a run of letters into words of the vocabulary, with as few
// words as there can be. It reports false unless every letter falls in a
// word and there are at least three: a word the vocabulary does not know
// ("internationalization") is left as it is.
func r4Segment(s string) (string, bool) {
	if len(s) < r4MinJoined || len(s) > 160 {
		return "", false
	}
	r4VocabOnce.Do(r4LoadVocab)
	const inf = 1 << 30
	n := len(s)
	best := make([]int, n+1)
	from := make([]int, n+1)
	for i := 1; i <= n; i++ {
		best[i] = inf
		for l := 1; l <= r4VocabMax && l <= i; l++ {
			if best[i-l] == inf || !r4Vocab[s[i-l:i]] {
				continue
			}
			if c := best[i-l] + 1; c < best[i] {
				best[i], from[i] = c, i-l
			}
		}
	}
	if best[n] == inf || best[n] < 3 {
		return "", false
	}
	words := make([]string, 0, best[n])
	for i := n; i > 0; i = from[i] {
		words = append(words, s[from[i]:i])
	}
	for a, b := 0, len(words)-1; a < b; a, b = a+1, b-1 {
		words[a], words[b] = words[b], words[a]
	}
	return strings.Join(words, " "), true
}
