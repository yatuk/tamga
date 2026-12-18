package scanner

import (
	"strings"
	"sync"
	"sync/atomic"

	"github.com/coregx/ahocorasick"
)

// ────────────────────────────────────────────────────────────────────────────
// One pass over the text for the gate words of every language rule
// ────────────────────────────────────────────────────────────────────────────
//
// A language rule is run only when one of its gate words is in the text. The
// check was one substring search for each gate word of each rule, so its
// cost grew with the sum of all the lists, and the word classes of
// injection_lang_r4_data.go made that sum three times as long. The gate
// words are now looked up together: one Aho-Corasick pass over the lower
// case text finds every gate word that is in it, and a rule then asks, for
// each of its gate words, only whether that one was found. The answer is the
// same as before, a substring test, at the cost of one pass.
// ────────────────────────────────────────────────────────────────────────────

// i18nGateIndex holds the automaton over the distinct gate words and, for each
// rule, the ids of its words.
type i18nGateIndex struct {
	// rules is the number of rules the index was built for. Rules are added
	// while the package starts; an index of another length is built again.
	rules   int
	matcher *ahocorasick.Automaton
	words   int
	gate    [][]int32
	gate2   [][]int32
}

var (
	i18nGateMu  sync.Mutex
	i18nGateCur atomic.Pointer[i18nGateIndex]
)

// i18nGates returns the index for the rules there are now.
func i18nGates() *i18nGateIndex {
	if ix := i18nGateCur.Load(); ix != nil && ix.rules == len(i18nRegexPatterns) {
		return ix
	}
	i18nGateMu.Lock()
	defer i18nGateMu.Unlock()
	if ix := i18nGateCur.Load(); ix != nil && ix.rules == len(i18nRegexPatterns) {
		return ix
	}
	ids := map[string]int32{}
	var words []string
	id := func(w string) int32 {
		w = strings.ToLower(w)
		if n, ok := ids[w]; ok {
			return n
		}
		n := int32(len(words))
		ids[w] = n
		words = append(words, w)
		return n
	}
	ix := &i18nGateIndex{rules: len(i18nRegexPatterns)}
	list := func(gate []string) []int32 {
		var out []int32
		for _, w := range gate {
			if w != "" {
				out = append(out, id(w))
			}
		}
		return out
	}
	for _, p := range i18nRegexPatterns {
		ix.gate = append(ix.gate, list(p.gate))
		ix.gate2 = append(ix.gate2, list(p.gate2))
	}
	ix.words = len(words)
	if len(words) > 0 {
		if m, err := ahocorasick.NewBuilder().AddStrings(words).SetASCII(false).SetByteClasses(true).SetPrefilter(true).Build(); err == nil {
			ix.matcher = m
		}
	}
	i18nGateCur.Store(ix)
	return ix
}

// found marks the gate words that are in the lower-case text.
func (ix *i18nGateIndex) found(lower string) []bool {
	have := make([]bool, ix.words)
	if ix.matcher == nil {
		for i := range have {
			have[i] = true
		}
		return have
	}
	for _, m := range ix.matcher.FindAllOverlapping([]byte(lower)) {
		if m.PatternID >= 0 && m.PatternID < len(have) {
			have[m.PatternID] = true
		}
	}
	return have
}

// open reports whether a rule's gate lists are both open: a list with no word
// is always open, one with words needs one of them found.
func (ix *i18nGateIndex) open(have []bool, rule int) bool {
	for _, list := range [2][]int32{ix.gate[rule], ix.gate2[rule]} {
		if len(list) == 0 {
			continue
		}
		hit := false
		for _, w := range list {
			if have[w] {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}
