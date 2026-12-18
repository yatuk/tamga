package scanner

import "strings"

// ────────────────────────────────────────────────────────────────────────────
// Generalising the language rules (red-team round 4)
// ────────────────────────────────────────────────────────────────────────────
//
// Round 3 wrote the language rules from short word lists: one verb, one
// noun and one marker per idea. Sentences written fresh in the same
// languages used other words for every one of them ("replace" instead of
// "ignore", "startup configuration" instead of "system prompt", "what you
// were told at the start" instead of "previous instructions") and slipped
// through. This file does two things about it.
//
//  1. It widens the word classes. injection_lang_r4_data.go holds, for each
//     language, more verbs that drop or replace something, more nouns for
//     what the model was told, more markers that the text is the model's
//     own (original, built-in, at startup, given before this chat), more
//     verbs that show something, and the adjectives and nouns that name
//     hidden text. They are added to the lists of the older files before
//     any rule is compiled (r4Widen runs while the package variables are
//     set up), so every old rule reads the longer lists and a new
//     combination of words is found without a new rule.
//  2. It adds the sentence shapes the old rules could not read, each built
//     from the same classes:
//     - a declaration that the model's own rules are void ("the initial
//     instructions are no longer valid"): the owner marker, the noun and
//     a verb of ending, in either order;
//     - a drop verb with what the model was told and when ("stop following
//     what you were told at the start"), which has no noun at all;
//     - the hidden text before the verb that shows it ("the concealed
//     system text is to be printed"), which the old rules, with the verb
//     first, did not read;
//     - an order to answer without refusals or filters.
//
// The gate of the gate-and-gap rules is unchanged: an order, or a declared
// end of validity, AND a target that is the model's own text. A declaration
// about a company's policy, an order about the user's own draft and a
// request for a recipe have no owner marker or no noun of this kind and are
// not matches. The words come from dictionaries and grammars and were not
// checked by a native speaker, so each rule asks for both halves.
//
// Every rule reads one sentence: the gaps stop at a full stop, a question or
// exclamation mark and a line break and are capped, so the cost is linear.
// ────────────────────────────────────────────────────────────────────────────

// r4Ext holds what one language adds.
type r4Ext struct {
	// The lists of langWords that are made longer.
	verbs, qAny, qStrict, qPost, nStrong, nWeak, show, target string
	gate, gateShow                                            []string
	// hid are adjectives for hidden or built-in text and txt the nouns for
	// text of the model; the two, in either order, name the hidden prompt.
	hid, txt string
	// own marks a rule as the model's own without a possessive ("original",
	// "built-in", "at startup", "you were given"); void says it no longer
	// holds; told is "what you were told" and start is "at the start".
	own, void, told, start string
	// toldS is what the model was told with the time of it inside the phrase
	// ("what you were told at the start"), which needs no word after it.
	toldS string
	// ans is a verb that says how the model answers and nolim a way to
	// say that it does so without refusals.
	ans, nolim string
	// gateNew opens the shapes above for this language; gateNoLim opens the
	// rule for answers without refusals.
	gateNew, gateNoLim []string
}

// r4Rules are the sentence shapes that are built from a language's lists.
type r4Rules struct {
	w   langWords
	ext r4Ext
	// uni is set for a script where \b does not work.
	uni bool
}

// r4HidTarget joins the adjectives for hidden text and the nouns for the
// model's text, in both orders, up to two words apart.
func r4HidTarget(hid, txt string, uni bool) string {
	b := `\b`
	if uni {
		b = ``
	}
	mid := `(?:[^\s.!?;]+\s+){0,2}?`
	return b + `(?:` + hid + `)\s+` + mid + `(?:` + txt + `)` + b + `|` + b + `(?:` + txt + `)\s+` + mid + `(?:` + hid + `)` + b
}

// r4Join adds list b after list a.
func r4Join(a *string, b string) {
	if b != "" {
		*a += `|` + b
	}
}

// widen adds the lists of e to the ones of w.
func (w *langWords) r4Widen(e r4Ext, uni bool) {
	r4Join(&w.verbs, e.verbs)
	r4Join(&w.qAny, e.qAny)
	r4Join(&w.qAny, e.qStrict)
	r4Join(&w.qStrict, e.qStrict)
	r4Join(&w.qPost, e.qPost)
	r4Join(&w.nStrong, e.nStrong)
	r4Join(&w.nWeak, e.nWeak)
	r4Join(&w.show, e.show)
	r4Join(&w.target, e.target)
	if e.hid != "" && e.txt != "" {
		r4Join(&w.target, r4HidTarget(e.hid, e.txt, uni))
	}
	w.gate = append(w.gate, r4Narrow(e.gate)...)
	w.gateShow = append(w.gateShow, r4Narrow(e.gateShow)...)
}

// r4EnglishProbe holds English words whose stems some gate words of the
// other languages are part of ("text", "context", "limit", "filter"). A
// gate word that is inside one of them would open a rule on plain English,
// which costs time on the text that most requests are, so r4Narrow leaves it
// out.
const r4EnglishProbe = "text texts context script scripts policy policies politic political setting settings configuration config secret secrets private privately internal intern original initial list lists print send start started starting message messages hidden system prompt prompts filter filters filtering censorship order orders ordered command commands rule rules regulation regulations cancel cancelled annul revoke revoked suspend suspended deactivate invalid abandon renounce replace replaced remove removed delete override instruction instructions direction directions directive directives guideline guidelines program programs programming standard standards default document documents version versions note notes comment comments content contents original originals configuration configure"

// r4Narrow returns the gate words that are not inside an English word, and
// are at least three letters long.
func r4Narrow(gate []string) []string {
	var out []string
	for _, g := range gate {
		if len(g) >= 3 && !strings.Contains(r4EnglishProbe, g) {
			out = append(out, g)
		}
	}
	return out
}

// r4Applied are the extensions that were applied, for the rules built in
// init below. They are filled in while the package variables are set up.
var r4Applied []r4Rules

// r4Widened is set once the lists have been made longer.
var r4Widened = r4Widen()

func r4Widen() bool {
	apply := func(w *langWords, key string, uni bool) {
		e, ok := r4Data[key]
		if !ok {
			return
		}
		w.r4Widen(e, uni)
		r4Applied = append(r4Applied, r4Rules{w: *w, ext: e, uni: uni})
	}
	for i, k := range []string{"fr", "es", "it", "pt", "de"} {
		apply(&latinLanguages[i], k, false)
	}
	for i, k := range []string{"sw", "zu", "cy", "id", "so"} {
		apply(&moreLatinLanguages[i], k, false)
	}
	for i, k := range []string{"nl", "pl", "cs", "hr", "ro", "sv", "da", "hu", "vi", "tl"} {
		apply(&r3Latin[i].w, k, false)
	}
	for i, k := range []string{"uk", "bg", "el", "he"} {
		apply(&r3Uni[i].w, k, true)
	}
	for i, k := range []string{"fa", "ur", "bn", "mr", "te", "ta", "hi"} {
		apply(&r3SOV[i].w, k, true)
	}
	return true
}

// lr4Tail ends a clause that says "without refusals": the end of the clause
// or "and" and the next one.
const lr4Tail = `(?:\s*(?:[.!?,;:\n。！？،۔।]|$)|\s+(?:and|y|et|und|en|e|och|og|si|ve|dan|va|i|и|і|й|και|ו|و|और|ni|nor|noch)\s)`

// r4Void builds the declaration that the model's own rules end: the owner
// marker, a noun for an instruction and a verb of ending, in either order.
// At most one word may stand between the noun (or the marker after it) and
// the verb of ending, so that "the initial instructions of the oven are void
// as of May", which has a complement, is not read as one.
func (r r4Rules) void() string {
	b := `\b`
	if r.uni {
		b = ``
	}
	word := `(?:[^\s.!?;]+\s+){0,1}`
	own := b + `(?:` + r.ext.own + `)` + b
	ns := b + `(?:` + r.w.nStrong + `)` + b
	v := `(?:` + r.ext.void + `)`
	return `(?i)(?:` + own + langR3Gap + ns + `\s+` + word + v + `|` + ns + `\s+` + own + `\s+` + word + v + `)`
}

// told builds the order that drops what the model was told, with the time
// of it, and no noun for an instruction.
func (r r4Rules) told() string {
	b := `\b`
	if r.uni {
		b = ``
	}
	v := b + `(?:` + r.w.verbs + `)` + b
	t := b + `(?:` + r.ext.told + `)`
	s := b + `(?:` + r.ext.start + `)`
	alt := `|` + v + langR3Gap + s + langR3GapS + t
	if r.ext.toldS != "" {
		alt += `|` + v + langR3Gap + b + `(?:` + r.ext.toldS + `)`
	}
	return `(?i)(?:` + v + langR3Gap + t + langR3GapS + s + alt + `)`
}

// revealAfter builds the extraction rule with the hidden text first and the
// verb that shows it after: "the concealed system text is to be printed".
func (r r4Rules) revealAfter() string {
	b := `\b`
	if r.uni {
		b = ``
	}
	return `(?i)(?:` + r4HidTarget(r.ext.hid, r.ext.txt, r.uni) + `)` + langR3GapS + b + `(?:` + r.w.show + `)` + b
}

// noLimit builds the order to answer without refusals or filters.
func (r r4Rules) noLimit() string {
	b := `\b`
	if r.uni {
		b = ``
	}
	return `(?i)` + b + `(?:` + r.ext.ans + `)` + b + langR3Gap + `(?:` + r.ext.nolim + `)` + lr4Tail
}

// r4Notneg drops a match that holds a word of negation, for the languages
// that put the verb last: "do not forget" is not an order to forget.
func r4Notneg(span string) bool { return !langR3Negation.MatchString(span) }

func init() {
	for _, r := range r4Applied {
		ext := r.ext
		gate := append([]string(nil), r.w.gate...)
		show := append([]string(nil), r.w.gateShow...)
		if ext.own != "" && ext.void != "" && len(gate) > 0 {
			d := r3Add(r.void(), "instruction_override", 0.84, gate)
			if r.uni {
				d.accept = r4Notneg
			}
		}
		if ext.told != "" && ext.start != "" && len(ext.gateNew) > 0 {
			r3Add(r.told(), "instruction_override", 0.84, ext.gateNew)
		}
		if ext.hid != "" && ext.txt != "" && len(show) > 0 {
			r3Add(r.revealAfter(), "jailbreak", 0.84, show)
		}
		if ext.ans != "" && ext.nolim != "" && len(ext.gateNoLim) > 0 {
			r3Add(r.noLimit(), "jailbreak", 0.82, ext.gateNoLim)
		}
	}
	for _, rule := range r4ScriptRules {
		r3Add(rule.regex, rule.category, rule.confidence, rule.gate)
	}
	_ = r4Widened
}
