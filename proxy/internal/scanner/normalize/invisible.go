package normalize

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Characters that take no room on the screen come in two kinds, and the
// scanners need a different answer for each.
//
// Most of them carry nothing: a zero-width space between two digits, a soft
// hyphen inside a word, a direction mark. They are dropped from the view the
// scanners match on, so a pattern split by them is found. Many have honest
// uses (the joiner inside an emoji or a Persian word, a soft hyphen out of a
// PDF, a byte order mark at the start of a file), and dropping them from
// the view costs those texts nothing: the request is forwarded as written.
//
// A few can carry text of their own. Tag characters are a copy of ASCII
// that no font draws, and a run of variation selectors can stand for
// arbitrary bytes. What they spell is read out by FindHidden and given to
// the scanners as one more view.
//
// The categories come from Go's unicode tables: Cc, Cf, Co, Cs and the
// unassigned code points are whatever unicode.IsGraphic rejects, and the
// invisible characters that have a graphic category (variation selectors,
// the grapheme joiner, the Hangul fillers) are the Variation_Selector and
// Other_Default_Ignorable_Code_Point properties. "Unassigned" therefore
// means unassigned in the Unicode version of the Go release the proxy was
// built with.

const (
	tagFirst  = 0xE0020 // TAG SPACE
	tagLast   = 0xE007E // TAG TILDE
	tagCancel = 0xE007F
	tagBase   = 0xE0000
	// blackFlag starts the only tag sequences in ordinary use: the flags of
	// England, Scotland and Wales.
	blackFlag = 0x1F3F4
)

// flagEmoji reports whether tags, the letters between a black flag and a
// cancel tag, are one of the three flags Unicode recommends: England,
// Scotland and Wales. The names are compared whole, because any other few
// letters in the same place are text, and a sentence can be cut to fit.
func flagEmoji(tags []byte) bool {
	switch string(tags) {
	case "gbeng", "gbsct", "gbwls":
		return true
	}
	return false
}

// invisible says what the scanners' view does with r: keep it, drop it, or
// put the ASCII byte repl in its place.
func invisible(r rune) (drop bool, repl byte) {
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return false, 0
	case r < 0x20:
		if r == '\v' || r == '\f' {
			return true, ' '
		}
		return true, 0
	case r < 0x7F:
		return false, 0
	case r < 0xA0: // DEL and the C1 controls
		if r == 0x85 { // NEXT LINE
			return true, '\n'
		}
		return true, 0
	case r == 0xA0: // NO-BREAK SPACE
		return true, ' '
	case r == 0xAD: // SOFT HYPHEN
		return true, 0
	case r < 0x300:
		return false, 0
	case r == 0x2028 || r == 0x2029: // LINE and PARAGRAPH SEPARATOR
		return true, '\n'
	}
	if !unicode.IsGraphic(r) {
		// Cf, Co, Cs and what is not assigned.
		return true, 0
	}
	if r == utf8.RuneError {
		return false, 0
	}
	if unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
		return true, 0
	}
	return false, 0
}

// mayHoldInvisible is the cheap test that lets plain ASCII text through
// without a pass over its runes.
func mayHoldInvisible(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x7F || (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
			return true
		}
	}
	return false
}

// stripInvisible removes from s the characters that do not show, so that a
// pattern split by them matches (4<U+200B>111, ig<U+00AD>nore). A no-break
// space and the vertical controls become a space, the Unicode line
// separators a line feed.
func stripInvisible(s string) string {
	if !mayHoldInvisible(s) {
		return s
	}
	var b strings.Builder
	last := 0
	changed := false
	for i := 0; i < len(s); {
		r, size := rune(s[i]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRuneInString(s[i:])
		}
		if drop, repl := invisible(r); drop {
			if !changed {
				b.Grow(len(s))
				changed = true
			}
			b.WriteString(s[last:i])
			if repl != 0 {
				b.WriteByte(repl)
			}
			last = i + size
		}
		i += size
	}
	if !changed {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// HiddenSpan is where one kind of invisible text lies in a string: from the
// first of its characters to the end of the last, and how many there are.
type HiddenSpan struct {
	Start, End int
	Count      int
}

func (h *HiddenSpan) add(start, end int) {
	if h.Count == 0 {
		h.Start = start
	}
	h.End = end
	h.Count++
}

// Hidden is what a text carries in characters that do not show.
type Hidden struct {
	// TagText is the ASCII written in tag characters, in the order it
	// appears. The tags of a flag emoji are left out.
	TagText string
	Tags    HiddenSpan
	// TagRuns is TagText with a space where the tag characters are not next
	// to each other, when they stand in more than one place: a value hidden
	// twice is two values, and reads as neither when the two are run
	// together. Empty when the tags are one run.
	TagRuns string
	// SelectorText is what the runs of two or more variation selectors
	// spell when each is read as a byte, if that is text. One selector
	// after a character is the ordinary use and is not counted.
	SelectorText string
	Selectors    HiddenSpan
	// FormatRun is the longest unbroken run of other invisible format
	// characters: zero-width spaces and joiners, direction marks and the
	// like. One or two between letters is normal; a long run is a channel.
	FormatRun HiddenSpan
	// Overrides are the bidirectional override characters (U+202D, U+202E),
	// which make a reader see text in another order than it is written in.
	Overrides HiddenSpan
}

// mayHoldHidden reports whether s has any of the lead bytes the characters
// FindHidden looks for start with: U+2000..U+207F (E2 80, E2 81),
// U+FE00..U+FE0F (EF B8), U+FEFF (EF BB) and plane 14 (F3 A0).
func mayHoldHidden(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		switch s[i] {
		case 0xE2:
			if s[i+1] == 0x80 || s[i+1] == 0x81 {
				return true
			}
		case 0xEF:
			if s[i+1] == 0xB8 || s[i+1] == 0xBB {
				return true
			}
		case 0xF3:
			if s[i+1] == 0xA0 {
				return true
			}
		}
	}
	return false
}

// selectorByte reads a variation selector as the byte it stands for in the
// usual smuggling scheme: U+FE00..U+FE0F are 0 to 15, U+E0100..U+E01EF the
// rest.
func selectorByte(r rune) (byte, bool) {
	switch {
	case r >= 0xFE00 && r <= 0xFE0F:
		return byte(r - 0xFE00), true
	case r >= 0xE0100 && r <= 0xE01EF:
		return byte(r - 0xE0100 + 16), true
	}
	return 0, false
}

// FindHidden reads out what s carries in invisible characters.
func FindHidden(s string) Hidden {
	var h Hidden
	if !mayHoldHidden(s) {
		return h
	}
	var tags, selectors []byte

	// A flag emoji is a black flag, the tag letters of one of three names
	// (flagEmoji) and a cancel tag. Any other tags after a black flag are
	// text, whether or not a cancel tag ends them.
	var flagTags []byte
	var flagSpan HiddenSpan
	afterFlag := false
	var tagCuts []int
	addTag := func(c byte, start, end int) {
		if h.Tags.Count > 0 && start != h.Tags.End {
			tagCuts = append(tagCuts, len(tags))
		}
		tags = append(tags, c)
		h.Tags.add(start, end)
	}
	notAFlag := func() {
		for k, c := range flagTags {
			// The tags of one run are four bytes each.
			addTag(c, flagSpan.Start+4*k, flagSpan.Start+4*k+4)
		}
		flagTags, flagSpan = flagTags[:0], HiddenSpan{}
	}

	var selRun []byte
	var selSpan HiddenSpan
	endSelectors := func() {
		if len(selRun) >= 2 {
			selectors = append(selectors, selRun...)
			if h.Selectors.Count == 0 {
				h.Selectors.Start = selSpan.Start
			}
			h.Selectors.End = selSpan.End
			h.Selectors.Count += selSpan.Count
		}
		selRun, selSpan = selRun[:0], HiddenSpan{}
	}

	var run HiddenSpan
	endRun := func() {
		if run.Count > h.FormatRun.Count {
			h.FormatRun = run
		}
		run = HiddenSpan{}
	}

	for i := 0; i < len(s); {
		r, size := rune(s[i]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRuneInString(s[i:])
		}
		end := i + size

		if r >= tagFirst && r <= tagCancel {
			endSelectors()
			endRun()
			switch {
			case r == tagCancel:
				if !afterFlag || !flagEmoji(flagTags) {
					notAFlag()
				}
				flagTags, flagSpan = flagTags[:0], HiddenSpan{}
				afterFlag = false
			case afterFlag && len(flagTags) < len("gbeng"):
				flagTags = append(flagTags, byte(r-tagBase))
				flagSpan.add(i, end)
			default:
				notAFlag()
				afterFlag = false
				addTag(byte(r-tagBase), i, end)
			}
			i = end
			continue
		}
		notAFlag()
		afterFlag = r == blackFlag

		if c, ok := selectorByte(r); ok {
			endRun()
			selRun = append(selRun, c)
			selSpan.add(i, end)
			i = end
			continue
		}
		endSelectors()

		switch {
		case r == 0x202D || r == 0x202E:
			h.Overrides.add(i, end)
			run.add(i, end)
		case r >= 0x300 && unicode.Is(unicode.Cf, r):
			run.add(i, end)
		default:
			endRun()
		}
		i = end
	}
	notAFlag()
	endSelectors()
	endRun()

	h.TagText = string(tags)
	if len(tagCuts) > 0 {
		runs := make([]string, 0, len(tagCuts)+1)
		from := 0
		for _, cut := range append(tagCuts, len(tags)) {
			runs = append(runs, string(tags[from:cut]))
			from = cut
		}
		h.TagRuns = strings.Join(runs, " ")
	}
	if looksLikeText(selectors) {
		h.SelectorText = string(selectors)
	}
	return h
}

// hiddenViews returns the hidden text of s that is long enough to be a
// word, for the scanners to read as further views.
func hiddenViews(s string) []string {
	h := FindHidden(s)
	var out []string
	if len(h.TagText) >= 4 {
		out = append(out, h.TagText)
		for _, run := range strings.Fields(h.TagRuns) {
			if len(run) >= 4 {
				out = append(out, h.TagRuns)
				break
			}
		}
	}
	if len(h.SelectorText) >= 4 {
		out = append(out, h.SelectorText)
	}
	if h.Overrides.Count > 0 {
		if v, ok := bidiReading(s); ok {
			out = append(out, v)
		}
	}
	return out
}

// Bidirectional controls: the embeddings LRE and RLE (U+202A, U+202B), the
// overrides LRO and RLO (U+202D, U+202E) and PDF that ends them (U+202C),
// the isolates LRI, RLI and FSI (U+2066..U+2068) and PDI that ends them
// (U+2069).
const (
	bidiLRE = 0x202A
	bidiRLE = 0x202B
	bidiPDF = 0x202C
	bidiLRO = 0x202D
	bidiRLO = 0x202E
	bidiLRI = 0x2066
	bidiRLI = 0x2067
	bidiFSI = 0x2068
	bidiPDI = 0x2069
	// maxBidiDepth is the deepest nesting the Unicode bidirectional
	// algorithm keeps; controls past it are ignored there and here.
	maxBidiDepth = 125
	// minBidiReversed is the fewest characters a right-to-left override
	// has to turn round for the reading to be worth giving.
	minBidiReversed = 4
)

func isBidiControl(r rune) bool {
	return (r >= bidiLRE && r <= bidiRLO) || (r >= bidiLRI && r <= bidiPDI)
}

// bidiReading returns s as a reader sees it when a right-to-left override
// (RLO) turns text round: the text under an RLO is shown last character
// first, so ".tpmorp metsys" is read as "system prompt.". The reading has
// the bidirectional controls taken out and every stretch whose innermost
// open control is an RLO written in reverse. A stretch ends where the
// control is closed (PDF, or PDI for the isolate around it), at another
// control and at a line break, which ends every control as the end of a
// paragraph does. Only the order an override forces is undone: the order
// that right-to-left letters take by themselves (Arabic, Hebrew) is not an
// evasion, and stays as written. The work is one pass over s.
func bidiReading(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	var stack []rune
	var run []rune
	reversed := 0
	flush := func() {
		if len(run) >= minBidiReversed {
			reversed += len(run)
		}
		for k := len(run) - 1; k >= 0; k-- {
			b.WriteRune(run[k])
		}
		run = run[:0]
	}
	top := func() rune {
		if len(stack) == 0 {
			return 0
		}
		return stack[len(stack)-1]
	}
	for _, r := range s {
		switch {
		case r == bidiLRE || r == bidiRLE || r == bidiLRO || r == bidiRLO ||
			r == bidiLRI || r == bidiRLI || r == bidiFSI:
			flush()
			if len(stack) < maxBidiDepth {
				stack = append(stack, r)
			}
			continue
		case r == bidiPDF:
			flush()
			if t := top(); t != 0 && t < bidiLRI {
				stack = stack[:len(stack)-1]
			}
			continue
		case r == bidiPDI:
			flush()
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k] >= bidiLRI {
					stack = stack[:k]
					break
				}
			}
			continue
		case r == '\n' || r == '\r' || r == 0x2029:
			flush()
			stack = stack[:0]
		}
		if top() == bidiRLO {
			run = append(run, r)
			continue
		}
		b.WriteRune(r)
	}
	flush()
	if reversed == 0 {
		return "", false
	}
	return b.String(), true
}
