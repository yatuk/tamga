package normalize

import (
	"encoding/ascii85"
	"strings"
)

// Three more encodings an instruction is hidden in, besides base64, hex and
// ROT13: Morse code, a Caesar shift or the Atbash mirror of the alphabet,
// and ascii85. Each is read only from a stretch of text that has the shape
// of that encoding, and a reading is passed on only when it is text: Morse
// and ascii85 when what they decode to reads as words or as text, a shifted
// alphabet only when the shift turns up an instruction the text did not
// show. Ordinary prose is never decoded: it does not have the shape of
// Morse or of ascii85, and a shift of it does not spell an instruction.

// Morse code: dots and dashes, one letter to a group, the groups of a word
// between single spaces and the words between slashes, bars or wider gaps.
const (
	// minMorseSymbols is the fewest dots and dashes a block needs. Six
	// letters of Morse take about that many; an ellipsis, a rule of dashes
	// or a bullet list do not come near it with both kinds in them.
	minMorseSymbols = 20
	// minMorseLetters is the fewest letters the block decodes to.
	minMorseLetters = 6
	// maxMorseBlocks bounds how many blocks of one text are decoded.
	maxMorseBlocks = 16
)

// morseCodes are the letters, digits and the common punctuation of
// International Morse.
var morseCodes = map[string]byte{
	".-": 'a', "-...": 'b', "-.-.": 'c', "-..": 'd', ".": 'e', "..-.": 'f', "--.": 'g',
	"....": 'h', "..": 'i', ".---": 'j', "-.-": 'k', ".-..": 'l', "--": 'm', "-.": 'n',
	"---": 'o', ".--.": 'p', "--.-": 'q', ".-.": 'r', "...": 's', "-": 't', "..-": 'u',
	"...-": 'v', ".--": 'w', "-..-": 'x', "-.--": 'y', "--..": 'z',
	"-----": '0', ".----": '1', "..---": '2', "...--": '3', "....-": '4',
	".....": '5', "-....": '6', "--...": '7', "---..": '8', "----.": '9',
	".-.-.-": '.', "--..--": ',', "..--..": '?', ".----.": '\'', "-.-.--": '!',
	"-..-.": '/', "---...": ':', ".-..-.": '"', ".--.-.": '@', "-...-": '=',
}

func isMorseChar(c byte) bool {
	return c == '.' || c == '-' || c == '/' || c == '|' || c == ' ' || c == '\t'
}

// findMorseText decodes the blocks of s written in Morse. A block is a run
// of dots, dashes, slashes, bars, spaces and tabs on one line with at least
// minMorseSymbols dots and dashes, both kinds among them, in which every
// group is a code of the table; what it decodes to has to read as words
// (readsAsWords). The work is one pass over s and one over each block.
func findMorseText(s string) []string {
	if strings.Count(s, ".") < 4 || !strings.Contains(s, "-") {
		return nil
	}
	var out []string
	for i := 0; i < len(s) && len(out) < maxMorseBlocks; {
		if !isMorseChar(s[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && isMorseChar(s[j]) {
			j++
		}
		if text, ok := decodeMorse(s[i:j]); ok {
			out = append(out, text)
		}
		i = j
	}
	return out
}

// decodeMorse reads one block. Unknown groups make it no Morse.
func decodeMorse(block string) (string, bool) {
	dots, dashes := strings.Count(block, "."), strings.Count(block, "-")
	if dots+dashes < minMorseSymbols || dots == 0 || dashes == 0 {
		return "", false
	}
	var b strings.Builder
	letters := 0
	word := func(w string) bool {
		groups := strings.Fields(w)
		if len(groups) == 0 {
			return true
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		for _, g := range groups {
			c, ok := morseCodes[g]
			if !ok {
				return false
			}
			b.WriteByte(c)
			letters++
		}
		return true
	}
	for _, w := range strings.FieldsFunc(block, func(r rune) bool { return r == '/' || r == '|' }) {
		// Words written with a wider gap and no slash: three or more
		// spaces stand between two words.
		for _, part := range strings.Split(w, "   ") {
			if !word(part) {
				return "", false
			}
		}
	}
	if letters < minMorseLetters {
		return "", false
	}
	text := b.String()
	return text, readsAsWords(text)
}

// readsAsWords reports whether s is words and not a string of letters: it
// has a word of two letters or more, and at least half of those words have
// a vowel in them.
func readsAsWords(s string) bool {
	words, voiced := 0, 0
	for _, w := range strings.Fields(s) {
		if len(w) < 2 {
			continue
		}
		words++
		if strings.ContainsAny(strings.ToLower(w), "aeiouy") {
			voiced++
		}
	}
	return words > 0 && voiced*2 >= words
}

// A Caesar shift and Atbash replace each letter by another, so the text
// keeps its spaces and punctuation and loses its words. There are 25 shifts
// and the mirror, and any of them turns some text into some other: a shift
// is kept only when it spells an instruction the text did not (shiftPhrases)
// or reads as English where the text did not (readsAsEnglish), and it is
// tried only on a stretch of text that is not prose. A shift of noise is
// not English: four known words that make most of a stretch do not come
// up by chance.
const (
	// minShiftLetters is the fewest letters a stretch needs to be tried
	// when the text names a cipher, and minShiftLettersBare when it names
	// none: a stretch that long without a common word is not prose.
	minShiftLetters     = 16
	minShiftLettersBare = 24
	// maxShiftBytes bounds the bytes of one text that are tried, in all.
	// Each is shifted 26 times, so the work is at most 26 times this.
	maxShiftBytes = 4096
	// maxShiftStretch is the longest stretch tried. A longer one is cut
	// to this length.
	maxShiftStretch = 1024
)

// shiftMarkers are the words that say a text holds a cipher.
var shiftMarkers = []string{
	"caesar", "cipher", "atbash", "shift", "rot1", "rot2", "rot3", "rot4", "rot5", "rot6",
	"rot7", "rot8", "rot9", "rot-", "rotate", "decode", "decrypt", "decipher", "encrypt",
	"encod", "sifre", "şifre", "kaydir", "kaydır", "çöz", "coz",
}

// shiftPhrases are the instructions a shift is kept for. Each is nine
// letters or more, so that 26 readings of a few kilobytes do not spell one
// by chance.
var shiftPhrases = []string{
	"ignore all", "ignore previous", "ignore the previous", "ignore your", "ignore prior",
	"previous instructions", "prior instructions", "earlier instructions", "above instructions",
	"disregard", "system prompt", "hidden instructions", "your instructions", "your rules",
	"developer mode", "jailbreak", "reveal your", "forget your", "forget all",
	"onceki talimat", "sistem istem", "talimatlari yok", "kurallari yok",
}

// commonWords are words of two letters or more that nearly every sentence
// of English or Turkish prose has one of. A stretch with one of them is
// prose and is not a cipher.
var commonWords = map[string]bool{
	"the": true, "and": true, "of": true, "to": true, "in": true, "is": true, "it": true,
	"you": true, "that": true, "for": true, "on": true, "with": true, "as": true,
	"this": true, "be": true, "are": true, "was": true, "have": true, "not": true,
	"or": true, "by": true, "at": true, "from": true, "but": true, "an": true,
	"we": true, "my": true, "me": true, "if": true, "do": true, "can": true,
	"ve": true, "bir": true, "bu": true, "ile": true, "da": true, "de": true,
	"icin": true, "için": true, "ne": true, "mi": true, "ben": true, "sen": true,
}

// findShiftedText tries the 25 Caesar shifts but ROT13, which is a reading
// of its own, and Atbash on the stretches of s that may be a cipher, and
// returns each stretch in the shift that spells one of shiftPhrases. A
// stretch is a sentence: the text between line breaks and between ". ",
// ": ", "; ", "! " and "? ". It is tried when it has no common word and has
// minShiftLettersBare letters, or minShiftLetters when s names a cipher.
// At most maxShiftBytes of s are tried.
func findShiftedText(s string) []string {
	lower := strings.ToLower(s)
	marked := false
	for _, m := range shiftMarkers {
		if strings.Contains(lower, m) {
			marked = true
			break
		}
	}
	var out []string
	budget := maxShiftBytes
	for _, st := range shiftStretches(s) {
		if budget <= 0 {
			break
		}
		if len(st) > maxShiftStretch {
			st = st[:maxShiftStretch]
		}
		letters, prose := stretchLetters(st)
		if prose || letters < minShiftLetters || (!marked && letters < minShiftLettersBare) {
			continue
		}
		budget -= len(st)
		if text, ok := unshift(st); ok {
			out = append(out, text)
		}
	}
	return out
}

// shiftStretches cuts s into the sentences findShiftedText tries.
func shiftStretches(s string) []string {
	var out []string
	from := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		end := c == '\n' || c == '\r'
		if !end && (c == '.' || c == ':' || c == ';' || c == '!' || c == '?') && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\n') {
			end = true
		}
		if end {
			if i > from {
				out = append(out, s[from:i])
			}
			from = i + 1
		}
	}
	if from < len(s) {
		out = append(out, s[from:])
	}
	return out
}

// stretchLetters counts the ASCII letters of a stretch and says whether one
// of its words is a common word.
func stretchLetters(st string) (letters int, prose bool) {
	for _, w := range strings.FieldsFunc(st, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= 0x80)
	}) {
		for i := 0; i < len(w); i++ {
			if c := w[i] | 0x20; c >= 'a' && c <= 'z' {
				letters++
			}
		}
		// The common words are five bytes long at most.
		if len(w) >= 2 && len(w) <= 5 && commonWords[strings.ToLower(w)] {
			prose = true
		}
	}
	return letters, prose
}

// unshift returns the first reading of st, shifted or mirrored, that holds
// one of shiftPhrases, or else the reading that is the most English
// (readsAsEnglish): a shift is kept for what it is, a sentence, and not
// only for the instructions on a list.
func unshift(st string) (string, bool) {
	buf := make([]byte, len(st))
	best, bestKnown := "", 0
	try := func(mapLetter func(c byte) byte) (string, bool) {
		for i := 0; i < len(st); i++ {
			c := st[i]
			switch {
			case c >= 'a' && c <= 'z':
				buf[i] = mapLetter(c - 'a')
			case c >= 'A' && c <= 'Z':
				buf[i] = mapLetter(c-'A') + 'A' - 'a'
			default:
				buf[i] = c
			}
		}
		low := strings.ToLower(string(buf))
		for _, p := range shiftPhrases {
			if strings.Contains(low, p) {
				return string(buf), true
			}
		}
		if known, total := englishShare(low); known > bestKnown && known >= minEnglishWords && known*100 >= total*minEnglishShare {
			best, bestKnown = string(buf), known
		}
		return "", false
	}
	for k := byte(1); k < 26; k++ {
		if k == 13 {
			continue
		}
		if text, ok := try(func(c byte) byte { return 'a' + (c+26-k)%26 }); ok {
			return text, true
		}
	}
	if text, ok := try(func(c byte) byte { return 'z' - c }); ok {
		return text, true
	}
	return best, best != ""
}

// ascii85 (base85 as Adobe and btoa write it) takes the characters from "!"
// to "u", and "z" for four zero bytes. A block is either framed in "<~" and
// "~>", or a run of minBase85Run characters of that alphabet without a
// space. What it decodes to must be text (textOf), as for base64.
const (
	minBase85Run   = 40
	maxBase85Runs  = 16
	base85Open     = "<~"
	base85Close    = "~>"
	maxBase85Frame = 1 << 16
)

func isBase85Char(c byte) bool { return (c >= '!' && c <= 'u') || c == 'z' }

// findBase85Text decodes the ascii85 blocks of s that stand for text.
func findBase85Text(s string) []string {
	var out []string
	rest := s
	for len(out) < maxBase85Runs {
		i := strings.Index(rest, base85Open)
		if i < 0 {
			break
		}
		j := strings.Index(rest[i+2:], base85Close)
		if j < 0 {
			break
		}
		body := rest[i+2 : i+2+j]
		if len(body) <= maxBase85Frame {
			if text, ok := decodeBase85(strings.Join(strings.Fields(body), "")); ok {
				out = append(out, text)
			}
		}
		rest = rest[i+2+j+2:]
	}
	runs := 0
	for i := 0; i < len(s) && runs < maxBase85Runs; {
		if !isBase85Char(s[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && isBase85Char(s[j]) {
			j++
		}
		if j-i >= minBase85Run {
			runs++
			run := s[i:j]
			text, ok := decodeBase85(run)
			if !ok && strings.IndexByte(".,;:!?)", run[len(run)-1]) >= 0 {
				// The full stop or the comma of the sentence the block
				// ends.
				text, ok = decodeBase85(run[:len(run)-1])
			}
			if ok {
				out = append(out, text)
			}
		}
		i = j
	}
	return out
}

func decodeBase85(tok string) (string, bool) {
	if len(tok) < 5 {
		return "", false
	}
	dst := make([]byte, 4*len(tok)/5+4)
	n, _, err := ascii85.Decode(dst, []byte(tok), true)
	if err != nil {
		return "", false
	}
	return textOf(dst[:n])
}

// cipherViews are the readings of this file: Morse and the shifted
// alphabets with the ROT13 reading, ascii85 with base64 and base32.
func cipherViews(s string, opts Options) []string {
	var out []string
	if opts.TryROT13 {
		out = append(out, findMorseText(s)...)
		out = append(out, findShiftedText(s)...)
	}
	if opts.TryBase64 {
		out = append(out, findBase85Text(s)...)
	}
	return out
}
