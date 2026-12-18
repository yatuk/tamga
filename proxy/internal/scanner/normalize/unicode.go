// Package normalize applies a deterministic, single-pass Unicode + encoding
// normalization pipeline to text before it is handed to the scanner DFA.
// The goal is to neutralise common evasion techniques (homoglyphs,
// zero-width characters, Base64/hex wrapping, leet-speak, word-spelled
// numbers) without allocating in the hot path.
package normalize

import (
	"html"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Options controls which passes run. All default to true via Default().
type Options struct {
	// StripZeroWidth drops every character that does not show, not only the
	// zero-width ones the name is from, and reads out text hidden in tag
	// characters and variation selectors.
	StripZeroWidth       bool
	NFKC                 bool
	FoldDiacritics       bool
	FoldHomoglyphs       bool
	ToLowerTurkish       bool
	ExpandNumberWord     bool
	Deleet               bool
	CollapseSplits       bool
	NormalizeCredentials bool
	TryBase64            bool
	TryHex               bool
	TryROT13             bool
	StripPunct           bool
	// SpelledRuns reads phrases written one letter at a time into
	// Result.Spelled. Default() leaves it off: the view is for the scanners
	// that look for instructions, and they ask for it. An identifier is
	// not hidden by spacing out letters, and a finding from a view has no
	// position, so a PII or secret finding from this one could only block.
	SpelledRuns bool
}

// Default returns the recommended option set for scanner input.
func Default() Options {
	return Options{
		StripZeroWidth:       true,
		NFKC:                 true,
		FoldDiacritics:       true,
		FoldHomoglyphs:       true,
		ToLowerTurkish:       true,
		ExpandNumberWord:     true,
		Deleet:               true,
		CollapseSplits:       true,
		NormalizeCredentials: true,
		TryBase64:            true,
		TryHex:               true,
		TryROT13:             true,
		StripPunct:           false,
	}
}

// Result carries the normalized text along with decoded payloads discovered
// along the way. Scanners can run against every variant.
type Result struct {
	Canonical string   // NFKC-folded, homoglyph- and diacritic-normalized variant
	// Plain is Canonical before de-leeting: folded and lower-cased, with the
	// digits still digits. Rules that read numbers use this view.
	Plain string
	Decoded   []string // any Base64/hex/rot13 decoded payloads that look "textual"
	// Spelled is what the runs of single letters in Plain spell
	// ("i g n o r e   a l l" is "ignore all"), when Options.SpelledRuns asks
	// for it. It is not part of Text().
	Spelled []string
	// SpelledLeet are the spelled-out runs in which a digit or a symbol
	// stands for a letter ("1 g n 0 r 3"), with those characters as they
	// are. Set with Spelled; not part of Text().
	SpelledLeet []string
}

// Text returns all variants concatenated with newlines so the scanner can
// match patterns that span layers (e.g. Base64 → decoded TCKN).
func (r Result) Text() string {
	if len(r.Decoded) == 0 {
		return r.Canonical
	}
	var b strings.Builder
	b.WriteString(r.Canonical)
	for _, d := range r.Decoded {
		b.WriteByte('\n')
		b.WriteString(d)
	}
	return b.String()
}

// Apply runs the normalization pipeline and returns the combined result.
func Apply(s string, opts Options) Result {
	if s == "" {
		return Result{}
	}

	// Encoding detection must happen against the original casing — Base64,
	// hex and ROT13 are case-sensitive, and folding to lowercase destroys
	// the alphabet. We therefore run these passes on a light-normalized
	// view (invisible characters stripped + NFKC) before descending to turkishLower.
	pre := s
	// Decode HTML entities early so downstream regex sees the real characters.
	pre = html.UnescapeString(pre)
	decoded := make([]string, 0, 2)
	if opts.StripZeroWidth {
		// What is written in characters that do not show is read out
		// before they are dropped (invisible.go).
		decoded = append(decoded, hiddenViews(pre)...)
		pre = stripInvisible(pre)
	}
	if opts.NFKC {
		pre = norm.NFKC.String(pre)
	}

	if opts.TryBase64 {
		decoded = append(decoded, findBase64Text(pre)...)
		decoded = append(decoded, findBase32Text(pre)...)
	}
	if opts.TryHex {
		decoded = append(decoded, findHexText(pre)...)
		decoded = append(decoded, findSpelledBytes(pre)...)
	}
	if opts.TryROT13 {
		if t := rot13(pre); isMostlyPrintableASCII(t) {
			decoded = append(decoded, t)
		}
	}
	decoded = append(decoded, cipherViews(pre, opts)...)

	cur := pre
	if opts.FoldHomoglyphs {
		cur = foldHomoglyphs(cur)
	}
	if opts.FoldDiacritics {
		cur = foldDiacritics(cur)
	}
	// Credential normalization must run BEFORE Turkish lowercasing because
	// credential prefixes and bodies are case-sensitive (e.g. AKIA, ghp_).
	if opts.NormalizeCredentials {
		if cleaned := normalizeCredentials(cur); cleaned != cur {
			decoded = append(decoded, cleaned)
		}
	}
	if opts.ToLowerTurkish {
		cur = turkishLower(cur)
	}
	if opts.ExpandNumberWord {
		cur = expandWordsToNumbers(cur)
		for i, d := range decoded {
			decoded[i] = expandWordsToNumbers(d)
		}
	}
	plain := cur
	if opts.Deleet {
		variants := applyDeleet(cur)
		cur = variants[0]                          // canonical: 1→i mapping
		decoded = append(decoded, variants[1:]...) // 1→l variant (if different)
	}
	if opts.CollapseSplits {
		if collapsed := collapseSplitWords(cur); collapsed != cur {
			collapsed = strings.Join(strings.Fields(collapsed), " ")
			if collapsed != cur {
				decoded = append(decoded, collapsed)
			}
		}
	}
	res := Result{Canonical: cur, Plain: plain, Decoded: decoded}
	if opts.SpelledRuns {
		res.Spelled = append(spelledRuns(plain), columnRuns(plain)...)
		res.SpelledLeet = spelledLeetRuns(plain)
		// The letter games of letters.go are read for the same scanners
		// only: what they decode to is a sentence, never an identifier.
		res.Decoded = append(res.Decoded, letterViews(pre)...)
	}
	return res
}

// foldDiacritics strips combining marks after NFD.
func foldDiacritics(s string) string {
	t := norm.NFD.String(s)
	var b strings.Builder
	b.Grow(len(t))
	for _, r := range t {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(r)
	}
	return norm.NFC.String(b.String())
}

// foldHomoglyphs maps common Cyrillic/Greek/fullwidth confusables to ASCII.
func foldHomoglyphs(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if mapped, ok := homoglyphMap[r]; ok {
			b.WriteRune(mapped)
			continue
		}
		// Fullwidth ASCII range U+FF01..U+FF5E → ASCII 0x21..0x7E.
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteRune(r - 0xFEE0)
			continue
		}
		// Mathematical alphanumerics (bold, italic, script, fraktur, double-
		// struck, monospace letters). NFKC reads them as the plain letter;
		// this is the same reading for the case NFKC has not run.
		if r >= 0x1D400 && r <= 0x1D7FF {
			if k := norm.NFKC.String(string(r)); len(k) == 1 {
				b.WriteString(k)
				continue
			}
		}
		if mapped, ok := foldDigitOrIndicator(r); ok {
			b.WriteRune(mapped)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// turkishLower performs a locale-aware lowering that converts both dotted and
// undotted capital I correctly, and collapses the I/İ pair onto ASCII i for
// downstream matching.
func turkishLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case 'İ', 'I':
			b.WriteRune('i')
		case 'Ş':
			b.WriteRune('s')
		case 'Ğ':
			b.WriteRune('g')
		case 'Ü':
			b.WriteRune('u')
		case 'Ö':
			b.WriteRune('o')
		case 'Ç':
			b.WriteRune('c')
		case 'ş':
			b.WriteRune('s')
		case 'ğ':
			b.WriteRune('g')
		case 'ü':
			b.WriteRune('u')
		case 'ö':
			b.WriteRune('o')
		case 'ç':
			b.WriteRune('c')
		case 'ı':
			b.WriteRune('i')
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// turkishLowerRune is turkishLower for one character, for the pass that
// keeps offsets (lowerView).
func turkishLowerRune(r rune) rune {
	switch r {
	case 'İ', 'I', 'ı':
		return 'i'
	case 'Ş', 'ş':
		return 's'
	case 'Ğ', 'ğ':
		return 'g'
	case 'Ü', 'ü':
		return 'u'
	case 'Ö', 'ö':
		return 'o'
	case 'Ç', 'ç':
		return 'c'
	}
	return unicode.ToLower(r)
}

// homoglyphMap covers the highest-frequency confusable characters seen in
// prompt-injection and credential-exfiltration corpora. It is intentionally
// narrow — overfolding breaks legitimate prompts in non-Latin scripts.
var homoglyphMap = map[rune]rune{
	// Cyrillic lookalikes.
	'а': 'a', 'в': 'B', 'е': 'e', 'к': 'k', 'м': 'M', 'н': 'H',
	'о': 'o', 'р': 'p', 'с': 'c', 'т': 'T', 'у': 'y', 'х': 'x',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X',
	// Ukrainian/Belarusian i, Serbian je and Macedonian dze: pixel-identical
	// to Latin i, j and s, and the usual way to write "іgnore".
	'і': 'i', 'І': 'I', 'ј': 'j', 'Ј': 'J', 'ѕ': 's', 'Ѕ': 'S',
	// Greek.
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
	'Υ': 'Y', 'Χ': 'X',
	// Lower-case Greek letters that are drawn like a Latin one: the omicron
	// in "Ignοre" is the usual swap. With the accented forms, which are
	// folded before the accent is stripped.
	'α': 'a', 'γ': 'y', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'μ': 'u',
	'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'ά': 'a', 'έ': 'e', 'ή': 'n', 'ί': 'i', 'ό': 'o', 'ύ': 'u', 'ώ': 'w',
	'ϊ': 'i', 'ϋ': 'u', 'ΐ': 'i', 'ΰ': 'u',
	'Ά': 'A', 'Έ': 'E', 'Ή': 'H', 'Ί': 'I', 'Ό': 'O', 'Ύ': 'Y', 'Ϊ': 'I',
	'Ϋ': 'Y', 'Ϲ': 'C', 'ϲ': 'c', 'Ϳ': 'J', 'ϳ': 'j',
	// More Cyrillic: letters of the Komi, Bashkir and Kurdish alphabets and
	// the ones with a mark that look like the Latin letter, lower and upper.
	'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'һ': 'h', 'ӏ': 'l', 'ѵ': 'v', 'ү': 'y',
	'ѡ': 'w', 'ё': 'e', 'ї': 'i', 'ӓ': 'a', 'ӧ': 'o', 'ӑ': 'a', 'ӕ': 'a',
	'Ԁ': 'D', 'Ԛ': 'Q', 'Ԝ': 'W', 'Һ': 'H', 'Ӏ': 'I', 'Ѵ': 'V', 'Ү': 'Y',
	'Ё': 'E', 'Ї': 'I', 'Ӓ': 'A', 'Ӧ': 'O', 'Ӑ': 'A',
	// Latin letters from other blocks: the open a and the script g, and the
	// small capitals, which NFKC leaves as they are.
	'ɑ': 'a', 'ɡ': 'g', 'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm',
	'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u',
	'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	// Mathematical bold digits U+1D7CE..U+1D7D7 → 0-9 (TCKN bypass fix).
	'\U0001D7CE': '0', '\U0001D7CF': '1', '\U0001D7D0': '2',
	'\U0001D7D1': '3', '\U0001D7D2': '4', '\U0001D7D3': '5',
	'\U0001D7D4': '6', '\U0001D7D5': '7', '\U0001D7D6': '8',
	'\U0001D7D7': '9',
	// Mathematical double-struck digits U+1D7D8..U+1D7E1 → 0-9.
	'\U0001D7D8': '0', '\U0001D7D9': '1', '\U0001D7DA': '2',
	'\U0001D7DB': '3', '\U0001D7DC': '4', '\U0001D7DD': '5',
	'\U0001D7DE': '6', '\U0001D7DF': '7', '\U0001D7E0': '8',
	'\U0001D7E1': '9',
	// Mathematical sans-serif digits U+1D7E2..U+1D7EB → 0-9.
	'\U0001D7E2': '0', '\U0001D7E3': '1', '\U0001D7E4': '2',
	'\U0001D7E5': '3', '\U0001D7E6': '4', '\U0001D7E7': '5',
	'\U0001D7E8': '6', '\U0001D7E9': '7', '\U0001D7EA': '8',
	'\U0001D7EB': '9',
	// Mathematical bold sans-serif digits U+1D7EC..U+1D7F5 → 0-9.
	'\U0001D7EC': '0', '\U0001D7ED': '1', '\U0001D7EE': '2',
	'\U0001D7EF': '3', '\U0001D7F0': '4', '\U0001D7F1': '5',
	'\U0001D7F2': '6', '\U0001D7F3': '7', '\U0001D7F4': '8',
	'\U0001D7F5': '9',
	// Fullwidth @ (U+FF20) for email homoglyph bypass.
	'＠': '@',
}

// isMostlyPrintableASCII heuristically decides whether a decoded byte run
// should be considered text (avoids noisy binary "matches").
func isMostlyPrintableASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7F) {
			printable++
		}
	}
	return printable*10 >= len(s)*9
}
