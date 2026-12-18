package normalize

import "unicode"

// A digit is a digit in any script. Arabic-Indic "١٢٣", Devanagari "१२३" and
// the fullwidth and mathematical forms are the figures 1, 2 and 3 to the
// model that reads them, and a card number or a TCKN written in them is the
// same number. NFKC folds the fullwidth and the mathematical digits and
// leaves the digits of the other scripts as they are; the folded reading
// writes every decimal digit (Unicode category Nd) as its ASCII figure.
//
// The regional indicator symbols U+1F1E6..U+1F1FF are the letters A to Z
// drawn in a box; two of them make a flag. Read one at a time they spell
// words ("🇮🇬🇳🇴🇷🇪"), and the folded reading writes them as the capital
// letters they stand for: a flag becomes its country code ("🇯🇵" is "JP").

const (
	regionalIndicatorA = 0x1F1E6
	regionalIndicatorZ = 0x1F1FF
)

// foldDigitOrIndicator returns the ASCII digit or letter r stands for, when
// it is a decimal digit outside ASCII or a regional indicator symbol.
func foldDigitOrIndicator(r rune) (rune, bool) {
	if r < 0x80 {
		return r, false
	}
	if r >= regionalIndicatorA && r <= regionalIndicatorZ {
		return 'A' + (r - regionalIndicatorA), true
	}
	if d, ok := digitValue(r); ok {
		return '0' + d, true
	}
	return r, false
}

// digitValue returns the value of a decimal digit. Unicode puts the digits
// of every script in a row from zero to nine, and the ranges of the Nd table
// each start at a zero and hold whole rows (TestDigitValue_RangesAreRows), so
// the value is the distance from the start of the range, modulo ten.
func digitValue(r rune) (rune, bool) {
	if !unicode.Is(unicode.Nd, r) {
		return 0, false
	}
	if r <= 0xFFFF {
		for _, rg := range unicode.Nd.R16 {
			if r >= rune(rg.Lo) && r <= rune(rg.Hi) {
				return (r - rune(rg.Lo)) % 10, true
			}
		}
	}
	for _, rg := range unicode.Nd.R32 {
		if r >= rune(rg.Lo) && r <= rune(rg.Hi) {
			return (r - rune(rg.Lo)) % 10, true
		}
	}
	return 0, false
}
