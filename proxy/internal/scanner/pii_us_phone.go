package scanner

import (
	"regexp"
	"strings"
)

// Phone numbers of the United States and Canada as they are written at home,
// without "+1". pii.go takes an international number only by its plus sign,
// because a bare run of digits is an order number as often as a phone. Two
// forms are taken here, both of the category phone:
//
//   - "(212) 555-0147", with the area code in brackets and the dash: written
//     so, nothing else is meant. A bracket that closes a call in code
//     ("f(212)555-0147") follows a letter and is left alone.
//   - "212-555-0147", "212.555.0147", "1 212 555 0147", where a word for a
//     telephone stands near; and "2125550147", which has nothing of a phone
//     number in it, only where a word that means one and little else stands
//     before it on its line.
//
// The area code and the exchange start with 2 to 9.
var usPhoneInBrackets = regexp.MustCompile(`^\([2-9]\d{2}\) ?[2-9]\d{2}-\d{4}\b`)

func usPhonePatterns() []piiPattern {
	return []piiPattern{
		{
			Name:        "phone",
			Severity:    "high",
			find:        findUSPhoneInBrackets,
			factor:      ConfidenceFactor{Format: WFormat},
			forwardOnly: true,
			confidence:  0.80,
		},
		{
			Name:     "phone",
			find:     findUSPhone,
			Severity: "high",
			skip: func(text string, loc []int) bool {
				if partOfLongerNumber(text, loc) || namedOtherwise(text, loc) {
					return true
				}
				if allDigits(text[loc[0]:loc[1]]) {
					return !nameBeforeOnLine(text, loc[0], kindPhone)
				}
				return !nameNear(text, loc[0], loc[1], kindPhone|kindPhoneLoose)
			},
			hints:       kindPhone | kindPhoneLoose,
			factor:      ConfidenceFactor{Format: WFormat, Context: WContext},
			forwardOnly: true,
			confidence:  0.80,
		},
	}
}

// findUSPhone finds the second form, and the first where its dash is
// missing. It is written out because the words that call for it, "call"
// among them, stand in many texts, and a regular expression that starts
// with any digit is slow on a long one.
func findUSPhone(text string) [][]int {
	var out [][]int
	for i := 0; i+10 <= len(text); i++ {
		c := text[i]
		if c != '(' && (c < '1' || c > '9') {
			continue
		}
		if i > 0 && (byteClass[text[i-1]] != byteOther || text[i-1] == '_') {
			continue
		}
		if n := usPhoneLength(text[i:]); n > 0 {
			out = append(out, []int{i, i + n})
			i += n - 1
		}
	}
	return out
}

// usPhoneLength returns the length of the number s starts with, or 0.
func usPhoneLength(s string) int {
	i := 0
	separator := func() bool {
		if i < len(s) && strings.IndexByte(" .-", s[i]) >= 0 {
			i++
			return true
		}
		return false
	}
	digits := func(n int, first byte) bool {
		if i+n > len(s) || !allDigits(s[i:i+n]) || s[i] < first {
			return false
		}
		i += n
		return true
	}
	if s[0] == '1' {
		i++
		if !separator() {
			return 0
		}
	}
	if i < len(s) && s[i] == '(' {
		i++
		if !digits(3, '2') || i >= len(s) || s[i] != ')' {
			return 0
		}
		i++
	} else if !digits(3, '2') {
		return 0
	}
	separator()
	if !digits(3, '2') {
		return 0
	}
	separator()
	if !digits(4, '0') || (i < len(s) && (byteClass[s[i]] != byteOther || s[i] == '_')) {
		return 0
	}
	return i
}

func findUSPhoneInBrackets(text string) [][]int {
	var out [][]int
	for i := 0; ; {
		j := strings.IndexByte(text[i:], '(')
		if j < 0 {
			return out
		}
		i += j
		// What follows a "+1" is a part of the international number.
		if digitAt(text, i+1) && (i == 0 || (byteClass[text[i-1]] == byteOther && text[i-1] != ')' && text[i-1] != ']')) {
			if m := usPhoneInBrackets.FindStringIndex(text[i:min(len(text), i+32)]); m != nil &&
				!runGoesOn(text, i+m[1], true) && !strings.HasSuffix(strings.TrimRight(text[max(0, i-4):i], " -."), "+1") {
				out = append(out, []int{i, i + m[1]})
				i += m[1]
				continue
			}
		}
		i++
	}
}
