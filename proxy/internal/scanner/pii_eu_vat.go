package scanner

import "strings"

// VAT identification numbers of the 27 member states of the EU, and of
// Northern Ireland (XI). Each is the country's prefix and a number in the
// country's own form. The prefix is two capitals and the numbers are short,
// so "DE123456789" is as good an order number as a VAT number, and one
// number in ten passes most of the checks: a word that names it (VAT, USt-ID,
// TVA, IVA, BTW, …) has to stand near it, whatever its check digits say.
//
// Check digits are computed for every state. Some states also issue a form
// whose check is not computed here, and that one is held to its form only and
// has the lower confidence: Bulgaria's ten digits, Czechia's nine and ten
// (built from a birth number), Latvia's for a person (first digit 0 to 3)
// and Spain's K, L and M. France's key is checked where it is two digits;
// where it has a letter the company number behind it is. A Romanian number
// of fewer than six digits is not read.

// vatVerdict is what a check says of the characters after the prefix.
type vatVerdict int

const (
	vatNo vatVerdict = iota
	vatForm
	vatChecked
)

// vatChecks holds a function per prefix. It is given the characters after
// the prefix, separators removed.
var vatChecks = map[string]func(s string) vatVerdict{
	"AT": func(s string) vatVerdict {
		if len(s) != 9 || s[0] != 'U' || !allDigits(s[1:]) {
			return vatNo
		}
		// Every second digit is doubled and its digits added; 96 minus
		// the sum ends in the check digit.
		sum := 0
		for i, d := range digitValues(s[1:8]) {
			if i%2 == 1 {
				d = d*2/10 + d*2%10
			}
			sum += d
		}
		return vatIf((96-sum)%10 == int(s[8]-'0'))
	},
	"BE": func(s string) vatVerdict {
		if !isDigits(s, 10) || s[0] > '1' {
			return vatNo
		}
		return vatIf(97-modDigits(s[:8], 97) == modDigits(s[8:], 1000))
	},
	"BG": func(s string) vatVerdict {
		if isDigits(s, 10) {
			return vatForm
		}
		if !isDigits(s, 9) {
			return vatNo
		}
		r := weightedSum(s, 1, 2, 3, 4, 5, 6, 7, 8) % 11
		if r == 10 {
			r = weightedSum(s, 3, 4, 5, 6, 7, 8, 9, 10) % 11 % 10
		}
		return vatIf(r == int(s[8]-'0'))
	},
	"CY": func(s string) vatVerdict {
		if len(s) != 9 || !allDigits(s[:8]) {
			return vatNo
		}
		sum := 0
		for i, d := range digitValues(s[:8]) {
			if i%2 == 0 {
				d = cfOdd[d]
			}
			sum += d
		}
		return vatIf(s[8] == byte('A'+sum%26))
	},
	"CZ": func(s string) vatVerdict {
		if isDigits(s, 9) || isDigits(s, 10) {
			return vatForm
		}
		if !isDigits(s, 8) || s[0] == '9' {
			return vatNo
		}
		return vatIf((11-weightedSum(s, 8, 7, 6, 5, 4, 3, 2)%11)%10 == int(s[7]-'0'))
	},
	"DE": func(s string) vatVerdict {
		return vatIf(isDigits(s, 9) && s[0] != '0' && validMod11_10(s))
	},
	"DK": func(s string) vatVerdict {
		return vatIf(isDigits(s, 8) && s[0] != '0' && weightedSum(s, 2, 7, 6, 5, 4, 3, 2, 1)%11 == 0)
	},
	"EE": func(s string) vatVerdict {
		return vatIf(isDigits(s, 9) && weightedSum(s, 3, 7, 1, 3, 7, 1, 3, 7, 1)%10 == 0)
	},
	"EL": func(s string) vatVerdict {
		return vatIf(isDigits(s, 9) &&
			weightedSum(s, 256, 128, 64, 32, 16, 8, 4, 2)%11%10 == int(s[8]-'0'))
	},
	"ES": vatES,
	"FI": func(s string) vatVerdict {
		return vatIf(isDigits(s, 8) && weightedSum(s, 7, 9, 10, 5, 8, 4, 2, 1)%11 == 0)
	},
	"FR": func(s string) vatVerdict {
		// The number of the company (SIREN) carries a Luhn check digit.
		if len(s) != 11 || !allDigits(s[2:]) || !luhnSum(s[2:]) {
			return vatNo
		}
		if allDigits(s[:2]) {
			return vatIf((12+3*modDigits(s[2:], 97))%97 == modDigits(s[:2], 100))
		}
		return vatIf(isASCIIAlnum(s[0]) && isASCIIAlnum(s[1]) && !strings.ContainsAny(s[:2], "IO"))
	},
	"HR": func(s string) vatVerdict { return vatIf(isDigits(s, 11) && validMod11_10(s)) },
	"HU": func(s string) vatVerdict {
		return vatIf(isDigits(s, 8) && weightedSum(s, 9, 7, 3, 1, 9, 7, 3, 1)%10 == 0)
	},
	"IE": vatIE,
	"IT": func(s string) vatVerdict { return vatIf(isDigits(s, 11) && luhnSum(s)) },
	"LT": func(s string) vatVerdict {
		if !isDigits(s, 9) && !isDigits(s, 12) || s[len(s)-2] != '1' {
			return vatNo
		}
		n := len(s) - 1
		sum := func(shift int) int {
			t := 0
			for i, d := range digitValues(s[:n]) {
				t += d * (1 + (i+shift)%9)
			}
			return t % 11
		}
		r := sum(0)
		if r == 10 {
			r = sum(2) % 10
		}
		return vatIf(r == int(s[n]-'0'))
	},
	"LU": func(s string) vatVerdict {
		return vatIf(isDigits(s, 8) && modDigits(s[:6], 89) == modDigits(s[6:], 100))
	},
	"LV": func(s string) vatVerdict {
		if !isDigits(s, 11) {
			return vatNo
		}
		if s[0] <= '3' {
			return vatForm
		}
		return vatIf(weightedSum(s, 9, 1, 4, 8, 3, 10, 2, 5, 7, 6, 1)%11 == 3)
	},
	"MT": func(s string) vatVerdict {
		return vatIf(isDigits(s, 8) && weightedSum(s, 3, 4, 6, 7, 8, 9, 10, 1)%37 == 0)
	},
	"NL": func(s string) vatVerdict {
		if len(s) != 12 || s[9] != 'B' || !allDigits(s[:9]) || !allDigits(s[10:]) {
			return vatNo
		}
		// A legal entity's nine digits pass the check of a BSN. A sole
		// trader's number has, since 2020, check digits at the end that
		// are computed over the whole of it as an IBAN's are.
		if validBSN(s[:9]) {
			return vatChecked
		}
		r := 0
		for _, c := range []byte("NL" + s) {
			if c >= 'A' {
				r = (r*100 + int(c-'A') + 10) % 97
			} else {
				r = (r*10 + int(c-'0')) % 97
			}
		}
		return vatIf(r == 1)
	},
	"PL": func(s string) vatVerdict {
		return vatIf(isDigits(s, 10) && weightedSum(s, 6, 5, 7, 2, 3, 4, 5, 6, 7)%11 == int(s[9]-'0'))
	},
	"PT": func(s string) vatVerdict { return vatIf(validNIFPT(s)) },
	"RO": func(s string) vatVerdict {
		if len(s) < 6 || len(s) > 10 || !allDigits(s) || s[0] == '0' {
			return vatNo
		}
		body := strings.Repeat("0", 10-len(s)) + s
		return vatIf(weightedSum(body, 7, 5, 3, 2, 1, 7, 5, 3, 2)*10%11%10 == int(body[9]-'0'))
	},
	"SE": func(s string) vatVerdict {
		return vatIf(isDigits(s, 12) && luhnSum(s[:10]) && s[10:] >= "01" && s[10:] <= "94")
	},
	"SI": func(s string) vatVerdict {
		if !isDigits(s, 8) || s[0] == '0' {
			return vatNo
		}
		r := 11 - weightedSum(s, 8, 7, 6, 5, 4, 3, 2)%11
		return vatIf(r != 11 && r%10 == int(s[7]-'0'))
	},
	"SK": func(s string) vatVerdict {
		return vatIf(isDigits(s, 10) && s[0] != '0' && modDigits(s, 11) == 0)
	},
	"XI": func(s string) vatVerdict {
		// The United Kingdom's own: nine digits, or twelve with a branch.
		if !isDigits(s, 9) && !isDigits(s, 12) {
			return vatNo
		}
		r := (weightedSum(s, 8, 7, 6, 5, 4, 3, 2) + modDigits(s[7:9], 100)) % 97
		return vatIf(r == 0 || r == 97-55)
	},
}

func vatIf(ok bool) vatVerdict {
	if ok {
		return vatChecked
	}
	return vatNo
}

// vatES checks a Spanish number: a person's DNI or NIE, or a company's
// letter, seven digits and a control character, which is a digit or the
// letter that stands for it.
func vatES(s string) vatVerdict {
	if len(s) != 9 {
		return vatNo
	}
	if validDNI(s) {
		return vatChecked
	}
	if !allDigits(s[1:8]) {
		return vatNo
	}
	switch {
	case strings.IndexByte("KLM", s[0]) >= 0 && s[8] >= 'A' && s[8] <= 'Z':
		return vatForm
	case strings.IndexByte("ABCDEFGHJNPQRSUVW", s[0]) < 0:
		return vatNo
	}
	sum := 0
	for i, d := range digitValues(s[1:8]) {
		if i%2 == 0 {
			d = d*2/10 + d*2%10
		}
		sum += d
	}
	control := (10 - sum%10) % 10
	return vatIf(s[8] == byte('0'+control) || s[8] == "JABCDEFGHI"[control])
}

// vatIE checks an Irish number: seven digits, a check letter and, in the
// newer form, one more letter; or the old form with a letter, "+" or "*" in
// the second place.
func vatIE(s string) vatVerdict {
	if len(s) != 8 && len(s) != 9 {
		return vatNo
	}
	digits, extra := s[:7], 0
	if len(s) == 9 {
		switch c := s[8]; {
		case c >= 'A' && c <= 'I':
			extra = int(c-'A') + 1
		case c != 'W':
			return vatNo
		}
	}
	if len(s) == 8 && (s[1] < '0' || s[1] > '9') {
		digits = "0" + s[2:7] + s[:1]
	}
	if !allDigits(digits) {
		return vatNo
	}
	r := (weightedSum(digits, 8, 7, 6, 5, 4, 3, 2) + 9*extra) % 23
	return vatIf(s[7] == "WABCDEFGHIJKLMNOPQRSTUV"[r])
}

// Bounds of the characters after the prefix.
const (
	minVATLength = 6
	maxVATLength = 12
)

// findVAT returns the spans of the VAT numbers in text whose check says
// want. The prefix is read in capitals only: "de 129" and "es 2026" are
// words and numbers in half of Europe.
func findVAT(text string, want vatVerdict) [][]int {
	var out [][]int
	for i := 0; i+2+minVATLength <= len(text); i++ {
		if byteClass[text[i]] != byteUpper || byteClass[text[i+1]] != byteUpper {
			continue
		}
		if i > 0 && (byteClass[text[i-1]] != byteOther || text[i-1] == '_') {
			continue
		}
		check := vatChecks[text[i:i+2]]
		if check == nil {
			continue
		}
		if n, verdict := vatSpan(text[i:], check); verdict != vatNo {
			if verdict == want {
				out = append(out, []int{i, i + n})
			}
			i += n - 1
		}
	}
	return out
}

// insideVAT reports whether the digits at loc are those of a VAT number
// that is named as one and has its prefix set apart from them.
func insideVAT(text string, loc []int) bool {
	at := loc[0] - 3
	if at < 0 || strings.IndexByte(" .-", text[at+2]) < 0 || (at > 0 && byteClass[text[at-1]] != byteOther) {
		return false
	}
	check := vatChecks[text[at:at+2]]
	if check == nil {
		return false
	}
	n, _ := vatSpan(text[at:], check)
	return at+n >= loc[1] && nameNear(text, at, at+n, kindVAT)
}

// vatSpan reads the number behind the prefix that opens s and returns the
// length of the whole. Groups may be set apart by one space, dot or dash
// ("BE 0428.759.497", "FR 40 303 265 045"). The number has to end where a
// word ends; among several ends the last that passes is taken.
func vatSpan(s string, check func(string) vatVerdict) (int, vatVerdict) {
	var number [maxVATLength]byte
	n, length, verdict := 0, 0, vatNo
	grouped := false
	for i := 2; i < len(s) && n < maxVATLength; i++ {
		c := s[i]
		if c == ' ' || c == '.' || c == '-' {
			if i+1 >= len(s) || !vatCharacter(s[i+1]) {
				break
			}
			if n > 0 {
				grouped = true
			}
			continue
		}
		if !vatCharacter(c) {
			break
		}
		number[n] = c
		n++
		if n < minVATLength || (i+1 < len(s) && (byteClass[s[i+1]] != byteOther || s[i+1] == '_')) {
			continue
		}
		// "DE89 3704 0044 …" goes on: an IBAN and not a number of
		// eleven characters.
		if v := check(string(number[:n])); v != vatNo && !runGoesOn(s, i+1, grouped) {
			length, verdict = i+1, v
		}
	}
	return length, verdict
}

func vatCharacter(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || c == '+' || c == '*'
}
