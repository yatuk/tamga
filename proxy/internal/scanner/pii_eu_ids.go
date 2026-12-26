package scanner

import (
	"regexp"
	"strings"
)

// National and tax identifiers of the United Kingdom and of nine states of
// the EU, and the EU's VAT numbers (pii_eu_vat.go). The model is
// pii_tr_ids.go: a pattern is run only on a text that names the thing, a
// match counts only when the name stands near it, and it has to pass the
// check the issuing state defines.
//
// Which of them need their name beside them, and why:
//
//   - it_codice_fiscale stands alone. Six letters, two digits, a month
//     letter, a day, a letter and three digits, and a check letter: nothing
//     else is written like that. Written in groups, with spaces, it needs
//     its name.
//   - Every other one needs it. All-digit numbers are order numbers and
//     timestamps, and one in ten or eleven passes a single check digit.
//     uk_nino has no check digit at all. es_dni has a check letter, but
//     one letter in 23 passes, and "12345678L" is a long literal in Java,
//     so on source code it would block one number in 23.
//
// What is checked:
//
//   - uk_nino: no check digit exists. The letters that are never issued as
//     a prefix, and the suffix A to D.
//   - uk_nhs: ten digits, the last from a weighted sum modulo 11.
//   - de_steuer_id: eleven digits, ISO 7064 MOD 11,10. Of the first ten,
//     exactly one digit occurs twice or three times and no other repeats.
//   - fr_nir: thirteen characters and a key, 97 minus the number modulo 97.
//     Corsica's 2A and 2B count as 19 and 18. Sex 1 and 2 only, and only
//     with the key: a number without one is not read.
//   - es_dni: a DNI (eight digits) or NIE (X, Y or Z and seven), and the
//     letter the number modulo 23 stands for.
//   - it_codice_fiscale: the check letter, also of a number whose digits
//     were replaced with letters to tell two persons apart (omocodia).
//   - nl_bsn: nine digits, the "eleven test".
//   - pl_pesel: eleven digits, a date of birth and a check digit modulo 10.
//   - pt_nif: nine digits, the last from a weighted sum modulo 11. The same
//     series numbers persons and companies.
//   - be_national_number: eleven digits, a date and 97 minus the first nine
//     modulo 97, with a 2 before them for who was born from 2000 on. The
//     month of a BIS number is 20 or 40 higher; month and day may be 00.
//   - se_personnummer: ten or twelve digits, a date and a Luhn check digit.
//     The day of a coordination number is 60 higher.
//
// "National ID" and "identity number" name every one of them that is a
// national number, since a text may well not say of which country.
const (
	categoryNINO        = "uk_nino"
	categoryNHS         = "uk_nhs"
	categorySteuerID    = "de_steuer_id"
	categoryNIR         = "fr_nir"
	categoryDNI         = "es_dni"
	categoryCF          = "it_codice_fiscale"
	categoryBSN         = "nl_bsn"
	categoryPESEL       = "pl_pesel"
	categoryNIFPT       = "pt_nif"
	categoryBelgian     = "be_national_number"
	categorySwedish     = "se_personnummer"
	categoryEUVAT       = "eu_vat"
	cfLength            = 16
	letterFigures       = "TRWAGMYFPDXBNJZSQVHLCKE" // DNI: number modulo 23
	cfMonths            = "ABCDEHLMPRST"
	cfOmocodia          = "LMNPQRSTUV" // the letters that stand for 0 to 9
	cfDigitPlaces       = "\x06\x07\x09\x0a\x0c\x0d\x0e"
	steuerIDDigitsToSee = 10
)

// euIDPatterns returns the patterns of this file, of pii_eu_vat.go and of
// pii_us_phone.go. compilePIIPatterns adds them after the others.
func euIDPatterns() []piiPattern {
	buildNameStems()
	checked := ConfidenceFactor{Format: WFormat, Algorithm: WAlgorithm, Context: WContext}
	named := ConfidenceFactor{Format: WFormat, Context: WContext}

	// person is a pattern for a number of a person: critical, as tc_kimlik.
	person := func(name, expr string, kinds idKind, valid func(string) bool) piiPattern {
		return piiPattern{
			Name:     name,
			Regex:    regexp.MustCompile(expr),
			Severity: "critical",
			validate: func(m string) bool { return valid(alnumUpper(m)) },
			skip: func(text string, loc []int) bool {
				return partOfLongerNumber(text, loc) || !namedAs(text, loc, kinds)
			},
			hints:       kinds,
			fingerprint: idFingerprint,
			factor:      checked,
			forwardOnly: true,
			confidence:  0.90,
		}
	}

	nino := person(categoryNINO,
		`(?i)\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][ -]?\d{2}[ -]?\d{2}[ -]?\d{2}[ -]?[A-D]\b`,
		kindNINO, validNINO)
	nino.factor, nino.confidence = named, 0.80

	// A codice fiscale without a word beside it, in one piece.
	cfAlone := person(categoryCF, `(?i)\b[A-Z]{6}[0-9A-Z]{2}[A-Z][0-9A-Z]{2}[A-Z][0-9A-Z]{3}[A-Z]\b`, shapeCF, validCF)
	cfAlone.skip = func(text string, loc []int) bool { return nameNear(text, loc[0], loc[1], kindCF) }
	cfAlone.factor = ConfidenceFactor{Format: WFormat, Algorithm: WAlgorithm}

	vat := func(want vatVerdict, factor ConfidenceFactor, confidence float64) piiPattern {
		return piiPattern{
			Name:     categoryEUVAT,
			find:     func(text string) [][]int { return findVAT(text, want) },
			Severity: "high",
			skip: func(text string, loc []int) bool {
				return !nameNear(text, loc[0], loc[1], kindVAT)
			},
			hints:       kindVAT,
			fingerprint: idFingerprint,
			factor:      factor,
			forwardOnly: true,
			confidence:  confidence,
		}
	}

	out := []piiPattern{
		nino,
		person(categoryNHS, `\b\d{3}[ .-]?\d{3}[ .-]?\d{4}\b`, kindNHS, validNHS),
		person(categorySteuerID, `\b[1-9]\d[ .-]?\d{3}[ .-]?\d{3}[ .-]?\d{3}\b`, kindSteuerID, validSteuerID),
		person(categoryNIR,
			`(?i)\b[12][ .-]?\d{2}[ .-]?\d{2}[ .-]?(?:\d{2}|2[AB])[ .-]?\d{3}[ .-]?\d{3}[ .-]?\d{2}\b`,
			kindNIR|kindNational, validNIR),
		person(categoryDNI,
			`(?i)\b(?:\d{2}\.?\d{3}\.?\d{3}|[XYZ][ .-]?\d{7}|[XYZ][ -]?\d\.\d{3}\.\d{3})[ -]?[A-Z]\b`,
			kindDNI|kindNational, validDNI),
		person(categoryCF,
			`(?i)\b[A-Z]{3} ?[A-Z]{3} ?[0-9A-Z]{2} ?[A-Z] ?[0-9A-Z]{2} ?[A-Z] ?[0-9A-Z]{3} ?[A-Z]\b`,
			kindCF, validCF),
		cfAlone,
		person(categoryBSN, `\b(?:\d{3}[ .-]?\d{3}[ .-]?\d{3}|\d{4}[ .]\d{2}[ .]\d{3})\b`, kindBSN|kindNational, validBSN),
		person(categoryPESEL, `\b\d{6}[ -]?\d{5}\b`, kindPESEL|kindNational, validPESEL),
		person(categoryNIFPT, `\b\d{3}[ .-]?\d{3}[ .-]?\d{3}\b`, kindNIFPT, validNIFPT),
		person(categoryBelgian,
			`\b\d{2}[ .-]?\d{2}[ .-]?\d{2}[ .-]?\d{3}[ .-]?\d{2}\b`, kindBelgian|kindNational, validBelgian),
		person(categorySwedish, `\b(?:18|19|20)?\d{6}[ +-]?\d{4}\b`, kindSwedish|kindNational, validSwedish),
		vat(vatChecked, checked, 0.90),
		vat(vatForm, named, 0.75),
	}
	return append(out, usPhonePatterns()...)
}

// namedAs reports whether a number is named as one of the kinds nearby.
// "National ID" is said of a Turkish identity number too: one that passes
// its two check digits is that, unless the text names another kind.
func namedAs(text string, loc []int, kinds idKind) bool {
	if nameNear(text, loc[0], loc[1], kinds&^kindNational) {
		return true
	}
	return kinds&kindNational != 0 && nameNear(text, loc[0], loc[1], kindNational) &&
		!validTCKN(digitsOnly(text[loc[0]:loc[1]]))
}

// partOfLongerNumber reports whether the match at loc is a piece of
// something longer: of an identifier or an amount it is joined to with a
// dash, a dot or a slash, or of a row of groups of digits. A number written
// in one piece may be followed by a space and another number ("111222333
// 1980"), where digitRunContinues would drop it.
func partOfLongerNumber(text string, loc []int) bool {
	return runGoesOn(text, loc[1], strings.ContainsAny(text[loc[0]:loc[1]], " .-")) ||
		runComesFrom(text, loc[0], strings.ContainsAny(text[loc[0]:loc[1]], " .-"))
}

func digitAt(text string, i int) bool {
	return i >= 0 && i < len(text) && text[i] >= '0' && text[i] <= '9'
}

// runGoesOn reports whether the number that ends before text[end] goes on
// after it. grouped says the number is itself written in groups; a date
// after such a number is not one more group.
func runGoesOn(text string, end int, grouped bool) bool {
	if end+1 >= len(text) {
		return false
	}
	switch text[end] {
	case '-':
		return isASCIIAlnum(text[end+1])
	case '.', '/':
		return digitAt(text, end+1)
	case ' ':
		if !grouped || !digitAt(text, end+1) {
			return false
		}
		i := end + 1
		for digitAt(text, i) {
			i++
		}
		date := i < len(text) && strings.IndexByte("-./", text[i]) >= 0 && digitAt(text, i+1)
		return !date
	}
	return false
}

// runComesFrom is runGoesOn for what stands before the number.
func runComesFrom(text string, start int, grouped bool) bool {
	if start < 1 {
		return false
	}
	switch text[start-1] {
	case '-', '.', '/':
		return digitAt(text, start-2)
	case '+':
		return true
	case ' ':
		return grouped && digitAt(text, start-2)
	}
	return false
}

// namedOtherwise reports whether the digits at loc are one of the numbers
// above, valid and named as it. The patterns that take any digits of that
// length then leave it alone: a French NIR passes the Luhn check of a card
// one time in ten, a PESEL the check of a TC Kimlik one time in a hundred,
// and one of somebody born in 2002 starts like a Turkish phone number.
//
// The digits of a VAT number written with a space after its prefix ("IT
// 02556594337") are looked at in the same way.
//
// A NIR never looks like a fifteen digit card of a network but UATP, whose
// numbers start with 1: they start with 34, 37 or 2131. So a card beside
// the words "sécurité sociale" is still a card.
func namedOtherwise(text string, loc []int) bool {
	if insideVAT(text, loc) {
		return true
	}
	d := digitsOnly(text[loc[0]:loc[1]])
	var kinds idKind
	switch len(d) {
	case 10:
		if validNHS(d) {
			kinds |= kindNHS
		}
		if validSwedish(d) {
			kinds |= kindSwedish
		}
	case 11:
		if validSteuerID(d) {
			kinds |= kindSteuerID
		}
		if validPESEL(d) {
			kinds |= kindPESEL
		}
		if validBelgian(d) {
			kinds |= kindBelgian
		}
	case 12:
		if validSwedish(d) {
			kinds |= kindSwedish
		}
	case 15:
		if validNIR(d) && nameNear(text, loc[0], loc[1], kindNational) {
			return true
		}
		if validNIR(d) {
			kinds |= kindNIR
		}
	}
	return kinds != 0 && nameNear(text, loc[0], loc[1], kinds)
}

// namedNotTurkish (for tc_kimlik and vkn) and namedNotPhoneTR are
// namedOtherwise for the Turkish patterns: a number the text also names in
// Turkish stays what it was.
func namedNotTurkish(text string, loc []int) bool {
	return namedOtherwise(text, loc) && !nameNear(text, loc[0], loc[1], kindTurkish)
}

func namedNotPhoneTR(text string, loc []int) bool {
	return namedOtherwise(text, loc) && !hasContextNearby(text, loc[0], []string{"tel", "phone", "gsm", "cep"})
}

// alnumUpper drops the separators of an identifier and writes it in upper
// case.
func alnumUpper(m string) string {
	b := make([]byte, 0, len(m))
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !isASCIIAlnum(c) {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b = append(b, c)
	}
	return string(b)
}

func isDigits(s string, n int) bool { return len(s) == n && allDigits(s) }

func digitValues(s string) []int {
	out := make([]int, len(s))
	for i := range out {
		out[i] = int(s[i] - '0')
	}
	return out
}

// weightedSum adds the first len(weights) digits of s, each times its
// weight.
func weightedSum(s string, weights ...int) int {
	sum := 0
	for i, w := range weights {
		sum += w * int(s[i]-'0')
	}
	return sum
}

// modDigits is a string of digits, as a number, modulo m.
func modDigits(s string, m int) int {
	r := 0
	for i := 0; i < len(s); i++ {
		r = (r*10 + int(s[i]-'0')) % m
	}
	return r
}

// luhnSum is the Luhn check for a number of any length; validLuhn holds it
// to a card's.
func luhnSum(s string) bool {
	sum := 0
	for i := 0; i < len(s); i++ {
		d := int(s[len(s)-1-i] - '0')
		if i%2 == 1 {
			d = d*2/10 + d*2%10
		}
		sum += d
	}
	return sum%10 == 0
}

// validMod11_10 checks a number against ISO 7064 MOD 11,10, its last digit
// being the check digit.
func validMod11_10(s string) bool {
	p := 10
	for i := 0; i < len(s)-1; i++ {
		p = (p + int(s[i]-'0')) % 10
		if p == 0 {
			p = 10
		}
		p = p * 2 % 11
	}
	return (p+int(s[len(s)-1]-'0'))%10 == 1
}

func validDay(d int) bool { return d >= 1 && d <= 31 }

func validNINO(s string) bool {
	if len(s) != 9 {
		return false
	}
	switch s[:2] {
	case "BG", "GB", "KN", "NK", "NT", "TN", "ZZ":
		return false
	}
	return allDigits(s[2:8])
}

func validNHS(s string) bool {
	// A remainder that would give a check digit of 10 is not issued: no
	// last digit makes the whole sum a multiple of 11 then.
	return isDigits(s, 10) && !allSameDigit(s) && weightedSum(s, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1)%11 == 0
}

func validSteuerID(s string) bool {
	if !isDigits(s, 11) || s[0] == '0' {
		return false
	}
	var seen [10]int
	for _, d := range digitValues(s[:steuerIDDigitsToSee]) {
		seen[d]++
	}
	repeated := 0
	for _, n := range seen {
		if n > 3 {
			return false
		}
		if n > 1 {
			repeated++
		}
	}
	return repeated == 1 && validMod11_10(s)
}

func validNIR(s string) bool {
	if len(s) != 15 || (s[0] != '1' && s[0] != '2') {
		return false
	}
	number := s[:13]
	switch s[5:7] {
	case "2A":
		number = s[:5] + "19" + s[7:13]
	case "2B":
		number = s[:5] + "18" + s[7:13]
	case "00":
		return false
	}
	if !allDigits(number) || !allDigits(s[13:]) || s[7:10] == "000" || s[10:13] == "000" {
		return false
	}
	// Months above 12 stand for a date of birth that is not known in full.
	month := modDigits(s[3:5], 100)
	if month < 1 || (month > 12 && month < 20) || (month > 42 && month < 50) {
		return false
	}
	return 97-modDigits(number, 97) == modDigits(s[13:], 100)
}

func validDNI(s string) bool {
	if len(s) != 9 {
		return false
	}
	number := s[:8]
	if i := strings.IndexByte("XYZ", s[0]); i >= 0 {
		number = string(rune('0'+i)) + s[1:8]
	}
	return allDigits(number) && !allSameDigit(number) && s[8] == letterFigures[modDigits(number, 23)]
}

// cfOdd is what a character in an odd place of a codice fiscale counts
// for: 0 to 9, then A to Z. The digits count the same as A to J.
var cfOdd = [36]int{
	1, 0, 5, 7, 9, 13, 15, 17, 19, 21,
	1, 0, 5, 7, 9, 13, 15, 17, 19, 21,
	2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23,
}

// cfShaped reports whether sixteen characters have the form of a codice
// fiscale. It is run on every word of that length.
func cfShaped(s string) bool {
	if len(s) != cfLength {
		return false
	}
	digits := 0
	for i := 0; i < cfLength; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		isDigit := c >= '0' && c <= '9'
		switch {
		case strings.IndexByte(cfDigitPlaces, byte(i)) >= 0:
			if isDigit {
				digits++
			} else if strings.IndexByte(cfOmocodia, c) < 0 {
				return false
			}
		case c < 'A' || c > 'Z':
			return false
		case i == 8 && strings.IndexByte(cfMonths, c) < 0:
			return false
		}
	}
	// With every digit replaced it would be a word of sixteen letters.
	return digits > 0
}

func validCF(s string) bool {
	if !cfShaped(s) {
		return false
	}
	digit := func(c byte) int {
		if i := strings.IndexByte(cfOmocodia, c); i >= 0 {
			return i
		}
		return int(c - '0')
	}
	// 40 is added to the day for a woman.
	if day := digit(s[9])*10 + digit(s[10]); !validDay(day) && !validDay(day-40) {
		return false
	}
	sum := 0
	for i := 0; i < cfLength-1; i++ {
		v := int(s[i] - '0')
		if s[i] >= 'A' {
			v = int(s[i]-'A') + 10
		}
		switch {
		case i%2 == 0:
			sum += cfOdd[v]
		case v >= 10:
			sum += v - 10
		default:
			sum += v
		}
	}
	return s[15] == byte('A'+sum%26)
}

func validBSN(s string) bool {
	return isDigits(s, 9) && !allSameDigit(s) && weightedSum(s, 9, 8, 7, 6, 5, 4, 3, 2, -1)%11 == 0
}

func validPESEL(s string) bool {
	if !isDigits(s, 11) {
		return false
	}
	// The century is written into the month, in steps of 20.
	month := modDigits(s[2:4], 100) % 20
	if month < 1 || month > 12 || !validDay(modDigits(s[4:6], 100)) {
		return false
	}
	return weightedSum(s, 1, 3, 7, 9, 1, 3, 7, 9, 1, 3, 1)%10 == 0
}

func validNIFPT(s string) bool {
	if !isDigits(s, 9) || s[0] == '0' || allSameDigit(s) {
		return false
	}
	check := 11 - weightedSum(s, 9, 8, 7, 6, 5, 4, 3, 2)%11
	if check >= 10 {
		check = 0
	}
	return check == int(s[8]-'0')
}

func validBelgian(s string) bool {
	if !isDigits(s, 11) || allSameDigit(s) {
		return false
	}
	month := modDigits(s[2:4], 100)
	if month >= 60 || month%20 > 12 || modDigits(s[4:6], 100) > 31 {
		return false
	}
	check := modDigits(s[9:], 100)
	return 97-modDigits(s[:9], 97) == check || 97-modDigits("2"+s[:9], 97) == check
}

func validSwedish(s string) bool {
	switch {
	case isDigits(s, 12):
		if c := s[:2]; c != "18" && c != "19" && c != "20" {
			return false
		}
		s = s[2:]
	case !isDigits(s, 10):
		return false
	}
	month, day := modDigits(s[2:4], 100), modDigits(s[4:6], 100)
	return month >= 1 && month <= 12 && (validDay(day) || validDay(day-60)) && luhnSum(s)
}
