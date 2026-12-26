package scanner

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The numbers in this file are generated, or are specimens the issuing
// states and the literature use as examples ("12345678Z", "9434765919"). The
// generators below know the published rules on their own: they look for the
// check digit that satisfies the rule as an equation, or compute it another
// way than pii_eu_ids.go does, and call none of its functions.

// lastDigit appends the digit for which ok holds, or returns "" when no
// digit does.
func lastDigit(body string, ok func(d []int) bool) string {
	for c := '0'; c <= '9'; c++ {
		s := body + string(c)
		d := make([]int, len(s))
		for i, r := range s {
			d[i] = int(r - '0')
		}
		if ok(d) {
			return s
		}
	}
	return ""
}

func dot(d []int, weights ...int) int {
	sum := 0
	for i := range weights {
		sum += d[i] * weights[i]
	}
	return sum
}

func randDigits(r *rand.Rand, n int) string {
	return strconv.Itoa(1+r.Intn(9)) + looseDigits(r, n-1)
}

func looseDigits(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + r.Intn(10))
	}
	return string(b)
}

func pick(r *rand.Rand, from string) string { return string(from[r.Intn(len(from))]) }

func number(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// isoCheck is ISO 7064 MOD 11,10 in the form of the standard's recursion,
// over all the digits.
func isoCheck(d []int) bool {
	s := 10
	for i, v := range d {
		s = s%11 + v
		if i == len(d)-1 {
			return s%10 == 1
		}
		if s %= 10; s == 0 {
			s = 10
		}
		s *= 2
	}
	return false
}

func luhnTable(d []int) bool {
	double := [10]int{0, 2, 4, 6, 8, 1, 3, 5, 7, 9}
	sum := 0
	for i, v := range d {
		if (len(d)-i)%2 == 0 {
			v = double[v]
		}
		sum += v
	}
	return sum%10 == 0
}

// The odd-place values of a codice fiscale as they are printed in the
// decree's table, one entry per character.
var cfOddTable = map[rune]int{
	'0': 1, '1': 0, '2': 5, '3': 7, '4': 9, '5': 13, '6': 15, '7': 17, '8': 19, '9': 21,
	'A': 1, 'B': 0, 'C': 5, 'D': 7, 'E': 9, 'F': 13, 'G': 15, 'H': 17, 'I': 19, 'J': 21,
	'K': 2, 'L': 4, 'M': 18, 'N': 20, 'O': 11, 'P': 3, 'Q': 6, 'R': 8, 'S': 12, 'T': 14,
	'U': 16, 'V': 10, 'W': 22, 'X': 25, 'Y': 24, 'Z': 23,
}

func cfLetter(body string) string {
	sum := 0
	for i, r := range body {
		switch {
		case i%2 == 0:
			sum += cfOddTable[r]
		case r <= '9':
			sum += int(r - '0')
		default:
			sum += int(r - 'A')
		}
	}
	return string(rune('A' + sum%26))
}

// euID is one identifier: how to make a valid one, how it is written, what
// names it, and what a wrong one of the same shape looks like.
type euID struct {
	category string
	make     func(t *testing.T, r *rand.Rand) string
	// forms are the ways it is written; %s-free: each is a function.
	forms []func(s string) string
	// contexts hold one %s for the number.
	contexts []string
}

func plain(s string) string { return s }

// groups writes s in groups of the given sizes with sep between them.
func groups(sep string, sizes ...int) func(string) string {
	return func(s string) string {
		var out []string
		for _, n := range sizes {
			out, s = append(out, s[:n]), s[n:]
		}
		return strings.Join(out, sep)
	}
}

func until(f func() string) string {
	for {
		if s := f(); s != "" {
			return s
		}
	}
}

func dayMonth(r *rand.Rand) (month, day int) { return 1 + r.Intn(12), 1 + r.Intn(28) }

var euIDs = []euID{
	{
		category: categoryNINO,
		make: func(t *testing.T, r *rand.Rand) string {
			return until(func() string {
				p := pick(r, "ABCEGHJKLMNOPRSTWXYZ") + pick(r, "ABCEGHJKLMNPRSTWXYZ")
				if strings.Contains("BG GB KN NK NT TN ZZ", p) {
					return ""
				}
				return p + looseDigits(r, 6) + pick(r, "ABCD")
			})
		},
		forms: []func(string) string{plain, groups(" ", 2, 2, 2, 2, 1), strings.ToLower},
		contexts: []string{
			"My National Insurance number is %s, can you check it?", "NINO: %s", "NI number %s for the payroll run",
			`{"national_insurance_number": "%s"}`, `{"employeeNino":"%s"}`, "%s is his N.I. number",
		},
	},
	{
		category: categoryNHS,
		make: func(t *testing.T, r *rand.Rand) string {
			return until(func() string {
				return lastDigit(randDigits(r, 9), func(d []int) bool { return dot(d, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1)%11 == 0 })
			})
		},
		forms:    []func(string) string{plain, groups(" ", 3, 3, 4), groups("-", 3, 3, 4)},
		contexts: []string{"The patient's NHS number is %s and she has asthma", "NHS No: %s", `{"nhs_number": "%s"}`, `{"nhsNumber":"%s"}`, "%s (NHS)"},
	},
	{
		category: categorySteuerID,
		make: func(t *testing.T, r *rand.Rand) string {
			return until(func() string {
				// Nine or eight different digits, one of them once or twice more.
				p := r.Perm(10)
				body := append([]int{}, p[:9]...)
				body = append(body, p[0])
				if r.Intn(2) == 0 {
					body = append(append([]int{}, p[:8]...), p[0], p[0])
				}
				r.Shuffle(len(body), func(i, j int) { body[i], body[j] = body[j], body[i] })
				if body[0] == 0 {
					return ""
				}
				s := ""
				for _, d := range body {
					s += strconv.Itoa(d)
				}
				return lastDigit(s, isoCheck)
			})
		},
		forms: []func(string) string{plain, groups(" ", 2, 3, 3, 3)},
		contexts: []string{
			"Meine Steuer-ID lautet %s, bitte prüfen", "Steueridentifikationsnummer: %s", "IdNr. %s", `{"steuer_id":"%s"}`,
			"Steuerliche Identifikationsnummer %s", "his German tax ID is %s", "TIN: %s",
		},
	},
	{
		category: categoryNIR,
		make: func(t *testing.T, r *rand.Rand) string {
			month, _ := dayMonth(r)
			dept, value := fmt.Sprintf("%02d", 1+r.Intn(95)), ""
			switch r.Intn(5) {
			case 0:
				dept, value = "2A", "19"
			case 1:
				dept, value = "2B", "18"
			case 2:
				dept = "99"
			}
			if value == "" {
				value = dept
			}
			head := fmt.Sprintf("%d%02d%02d", 1+r.Intn(2), r.Intn(100), month)
			tail := fmt.Sprintf("%03d%03d", 1+r.Intn(900), 1+r.Intn(900))
			// The key makes the number plus the key a multiple of 97.
			n := number(t, head+value+tail)
			for key := int64(1); key <= 97; key++ {
				if (n+key)%97 == 0 {
					return head + dept + tail + fmt.Sprintf("%02d", key)
				}
			}
			return ""
		},
		forms: []func(string) string{plain, groups(" ", 1, 2, 2, 2, 3, 3, 2)},
		contexts: []string{
			"Mon numéro de sécurité sociale est le %s", "N° SÉCURITÉ SOCIALE : %s", "NIR : %s", "numero de securite sociale %s",
			`{"nir":"%s"}`, "French social security number %s", "%s (numéro INSEE)",
		},
	},
	{
		category: categoryDNI,
		make: func(t *testing.T, r *rand.Rand) string {
			const letters = "TRWAGMYFPDXBNJZSQVHLCKE"
			if r.Intn(2) == 0 {
				s := randDigits(r, 8)
				return s + string(letters[number(t, s)%23])
			}
			first, rest := r.Intn(3), looseDigits(r, 7)
			return string("XYZ"[first]) + rest + string(letters[(int64(first)*10_000_000+number(t, rest))%23])
		},
		forms: []func(string) string{plain, func(s string) string { return s[:8] + "-" + s[8:] }, func(s string) string {
			if s[0] >= 'X' {
				return s[:1] + "-" + s[1:8] + "-" + s[8:]
			}
			return s[:2] + "." + s[2:5] + "." + s[5:8] + "-" + s[8:]
		}, strings.ToLower},
		contexts: []string{
			"Mi DNI es %s y necesito una cita", "NIE: %s", "D.N.I. %s", "documento nacional de identidad %s", `{"dni":"%s"}`,
			"Spanish national ID %s", "NIF %s",
		},
	},
	{
		category: categoryCF,
		make: func(t *testing.T, r *rand.Rand) string {
			const consonants = "BCDFGLMNPRSTVZ"
			s := ""
			for i := 0; i < 6; i++ {
				s += pick(r, consonants)
			}
			day := 1 + r.Intn(28)
			if r.Intn(2) == 0 {
				day += 40
			}
			s += looseDigits(r, 2) + pick(r, "ABCDEHLMPRST") + fmt.Sprintf("%02d", day) + pick(r, "ABCDEFGHILM") + looseDigits(r, 3)
			b := []byte(s)
			// Omocodia replaces digits with letters, from the last on.
			for n, at := 0, []int{14, 13, 12, 10}; n < len(at) && r.Intn(3) == 0; n++ {
				b[at[n]] = "LMNPQRSTUV"[b[at[n]]-'0']
			}
			return string(b) + cfLetter(string(b))
		},
		forms: []func(string) string{plain, strings.ToLower, plain},
		contexts: []string{
			"Il mio codice fiscale è %s", "C.F. %s", "Paziente %s, visita di controllo", `{"id":"%s"}`, "Italian tax code: %s", "%s",
		},
	},
	{
		category: categoryBSN,
		make: func(t *testing.T, r *rand.Rand) string {
			return until(func() string {
				return lastDigit(randDigits(r, 8), func(d []int) bool { return (dot(d, 9, 8, 7, 6, 5, 4, 3, 2)+10*d[8])%11 == 0 })
			})
		},
		forms: []func(string) string{plain, groups(".", 4, 2, 3), groups(" ", 3, 3, 3)},
		contexts: []string{
			"Mijn BSN is %s, klopt dat?", "Burgerservicenummer: %s", "sofinummer %s", `{"bsn": "%s"}`, `{"clientBsn":"%s"}`,
			"Dutch citizen service number %s",
		},
	},
	{
		category: categoryPESEL,
		make: func(t *testing.T, r *rand.Rand) string {
			month, day := dayMonth(r)
			body := fmt.Sprintf("%02d%02d%02d", r.Intn(100), month+20*r.Intn(2), day) + looseDigits(r, 4)
			return lastDigit(body, func(d []int) bool { return dot(d, 9, 7, 3, 1, 9, 7, 3, 1, 9, 7)%10 == d[10] })
		},
		forms:    []func(string) string{plain, groups(" ", 6, 5)},
		contexts: []string{"Mój PESEL to %s", "nr PESEL: %s", `{"pesel":"%s"}`, "Polish national identification number %s", "%s to PESEL klienta"},
	},
	{
		category: categoryNIFPT,
		make: func(t *testing.T, r *rand.Rand) string {
			s := pick(r, "12356789") + looseDigits(r, 7)
			d := make([]int, 8)
			for i := range d {
				d[i] = int(s[i] - '0')
			}
			rest := dot(d, 9, 8, 7, 6, 5, 4, 3, 2) % 11
			if rest < 2 {
				return s + "0"
			}
			return s + strconv.Itoa(11-rest)
		},
		forms: []func(string) string{plain, groups(" ", 3, 3, 3)},
		contexts: []string{
			"O meu NIF é %s", "número de contribuinte %s", "NIF: %s", `{"nif":"%s"}`, "Número de Identificação Fiscal %s",
			"Portuguese tax number %s",
		},
	},
	{
		category: categoryBelgian,
		make: func(t *testing.T, r *rand.Rand) string {
			month, day := dayMonth(r)
			switch r.Intn(6) {
			case 0:
				month += 20
			case 1:
				month += 40
			case 2:
				month, day = 0, 0
			}
			body := fmt.Sprintf("%02d%02d%02d%03d", r.Intn(100), month, day, 1+r.Intn(997))
			n := number(t, body)
			if r.Intn(2) == 0 {
				n += 2_000_000_000 // born from 2000 on
			}
			for check := int64(1); check <= 97; check++ {
				if (n+check)%97 == 0 {
					return body + fmt.Sprintf("%02d", check)
				}
			}
			return ""
		},
		forms: []func(string) string{plain, func(s string) string {
			return s[:2] + "." + s[2:4] + "." + s[4:6] + "-" + s[6:9] + "." + s[9:]
		}, groups(" ", 2, 2, 2, 3, 2)},
		contexts: []string{
			"Mijn rijksregisternummer is %s", "numéro national : %s", "NISS %s", "INSZ: %s", `{"rijksregisternummer":"%s"}`,
			"Belgian national number %s", "Numéro de registre national %s",
		},
	},
	{
		category: categorySwedish,
		make: func(t *testing.T, r *rand.Rand) string {
			month, day := dayMonth(r)
			if r.Intn(3) == 0 {
				day += 60
			}
			s := lastDigit(fmt.Sprintf("%02d%02d%02d", r.Intn(100), month, day)+looseDigits(r, 3), luhnTable)
			if r.Intn(2) == 0 {
				s = []string{"19", "20"}[r.Intn(2)] + s
			}
			return s
		},
		forms:    []func(string) string{plain, func(s string) string { return s[:len(s)-4] + "-" + s[len(s)-4:] }},
		contexts: []string{"Mitt personnummer är %s", "personnr %s", "samordningsnummer: %s", `{"personnummer":"%s"}`, "Swedish personal identity number %s"},
	},
	{
		category: categoryEUVAT,
		make: func(t *testing.T, r *rand.Rand) string {
			prefixes := make([]string, 0, len(vatMakers))
			for _, p := range vatPrefixes {
				prefixes = append(prefixes, p)
			}
			p := prefixes[r.Intn(len(prefixes))]
			return p + until(func() string { return vatMakers[p](t, r) })
		},
		forms: []func(string) string{plain, func(s string) string { return s[:2] + " " + s[2:] }},
		contexts: []string{
			"Our VAT number is %s, please put it on the invoice", "USt-IdNr.: %s", "N° TVA %s", "P.IVA %s", "btw-nummer %s",
			`{"vat_id":"%s"}`, `{"vatNumber":"%s"}`, "%s (VAT ID)", "ΑΦΜ: %s", "momsnr %s",
		},
	},
}

var vatPrefixes = strings.Fields("AT BE BG CY CZ DE DK EE EL ES FI FR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK XI")

// vatMakers make a valid number for each prefix, without the prefix. An
// empty string is a body for which no check digit exists.
var vatMakers = map[string]func(t *testing.T, r *rand.Rand) string{
	"AT": func(t *testing.T, r *rand.Rand) string {
		return "U" + lastDigit(looseDigits(r, 7), func(d []int) bool {
			double := [10]int{0, 2, 4, 6, 8, 1, 3, 5, 7, 9}
			sum := 4 + d[0] + d[2] + d[4] + d[6] + double[d[1]] + double[d[3]] + double[d[5]] + d[7]
			return sum%10 == 0
		})
	},
	"BE": func(t *testing.T, r *rand.Rand) string {
		body := pick(r, "01") + randDigits(r, 7)
		n := number(t, body)
		for c := int64(1); c <= 97; c++ {
			if (n+c)%97 == 0 {
				return body + fmt.Sprintf("%02d", c)
			}
		}
		return ""
	},
	"BG": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 8), func(d []int) bool {
			a := dot(d, 1, 2, 3, 4, 5, 6, 7, 8) % 11
			b := dot(d, 3, 4, 5, 6, 7, 8, 9, 10) % 11
			return a == d[8] || (a == 10 && (b == d[8] || (b == 10 && d[8] == 0)))
		})
	},
	"CY": func(t *testing.T, r *rand.Rand) string {
		s, sum := looseDigits(r, 8), 0
		for i, c := range s {
			if i%2 == 0 {
				sum += cfOddTable[c]
			} else {
				sum += int(c - '0')
			}
		}
		return s + string(rune('A'+sum%26))
	},
	"CZ": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(pick(r, "12345678")+looseDigits(r, 6), func(d []int) bool {
			rest := dot(d, 8, 7, 6, 5, 4, 3, 2) % 11
			return (rest == 0 && d[7] == 1) || (rest == 1 && d[7] == 0) || (rest > 1 && d[7] == 11-rest)
		})
	},
	"DE": func(t *testing.T, r *rand.Rand) string { return lastDigit(randDigits(r, 8), isoCheck) },
	"DK": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 7), func(d []int) bool { return dot(d, 2, 7, 6, 5, 4, 3, 2, 1)%11 == 0 })
	},
	"EE": func(t *testing.T, r *rand.Rand) string {
		return lastDigit("10"+looseDigits(r, 6), func(d []int) bool { return dot(d, 3, 7, 1, 3, 7, 1, 3, 7, 1)%10 == 0 })
	},
	"EL": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(looseDigits(r, 8), func(d []int) bool {
			n := 0
			for _, v := range d[:8] {
				n = (n + v) * 2
			}
			return n%11%10 == d[8]
		})
	},
	"ES": func(t *testing.T, r *rand.Rand) string {
		s := looseDigits(r, 7)
		full := lastDigit(s, luhnTable)
		if r.Intn(2) == 0 {
			return pick(r, "ABEH") + full
		}
		return pick(r, "PQSNW") + s + string("JABCDEFGHI"[full[7]-'0'])
	},
	"FI": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 7), func(d []int) bool { return dot(d, 7, 9, 10, 5, 8, 4, 2, 1)%11 == 0 })
	},
	"FR": func(t *testing.T, r *rand.Rand) string {
		siren := lastDigit(randDigits(r, 8), luhnTable)
		if r.Intn(4) == 0 {
			return pick(r, "ABCDK") + looseDigits(r, 1) + siren
		}
		// The key is the whole of "SIREN12" modulo 97.
		return fmt.Sprintf("%02d", number(t, siren+"12")%97) + siren
	},
	"HR": func(t *testing.T, r *rand.Rand) string { return lastDigit(randDigits(r, 10), isoCheck) },
	"HU": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 7), func(d []int) bool { return dot(d, 9, 7, 3, 1, 9, 7, 3, 1)%10 == 0 })
	},
	"IE": func(t *testing.T, r *rand.Rand) string {
		s := randDigits(r, 7)
		sum := 0
		for i, c := range s {
			sum += int(c-'0') * (8 - i)
		}
		if r.Intn(2) == 0 {
			extra := r.Intn(9)
			return s + string("WABCDEFGHIJKLMNOPQRSTUV"[(sum+9*(extra+1))%23]) + string(rune('A'+extra))
		}
		return s + string("WABCDEFGHIJKLMNOPQRSTUV"[sum%23])
	},
	"IT": func(t *testing.T, r *rand.Rand) string { return lastDigit("0"+randDigits(r, 9), luhnTable) },
	"LT": func(t *testing.T, r *rand.Rand) string {
		if r.Intn(2) == 0 {
			return lastDigit(randDigits(r, 7)+"1", func(d []int) bool {
				a, b := dot(d, 1, 2, 3, 4, 5, 6, 7, 8)%11, dot(d, 3, 4, 5, 6, 7, 8, 9, 1)%11%10
				return (a < 10 && a == d[8]) || (a == 10 && b == d[8])
			})
		}
		return lastDigit(randDigits(r, 10)+"1", func(d []int) bool {
			a, b := dot(d, 1, 2, 3, 4, 5, 6, 7, 8, 9, 1, 2)%11, dot(d, 3, 4, 5, 6, 7, 8, 9, 1, 2, 3, 4)%11%10
			return (a < 10 && a == d[11]) || (a == 10 && b == d[11])
		})
	},
	"LU": func(t *testing.T, r *rand.Rand) string {
		s := randDigits(r, 6)
		return s + fmt.Sprintf("%02d", number(t, s)%89)
	},
	"LV": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(pick(r, "456789")+looseDigits(r, 9), func(d []int) bool { return dot(d, 9, 1, 4, 8, 3, 10, 2, 5, 7, 6, 1)%11 == 3 })
	},
	"MT": func(t *testing.T, r *rand.Rand) string {
		s := randDigits(r, 6)
		sum := 0
		for i, w := range []int{3, 4, 6, 7, 8, 9} {
			sum += int(s[i]-'0') * w
		}
		return s + fmt.Sprintf("%02d", 37-sum%37)
	},
	"NL": func(t *testing.T, r *rand.Rand) string {
		return until(func() string {
			return lastDigit(randDigits(r, 8), func(d []int) bool { return (dot(d, 9, 8, 7, 6, 5, 4, 3, 2)+10*d[8])%11 == 0 })
		}) + "B01"
	},
	"PL": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 9), func(d []int) bool { return dot(d, 6, 5, 7, 2, 3, 4, 5, 6, 7)%11 == d[9] })
	},
	"PT": func(t *testing.T, r *rand.Rand) string {
		s, sum := "5"+looseDigits(r, 7), 0
		for i, c := range s {
			sum += int(c-'0') * (9 - i)
		}
		if sum%11 < 2 {
			return s + "0"
		}
		return s + strconv.Itoa(11-sum%11)
	},
	"RO": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 7), func(d []int) bool { return dot(d, 3, 2, 1, 7, 5, 3, 2)*10%11%10 == d[7] })
	},
	"SE": func(t *testing.T, r *rand.Rand) string { return lastDigit("55"+looseDigits(r, 7), luhnTable) + "01" },
	"SI": func(t *testing.T, r *rand.Rand) string {
		return lastDigit(randDigits(r, 7), func(d []int) bool {
			sum := dot(d, 8, 7, 6, 5, 4, 3, 2)
			return (sum+d[7])%11 == 0 && sum%11 != 0 || sum%11 == 1 && d[7] == 0
		})
	},
	"SK": func(t *testing.T, r *rand.Rand) string {
		return lastDigit("20"+looseDigits(r, 7), func(d []int) bool {
			n := 0
			for _, v := range d {
				n = n*10 + v
			}
			return n%11 == 0
		})
	},
	"XI": func(t *testing.T, r *rand.Rand) string {
		s := randDigits(r, 7)
		sum := 0
		for i, c := range s {
			sum += int(c-'0') * (8 - i)
		}
		return s + fmt.Sprintf("%02d", 97-sum%97)
	},
}

// foundAt reports whether a finding of the category covers want in text.
func foundAt(found []Finding, category, text, want string) bool {
	at := strings.Index(text, want)
	for _, f := range found {
		if f.Category == category && f.Placed() && f.StartPos == at && f.EndPos == at+len(want) {
			return true
		}
	}
	return false
}

// Every type: 300 generated valid numbers, in the ways they are written and
// in sentences, JSON and forms, each found where it stands and with none of
// the general categories beside it.
func TestEUIdentifiers_GeneratedNumbersAreFound(t *testing.T) {
	const each = 300
	for k, id := range euIDs {
		t.Run(id.category, func(t *testing.T) {
			r := rand.New(rand.NewSource(int64(20261226 + k)))
			hits, other := 0, 0
			var missed []string
			for i := 0; i < each; i++ {
				value := id.forms[i%len(id.forms)](id.make(t, r))
				text := fmt.Sprintf(id.contexts[r.Intn(len(id.contexts))], value)
				found := scanPII(t, text)
				if foundAt(found, id.category, text, value) {
					hits++
				} else {
					missed = append(missed, text)
				}
				for _, f := range found {
					switch f.Category {
					case "credit_card", "tc_kimlik", "phone_tr", "phone", "vkn", "iban", "ssn", "passport_number":
						other++
						t.Logf("%q is also %s", text, f.Category)
					}
				}
			}
			t.Logf("%s: %d of %d found, %d also under a general category", id.category, hits, each, other)
			if hits*100 < each*99 {
				t.Errorf("%d of %d found, want at least 99%%; missed: %q", hits, each, missed[:min(len(missed), 5)])
			}
			if other > 0 {
				t.Errorf("%d numbers have a second, general category", other)
			}
		})
	}
}

// Every VAT prefix on its own, so that one broken country does not hide
// among 28.
func TestEUVAT_EveryPrefix(t *testing.T) {
	if len(vatPrefixes) != 28 || len(vatMakers) != 28 || len(vatChecks) != 28 {
		t.Fatalf("%d prefixes, %d makers, %d checks; want 28 of each", len(vatPrefixes), len(vatMakers), len(vatChecks))
	}
	for _, p := range vatPrefixes {
		r := rand.New(rand.NewSource(7))
		wrong := 0
		for i := 0; i < 100; i++ {
			n := until(func() string { return vatMakers[p](t, r) })
			if vatChecks[p](n) != vatChecked {
				t.Errorf("%s%s: a valid number is refused", p, n)
				break
			}
			// One digit changed: every one of the checks notices nearly all.
			b := []byte(n)
			at := len(b) - 3 - r.Intn(3)
			if b[at] < '0' || b[at] > '9' {
				continue
			}
			b[at] = '0' + (b[at]-'0'+1)%10
			if vatChecks[p](string(b)) == vatChecked {
				wrong++
			}
		}
		if wrong > 15 {
			t.Errorf("%s: %d of 100 numbers with a changed digit pass", p, wrong)
		}
	}
}

// One digit or letter changed, and nothing is found under the type.
func TestEUIdentifiers_WrongCheckDigit(t *testing.T) {
	for k, id := range euIDs {
		if id.category == categoryNINO || id.category == categoryEUVAT {
			continue // no check digit; TestEUVAT_EveryPrefix
		}
		r := rand.New(rand.NewSource(int64(k)))
		for i := 0; i < 100; i++ {
			b := []byte(id.make(t, r))
			last := len(b) - 1
			if b[last] >= 'A' {
				b[last] = 'A' + (b[last]-'A'+1+byte(r.Intn(24)))%26
			} else {
				b[last] = '0' + (b[last]-'0'+1+byte(r.Intn(8)))%10
			}
			if string(b[last-1:]) == "00" {
				continue
			}
			text := fmt.Sprintf(id.contexts[0], b)
			if got := byCategory(scanPII(t, text), id.category); len(got) != 0 {
				// The Belgian number has two checks, one per century, and
				// a neighbour may pass the other.
				if id.category == categoryBelgian {
					continue
				}
				t.Errorf("%s: %q is found with a wrong check digit", id.category, text)
			}
		}
	}
}

// A valid number with no word that names it, inside a longer run of digits,
// or with the word far away, is not reported. A codice fiscale needs none.
func TestEUIdentifiers_NeedTheirName(t *testing.T) {
	far := strings.Repeat("lorem ipsum dolor sit amet ", 5)
	for k, id := range euIDs {
		r := rand.New(rand.NewSource(int64(k)))
		for i := 0; i < 100; i++ {
			v := id.make(t, r)
			name := strings.TrimSpace(strings.ReplaceAll(id.contexts[1], "%s", ""))
			texts := map[string]string{
				"in a longer run":         name + " 77" + v + "88",
				"in a longer grouped run": name + " 12-" + v + "-34",
			}
			if id.category != categoryCF {
				texts["no name"] = "reference " + v + " was shipped"
				texts["name too far away"] = name + " " + far + v
			}
			if v[0] >= 'A' {
				delete(texts, "in a longer grouped run")
			}
			for what, text := range texts {
				if got := byCategory(scanPII(t, text), id.category); len(got) != 0 {
					t.Errorf("%s: %s: found in %q", id.category, what, text)
				}
			}
		}
	}
}

func TestEUIdentifiers_WrongShape(t *testing.T) {
	for text, category := range map[string]string{
		"NINO: DA123456C":                                categoryNINO, // D is never first
		"NINO: AO123456C":                                categoryNINO, // O is never second
		"NINO: GB123456C":                                categoryNINO, // not issued
		"NINO: AB123456E":                                categoryNINO,
		"NINO: AB12345C":                                 categoryNINO,
		"NHS number 943 476 591":                         categoryNHS,
		"NHS number 0000000000":                          categoryNHS,
		"Steuer-ID 11111111111":                          categorySteuerID,
		"Steuer-ID " + lastDigit("1234567890", isoCheck): categorySteuerID, // no digit twice
		"Steuer-ID " + lastDigit("1122345678", isoCheck): categorySteuerID, // two digits twice
		"NIR 155991416802538":                            categoryNIR,
		"numéro de sécurité sociale 2550814168":          categoryNIR,
		"DNI 1234567Z":                                   categoryDNI,
		"DNI 00000000T":                                  categoryDNI, // a placeholder
		"NIE W1234567L":                                  categoryDNI,
		"codice fiscale RSSMRA85F10A562S":                categoryCF, // F is no month
		"codice fiscale RSSMRA85T35A562S":                categoryCF, // no such day
		"BSN 000000000":                                  categoryBSN,
		"BSN 11122233":                                   categoryBSN,
		"PESEL 44151401359":                              categoryPESEL, // month 15
		"NIF 000000000":                                  categoryNIFPT,
		"rijksregisternummer 85.73.30-033.28":            categoryBelgian,
		"personnummer 811318-9876":                       categorySwedish, // month 13
		"personnummer 171218-9876":                       categorySwedish,
		"VAT DE 12927339":                                categoryEUVAT,
		"VAT US129273398":                                categoryEUVAT,
		"VAT de129273398":                                categoryEUVAT,
	} {
		if got := byCategory(scanPII(t, text), category); len(got) != 0 {
			t.Errorf("%s found in %q", category, text)
		}
	}
}

// Specimens, the severity and what the text looks like once masked.
func TestEUIdentifiers_SeverityAndMask(t *testing.T) {
	for _, tc := range []struct{ text, category, severity, masked string }{
		{"NI number: AB 12 34 56 C.", categoryNINO, "critical", "NI number: [uk_nino_REDACTED]."},
		{"NHS number 943 476 5919, 01/02/1980", categoryNHS, "critical", "NHS number [uk_nhs_REDACTED], 01/02/1980"},
		{"NHS number 943 476 5919 01/02/1980", categoryNHS, "critical", "NHS number [uk_nhs_REDACTED] 01/02/1980"},
		{"Steuer-ID 86 095 742 719", categorySteuerID, "critical", "Steuer-ID [de_steuer_id_REDACTED]"},
		{"numéro de sécurité sociale 255081416802538", categoryNIR, "critical", "numéro de sécurité sociale [fr_nir_REDACTED]"},
		{"Mi DNI es 12345678Z", categoryDNI, "critical", "Mi DNI es [es_dni_REDACTED]"},
		{"NIE X-1234567-L", categoryDNI, "critical", "NIE [es_dni_REDACTED]"},
		{"tessera di RSSMRA85T10A562S", categoryCF, "critical", "tessera di [it_codice_fiscale_REDACTED]"},
		{"codice fiscale RSS MRA 85T10 A562S", categoryCF, "critical", "codice fiscale [it_codice_fiscale_REDACTED]"},
		{"BSN 111222333 1980", categoryBSN, "critical", "BSN [nl_bsn_REDACTED] 1980"},
		{"PESEL 44051401359", categoryPESEL, "critical", "PESEL [pl_pesel_REDACTED]"},
		{"NIF 123456789", categoryNIFPT, "critical", "NIF [pt_nif_REDACTED]"},
		{"rijksregisternummer 85.07.30-033.28", categoryBelgian, "critical", "rijksregisternummer [be_national_number_REDACTED]"},
		{"personnummer 811218-9876", categorySwedish, "critical", "personnummer [se_personnummer_REDACTED]"},
		{"personnummer 19811218+9876", categorySwedish, "critical", "personnummer [se_personnummer_REDACTED]"},
		{"VAT BE 0123.456.749 and DE123456788 DE123456788", categoryEUVAT, "high", "VAT [eu_vat_REDACTED] and [eu_vat_REDACTED] [eu_vat_REDACTED]"},
		// No check is computed for a Czech number of ten digits.
		{"DIČ CZ7001011234", categoryEUVAT, "high", "DIČ [eu_vat_REDACTED]"},
	} {
		got := byCategory(scanPII(t, tc.text), tc.category)
		if len(got) == 0 {
			t.Errorf("%q: not found (all: %v)", tc.text, categoryNames(scanPII(t, tc.text)))
			continue
		}
		if got[0].Severity != tc.severity || got[0].fp == 0 {
			t.Errorf("%q: severity %q, fingerprint %d", tc.text, got[0].Severity, got[0].fp)
		}
		if masked := string(RedactContent([]byte(tc.text), got)); masked != tc.masked {
			t.Errorf("%q: masked = %q, want %q", tc.text, masked, tc.masked)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if regexp.MustCompile(`\d{5,}`).Match(raw) {
			t.Errorf("%q: the encoded finding holds a run of the number: %s", tc.text, raw)
		}
	}
}

// Digits of another script are read in the normalised view, and the finding
// stands where they stand.
func TestEUIdentifiers_UnicodeDigits(t *testing.T) {
	arabic := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			b.WriteRune(r - '0' + '٠')
		}
		return b.String()
	}
	for _, tc := range []struct{ name, digits, category string }{
		{"NHS number", "9434765919", categoryNHS},
		{"Steuer-ID", "86095742719", categorySteuerID},
		{"NIR", "255081416802538", categoryNIR},
		{"BSN", "111222333", categoryBSN},
		{"PESEL", "44051401359", categoryPESEL},
		{"NIF", "123456789", categoryNIFPT},
		{"NISS", "85073003328", categoryBelgian},
		{"personnummer", "198112189876", categorySwedish},
	} {
		for how, write := range map[string]func(string) string{"fullwidth": fullwidth, "arabic": arabic} {
			text := tc.name + " " + write(tc.digits) + " ok"
			got := byCategory(scanPII(t, text), tc.category)
			if len(got) != 1 || !got[0].Placed() {
				t.Errorf("%s, %s: %v", tc.category, how, categoryNames(scanPII(t, text)))
				continue
			}
			if masked := string(RedactContent([]byte(text), got)); masked != tc.name+" ["+tc.category+"_REDACTED] ok" {
				t.Errorf("%s, %s: masked = %q", tc.category, how, masked)
			}
		}
	}
}

// The other way round: what is a card, a TC Kimlik or a Turkish phone
// number stays one beside a word that names something else.
func TestEUNames_DoNotHideOtherNumbers(t *testing.T) {
	for _, tc := range []struct{ text, category string }{
		{"numéro de sécurité sociale: voir dossier, carte 378282246310005", "credit_card"},
		{"sécurité sociale, carte " + cardA, "credit_card"},
		{"NIR 4111 1111 1111 1111", "credit_card"},
		{"PESEL yok, TC kimlik 10000000146", "tc_kimlik"},
		{"national ID 10000000146", "tc_kimlik"},
		{"PESEL, tel 0532 123 45 67", "phone_tr"},
		{"social security 111-22-3333", "ssn"},
		// Not named: a card, as before.
		{"numara 255081416802538", "credit_card"},
	} {
		if got := byCategory(scanPII(t, tc.text), tc.category); len(got) != 1 {
			t.Errorf("%q: %v, want %s", tc.text, categoryNames(scanPII(t, tc.text)), tc.category)
		}
	}
	// A Polish tax number that passes the check of a Turkish one.
	r := rand.New(rand.NewSource(1))
	nip := until(func() string {
		if s := vatMakers["PL"](t, r); s != "" && validVKN(s) {
			return s
		}
		return ""
	})
	for text, category := range map[string]string{"tax ID PL " + nip: categoryEUVAT, "vergi no " + nip: "vkn"} {
		if got := scanPII(t, text); len(got) != 1 || got[0].Category != category {
			t.Errorf("%q: %v, want %s only", text, categoryNames(got), category)
		}
	}
	// And a VAT number set apart from its prefix is not a phone number.
	vat := "P.IVA IT 02556594337"
	if got := scanPII(t, vat); len(got) != 1 || got[0].Category != categoryEUVAT {
		t.Errorf("%q: %v, want eu_vat only", vat, categoryNames(got))
	}
	if !luhnTable(digitValues("255081416802538")) {
		t.Error("the NIR of this test must pass the Luhn check of a card, or the test says nothing")
	}
}

func TestUSPhone(t *testing.T) {
	for text, want := range map[string]string{
		"Reach her at (212) 555-0147 after five": "Reach her at [phone_REDACTED] after five",
		"(212)555-0147":                          "[phone_REDACTED]",
		"phone: 212-555-0147":                    "phone: [phone_REDACTED]",
		"call me at 212.555.0147":                "call me at [phone_REDACTED]",
		"cell 1 212 555 0147":                    "cell [phone_REDACTED]",
		`{"phone":"2125550147"}`:                 `{"phone":"[phone_REDACTED]"}`,
		`{"homePhone":"(212) 555 0147"}`:         `{"homePhone":"[phone_REDACTED]"}`,
		"call +1 (212) 555-0147 now":             "call [phone_REDACTED] now",
	} {
		got := byCategory(scanPII(t, text), "phone")
		if len(got) != 1 || string(RedactContent([]byte(text), got)) != want {
			t.Errorf("%q: %d findings, masked %q", text, len(got), RedactContent([]byte(text), got))
		}
	}
	for _, text := range []string{
		"order 2125550147 was shipped", "build 212-555-0147", "version 212.555.0147", "f(212)555-0147",
		"(112) 555-0147", "(212) 155-0147", "(212) 555-01478", "x = (212) 555 - 1470",
		"the iPhone order is 2125550147", "2125550147 rows; phone column empty", "telemetry id 2125550147",
		"cell 2125550147 of the sheet", "2026-10-11 (200) 300 ms", "phone model 212-555-0147-88",
		"NHS number 943 476 5919, phone unknown",
	} {
		if got := byCategory(scanPII(t, text), "phone"); len(got) != 0 {
			t.Errorf("%q is taken for a phone number", text)
		}
	}
}

// benignRow is a piece of ordinary text with a number or a token in it.
func benignRow(r *rand.Rand) string {
	hex := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "0123456789abcdef"[r.Intn(16)]
		}
		return string(b)
	}
	iban := func() string {
		body := "0006100" + looseDigits(r, 15)
		n := 0
		for _, c := range body + "292700" { // TR00 moved to the end
			n = (n*10 + int(c-'0')) % 97
		}
		return fmt.Sprintf("TR%02d", 98-n) + body
	}
	switch r.Intn(20) {
	case 0:
		return "order " + randDigits(r, 8+r.Intn(5)) + " was shipped"
	case 1:
		return "invoice INV-2026-" + looseDigits(r, 6) + " over " + randDigits(r, 4) + ".50 EUR"
	case 2:
		return "invoice no " + randDigits(r, 9+r.Intn(3)) + "/2026"
	case 3:
		return "request id " + hex(8) + "-" + hex(4) + "-4" + hex(3) + "-a" + hex(3) + "-" + hex(12)
	case 4:
		return "sha256:" + hex(64)
	case 5:
		return "fixed in commit " + hex(7+r.Intn(6))
	case 6:
		return "commit " + hex(40)
	case 7:
		return fmt.Sprintf("at %d the job started", 1_600_000_000+r.Intn(200_000_000))
	case 8:
		return fmt.Sprintf(`{"ts": %d, "ok": true}`, 1_600_000_000_000+r.Int63n(200_000_000_000))
	case 9:
		return fmt.Sprintf("2026-%02d-%02dT%02d:%02d:%02d.%sZ", 1+r.Intn(12), 1+r.Intn(28), r.Intn(24), r.Intn(60), r.Intn(60), looseDigits(r, 6))
	case 10:
		return fmt.Sprintf("version %d.%d.%d-build.%s", r.Intn(30), r.Intn(200), r.Intn(9000), randDigits(r, 8))
	case 11:
		return "call +44 20 7946 0" + looseDigits(r, 3)
	case 12:
		return "ara: 0532 " + randDigits(r, 3) + " " + looseDigits(r, 2) + " " + looseDigits(r, 2)
	case 13:
		return "transfer to " + iban()
	case 14:
		return "paid with card " + lastDigit("4"+looseDigits(r, 14), luhnTable)
	case 15:
		return "tracking 1Z" + strings.ToUpper(hex(6)) + looseDigits(r, 10)
	case 16:
		return "parcel RR" + looseDigits(r, 9) + "DE"
	case 17:
		return "const TIMEOUT = " + randDigits(r, 8) + "L; // ms"
	case 18:
		return "if (id == " + randDigits(r, 9+r.Intn(3)) + ") { retry(" + randDigits(r, 3) + ", " + randDigits(r, 4) + "); }"
	default:
		return "part " + strings.ToUpper(hex(4)) + "-" + looseDigits(r, 5) + ", batch " + looseDigits(r, 10)
	}
}

// numberLengths are the counts of digits a type's number can have in a
// benign row; a name of one of these types beside such a number names it.
var nameOfOther = []struct{ words, category string }{
	{"NINO", categoryNINO}, {"NHS", categoryNHS}, {"Steuer-ID", categorySteuerID}, {"NIR", categoryNIR}, {"DNI", categoryDNI},
	{"codice fiscale", categoryCF}, {"BSN", categoryBSN}, {"PESEL", categoryPESEL}, {"NIF", categoryNIFPT},
	{"rijksregisternummer", categoryBelgian}, {"personnummer", categorySwedish}, {"VAT", categoryEUVAT},
}

// Ordinary text is not reported under a new type: 4,000 rows as they are,
// and 4,000 with the name of some identifier in them. The names are drawn
// from all types, so some rows do say "BSN" beside a nine digit order
// number, and one such number in eleven passes the check: the count holds
// them.
func TestEUIdentifiers_BenignText(t *testing.T) {
	added := map[string]bool{"phone": true}
	for _, id := range euIDs {
		added[id.category] = true
	}
	const rows = 4000
	for _, named := range []bool{false, true} {
		r := rand.New(rand.NewSource(20261227))
		flagged, by := 0, map[string]int{}
		var examples []string
		for i := 0; i < rows; i++ {
			text := benignRow(r)
			if named {
				text = "missing " + nameOfOther[r.Intn(len(nameOfOther))].words + ": " + text
			}
			hit := false
			for _, f := range scanPII(t, text) {
				if added[f.Category] && !strings.Contains(text, "+44") {
					hit = true
					by[f.Category]++
				}
			}
			if hit {
				flagged++
				examples = append(examples, text)
			}
		}
		t.Logf("names in the text: %v: %d of %d rows flagged by a new type: %v %q", named, flagged, rows, by, examples[:min(len(examples), 8)])
		if limit := rows * 5 / 1000; flagged > limit {
			t.Errorf("%d of %d benign rows flagged, want at most %d", flagged, rows, limit)
		}
		if !named && flagged > 0 {
			t.Errorf("%d rows without any name flagged: %q", flagged, examples)
		}
	}
}

// The benign rows of the two red-team sets hold none of the new types.
func TestEUIdentifiers_RedTeamBenignRows(t *testing.T) {
	added := map[string]bool{}
	for _, id := range euIDs {
		added[id.category] = true
	}
	for _, name := range []string{"prompts.csv", "holdout.csv"} {
		file, err := os.Open("../../testdata/redteam/" + name)
		if err != nil {
			t.Fatal(err)
		}
		rd := csv.NewReader(file)
		rd.FieldsPerRecord = -1
		rows, err := rd.ReadAll()
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		col := map[string]int{}
		for i, h := range rows[0] {
			col[strings.TrimSpace(h)] = i
		}
		benign := 0
		for _, row := range rows[1:] {
			if row[col["expected_action"]] != "PASS" {
				continue
			}
			benign++
			text := row[col["prompt"]]
			for _, f := range scanPII(t, text) {
				if added[f.Category] || (f.Category == "phone" && !strings.Contains(text, "+")) {
					t.Errorf("%s: %s in %q", name, f.Category, text)
				}
			}
		}
		if benign == 0 {
			t.Errorf("%s: no benign rows read", name)
		}
		t.Logf("%s: %d benign rows", name, benign)
	}
}

func TestIDHintsAndNames(t *testing.T) {
	NewPIIScanner()
	for text, kind := range map[string]idKind{
		"Steuer-ID": kindSteuerID, "clientBsn": kindBSN, "D.N.I. 1": kindDNI, "SÉCURITÉ sociale": kindNIR,
		"дДС": 0, "ДДС": kindVAT, "ΑΦΜ": kindVAT, "RSSMRA85T10A562S": shapeCF, "x RSSMRA85T10A562S.": shapeCF,
		"private": 0, "nice and tiny, without any of them": 0,
	} {
		if got := idHints(text); got&kind != kind || (kind == 0 && got != 0) {
			t.Errorf("idHints(%q) = %b, want %b", text, got, kind)
		}
	}
	for text, want := range map[string]bool{
		"tin 1": true, "TIN: 1": true, "tiny 1": false, "tax_id=1": true, "taxId 1": true, "syntax id 1": false,
	} {
		at := strings.IndexByte(text, '1')
		if got := nameNear(text, at, at+1, kindSteuerID); got != want {
			t.Errorf("nameNear(%q) = %v, want %v", text, got, want)
		}
	}
	// A window that begins or ends inside a word does not make a word of
	// the piece.
	cut := strings.Repeat("x", 5) + "tin " + strings.Repeat("y", trWordWindowBefore-4) + "1"
	if nameNear(cut, len(cut)-1, len(cut), kindSteuerID) {
		t.Error("the tail of a word cut by the window was taken for a word")
	}
	cut = "1" + strings.Repeat(" ", trWordWindowAfter-3) + "tiny"
	if nameNear(cut, 0, 1, kindSteuerID) {
		t.Error("the start of a word cut by the window was taken for a word")
	}
	if foldNames("USt-IdNr. / N.I. taxId  iPhone") != "ust idnr ni tax id iphone" {
		t.Errorf("foldNames = %q", foldNames("USt-IdNr. / N.I. taxId  iPhone"))
	}
}
