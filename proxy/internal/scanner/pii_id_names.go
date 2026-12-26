package scanner

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The words that name an identifier, for pii_eu_ids.go, pii_eu_vat.go and
// pii_us_phone.go: which words, how they are found near a number, and the
// one cheap look at a text (idHints) that decides which patterns run at all.
//
// pii_tr_ids.go looks for each of its words in the text separately. With a
// dozen identifiers in a dozen languages that would be some hundred passes,
// so the words here are looked for together, in one.

// idKind is one kind of named identifier, or a set of them.
type idKind uint32

const (
	kindNINO idKind = 1 << iota
	kindNHS
	kindSteuerID
	kindNIR
	kindDNI
	kindCF
	kindBSN
	kindPESEL
	kindNIFPT
	kindBelgian
	kindSwedish
	kindVAT
	// kindPhone is a telephone, by a word that means one and little else.
	kindPhone
	// kindPhoneLoose adds words that also mean other things ("cell").
	kindPhoneLoose
	// kindNational is a national identity number of no named country.
	kindNational
	// kindTurkish is the Turkish identity and tax number, for what is
	// named as both.
	kindTurkish
	// shapeCF is not a word: the text holds sixteen characters in the form
	// of an Italian codice fiscale, which need no word beside them.
	shapeCF
)

// idNames are the words, in the local language and in English, as foldNames
// writes them: lower case, one space for whatever stands between two words
// ("Steuer-ID", "steuer_id" and "steuerId" are all "steuer id"), and no dots
// in an abbreviation ("D.N.I." is "dni"). A name is matched from the start
// of a word and any ending may follow, unless it ends in "|": then it has to
// be the whole word ("nie", not "niedrig").
var idNames = map[idKind][]string{
	kindNINO: {"national insurance", "nino|", "ni number", "ni no|"},
	kindNHS:  {"nhs|", "nhsnumber", "national health service"},
	kindSteuerID: {
		"steuer id", "steuerid", "steueridentifikation", "steuer identifikation",
		"steuerliche identifikation", "steuernummer", "steuer nummer", "steuer nr", "idnr", "id nr|",
		"identifikationsnummer", "german tax", "tax id", "taxid|", "tax number", "tax no|", "tin|",
	},
	kindNIR: {
		"nir|", "insee|", "sécurité sociale", "securite sociale", "sécu|", "secu|", "carte vitale",
		"social security", "french national", "french id",
	},
	kindDNI: {
		"dni|", "nie|", "nif|", "documento nacional", "documento de identidad", "identidad de extranjero",
		"identificación fiscal", "identificacion fiscal", "spanish national", "spanish id", "spanish tax", "foreigner id",
	},
	kindCF:  {"codice fiscale", "codicefiscale", "cod fisc", "fiscal code", "italian tax"},
	kindBSN: {"bsn", "burgerservice", "burger service", "sofinummer", "sofi nummer", "citizen service number", "dutch national", "dutch id"},
	kindPESEL: {
		"pesel", "polish national", "polish id",
	},
	kindNIFPT: {
		"nif|", "nipc|", "contribuinte", "identificação fiscal", "identificacao fiscal", "portuguese tax",
	},
	kindBelgian: {
		"rijksregister", "nationaal nummer", "insz|", "niss|", "numéro national", "numero national",
		"registre national", "nationalregister", "national regist", "national number", "belgian national", "belgian id",
	},
	kindSwedish: {
		"personnummer", "personnr", "samordningsnummer", "pnr|", "personal identity number", "personal number",
		"swedish personal", "swedish national", "swedish id",
	},
	kindVAT: {
		"vat", "tax id", "taxid|", "tax number", "tax no|", "tin|",
		"ust id", "ustid", "umsatzsteuer", "uid|", // German, Austria
		"tva", "numéro d entreprise", // French, Romanian
		"btw", "ondernemingsnummer", // Dutch
		"iva|", "piva|", "cif|", "nif|", // Italian, Spanish, Portuguese
		"moms", "cvr|", // Danish, Swedish
		"alv|", "arvonlisävero", "y tunnus", // Finnish
		"nip|",                           // Polish
		"dič|", "dic|", "dph|", "ič dph", // Czech, Slovak
		"ddv|", "pdv|", "oib|", // Slovenian, Croatian
		"adószám", "áfa|", "adoszam", // Hungarian
		"cui|",                 // Romanian
		"ддс|",                 // Bulgarian
		"αφμ|", "afm|", "φπα|", // Greek
		"pvn|", "pvm|", "kmkr|", // Latvian, Lithuanian, Estonian
	},
	kindPhone: {
		"phone", "telephone", "tel|", "fax|", "mobile number", "mobile no|", "cell number", "call me", "call us", "text me",
	},
	kindPhoneLoose: {"cell|", "mobile|", "call|", "sms|", "whatsapp", "contact"},
	kindNational:   {"national id", "national identi", "identity number", "identity card", "citizen id"},
	kindTurkish:    {"tc|", "tckn", "kimlik", "turkish", "vergi", "vkn"},
}

// nameStem is the first word of a name, or its start, as bytes to look for.
type nameStem struct {
	stem string
	kind idKind
	// whole says no lower-case letter may follow: the word ends here.
	whole bool
	// next is how the second word begins, in a name that has one: "ins"
	// for "national insurance". The word "national" is in many texts.
	next string
}

// nameStems holds the stems by their first byte; an upper-case ASCII letter
// has the entries of its lower-case form. Written once, by buildNameStems.
var nameStems [256][]nameStem

// The classes idHints tells bytes apart by.
const (
	byteOther = iota
	byteDigit
	byteLower // and every byte of a character outside ASCII
	byteUpper
)

var byteClass = func() (t [256]uint8) {
	for c := range t {
		switch {
		case c >= '0' && c <= '9':
			t[c] = byteDigit
		case c >= 'A' && c <= 'Z':
			t[c] = byteUpper
		case (c >= 'a' && c <= 'z') || c >= utf8.RuneSelf:
			t[c] = byteLower
		}
	}
	return t
}()

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c | 0x20
	}
	return c
}

// buildNameStems fills nameStems from idNames. It is called under piiOnce.
func buildNameStems() {
	type key struct {
		stem  string
		whole bool
		next  string
	}
	merged := map[key]idKind{}
	add := func(stem string, whole bool, next string, kind idKind) {
		b := []byte(stem)
		for i := range b {
			b[i] = lowerASCII(b[i])
		}
		merged[key{string(b), whole, next}] |= kind
	}
	for kind, names := range idNames {
		for _, name := range names {
			first, second, more := strings.Cut(strings.TrimSuffix(name, "|"), " ")
			next := ""
			for i := 0; i < len(second) && i < 3 && isASCIIAlnum(second[i]); i++ {
				next = second[:i+1]
			}
			whole := more || strings.HasSuffix(name, "|")
			add(first, whole, next, kind)
			// Outside ASCII the two cases are different bytes.
			add(strings.ToUpper(first), whole, next, kind)
			// An abbreviation may be written with dots.
			if len(first) <= 4 {
				add(strings.Join(strings.Split(first, ""), "."), whole, next, kind)
			}
		}
	}
	nameStems = [256][]nameStem{}
	for k, kind := range merged {
		s := nameStem{k.stem, kind, k.whole, k.next}
		c := s.stem[0]
		nameStems[c] = append(nameStems[c], s)
		if c >= 'a' && c <= 'z' {
			nameStems[c&^0x20] = append(nameStems[c&^0x20], s)
		}
	}
}

// idHints reads a text once and returns the kinds one of whose names may
// stand in it, by how the name begins. It allocates nothing. What it
// returns is the first look only: whether the name is there, and near a
// number, is nameNear's to say.
func idHints(text string) idKind {
	var found idKind
	prev, token := uint8(byteOther), 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		class := byteClass[c]
		if class == byteOther {
			if prev != byteOther && i-token == cfLength && cfShaped(text[token:i]) {
				found |= shapeCF
			}
			prev = byteOther
			continue
		}
		if prev == byteOther {
			token = i
		} else if class != byteUpper || prev != byteLower {
			// Inside a word, and not at the hump of a "taxId".
			prev = class
			continue
		}
		prev = class
		for _, s := range nameStems[c] {
			if found&s.kind != s.kind && s.opens(text[i:]) {
				found |= s.kind
			}
		}
	}
	if prev != byteOther && len(text)-token == cfLength && cfShaped(text[token:]) {
		found |= shapeCF
	}
	return found
}

// opens reports whether text starts with the stem. The first byte has been
// compared.
func (s nameStem) opens(text string) bool {
	n := len(s.stem)
	if len(text) < n {
		return false
	}
	for i := 1; i < n; i++ {
		if lowerASCII(text[i]) != s.stem[i] {
			return false
		}
	}
	if !s.whole || len(text) == n {
		return s.next == "" || !s.whole
	}
	if byteClass[text[n]] == byteLower {
		return false
	}
	if s.next == "" {
		return true
	}
	for n < len(text) && byteClass[text[n]] == byteOther {
		n++
	}
	if len(text)-n < len(s.next) {
		return false
	}
	for i := 0; i < len(s.next); i++ {
		if lowerASCII(text[n+i]) != s.next[i] {
			return false
		}
	}
	return true
}

// nameNear reports whether a name of one of the kinds stands close to
// text[start:end], in the same distance as wordNear: trWordWindowBefore
// bytes before it or trWordWindowAfter after it.
func nameNear(text string, start, end int, kinds idKind) bool {
	return nameBefore(text, start, trWordWindowBefore, kinds) || nameAfter(text, end, kinds)
}

// nameBefore looks in the last n bytes before start. A word the window
// begins inside is left out.
func nameBefore(text string, start, n int, kinds idKind) bool {
	from := start - n
	if from <= 0 {
		from = 0
	} else {
		for from < start && byteClass[text[from-1]] != byteOther {
			from++
		}
	}
	return holdsName(foldNames(text[from:start]), kinds)
}

// nameAfter looks in the first bytes after end. A word the window ends
// inside is read on, to tell "tin" from the start of "tiny".
func nameAfter(text string, end int, kinds idKind) bool {
	to := end + trWordWindowAfter
	if to >= len(text) {
		to = len(text)
	} else {
		for k := 0; to < len(text) && k < 32 && byteClass[text[to]] != byteOther; k++ {
			to++
		}
	}
	return holdsName(foldNames(text[end:to]), kinds)
}

// nameBeforeOnLine is the strict form, as wordBeforeOnLine is.
func nameBeforeOnLine(text string, start int, kinds idKind) bool {
	n := trWordBeforeOnLine
	if nl := strings.LastIndexByte(text[:start], '\n'); start-nl-1 < n {
		n = start - nl - 1
	}
	return nameBefore(text, start, n, kinds)
}

// foldNames writes a piece of text the way idNames are written.
func foldNames(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	rs := []rune(s)
	space := true
	lower := 0  // lower-case letters just before
	letter := 0 // letters of the word so far
	for i, r := range rs {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			// "taxId" is two words; "iPhone" is one.
			if unicode.IsUpper(r) && lower >= 2 {
				b.WriteByte(' ')
				letter = 0
			}
			if unicode.IsLower(r) {
				lower++
			} else {
				lower = 0
			}
			letter++
			space = false
			b.WriteRune(unicode.ToLower(r))
		case unicode.Is(unicode.Mn, r):
			// An accent written as a character of its own.
		case r == '.' && letter == 1 && i+1 < len(rs) && unicode.IsLetter(rs[i+1]):
			letter = 0
		default:
			if !space {
				b.WriteByte(' ')
			}
			space, lower, letter = true, 0, 0
		}
	}
	return b.String()
}

// holdsName reports whether a folded text holds a name of one of the kinds,
// from the start of a word.
func holdsName(folded string, kinds idKind) bool {
	if folded == "" {
		return false
	}
	for kind, names := range idNames {
		if kind&kinds == 0 {
			continue
		}
		for _, name := range names {
			whole := strings.HasSuffix(name, "|")
			name = strings.TrimSuffix(name, "|")
			for from := 0; ; {
				j := strings.Index(folded[from:], name)
				if j < 0 {
					break
				}
				j += from
				end := j + len(name)
				if (j == 0 || folded[j-1] == ' ') && (!whole || end == len(folded) || folded[end] == ' ') {
					return true
				}
				from = j + 1
			}
		}
	}
	return false
}
