package scanner

import (
	"bytes"
	"context"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/yatuk/tamga/internal/scanner/normalize"

	"github.com/yatuk/tamga/internal/scanner/tckn"
)

// piiPattern describes a compiled PII detector with optional post-validation.
type piiPattern struct {
	Name       string
	Regex      *regexp.Regexp
	Severity   string
	confidence float64
	validate   func(string) bool
	// refine narrows a match to the identifier inside it and returns its
	// length, or false when there is none. It replaces validate.
	refine func(string) (int, bool)
	// needsContext, when set, requires one of these words near the match.
	needsContext []string
	// forwardOnly keeps the pattern off the reversed-digits variant.
	forwardOnly bool
	// checked, when set, runs the pattern on the checked readings too:
	// groups of digits joined across slashes, underscores, commas and line
	// breaks (normalize.JoinDigitGroups), and runs of letters and digits
	// turned round (normalize.ReverseRuns). Those readings make a number
	// out of what may be several, or a word out of one read backwards, so
	// only a pattern whose matches carry a check digit is run there, and
	// checked is a further test of the match on top of validate or refine.
	checked func(matched string) bool
	// skip, when set, rejects a match for where it stands in the text: it
	// is something else there than what the pattern is looking for.
	skip func(text string, loc []int) bool
	// gate, when set, names ASCII stems of which one must occur in a text
	// (in any case) for the pattern to be run on it at all.
	gate []string
	// hints, when set, are the kinds of names of which one must occur in a
	// text for the pattern to be run on it (pii_id_names.go). It is gate
	// for patterns with many words: all of them are looked for in one pass.
	hints idKind
	// find, when set, is run in place of Regex and returns the spans the
	// pattern matches.
	find func(text string) [][]int
	// fingerprint, when set, tells apart two values with the same masked
	// match (Finding.fp).
	fingerprint func(matched string) uint64
	// factor, when it has a format part, is the pattern's confidence
	// breakdown; without it calculatePIIConfidence decides.
	factor ConfidenceFactor
}

// accept decides whether the match at loc is a finding for p, and returns the
// span to report. text is the string the pattern ran on.
func (p piiPattern) accept(text string, loc []int) ([]int, bool) {
	if p.skip != nil && p.skip(text, loc) {
		return nil, false
	}
	matched := text[loc[0]:loc[1]]
	if p.refine != nil {
		n, ok := p.refine(matched)
		if !ok {
			return nil, false
		}
		loc = []int{loc[0], loc[0] + n}
	} else if p.validate != nil && !p.validate(matched) {
		return nil, false
	}
	if len(p.needsContext) > 0 && !hasContextNearby(text, loc[0], p.needsContext) {
		return nil, false
	}
	return loc, true
}

var (
	piiPatterns []piiPattern
	ipv4Regex   *regexp.Regexp
	piiOnce     sync.Once
)

func compilePIIPatterns() {
	// Octets allow single-digit values (e.g. 8.8.8.8); invalid ranges are dropped by net.ParseIP.
	ipv4Regex = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`)

	piiPatterns = []piiPattern{
		{
			Name:     "credit_card",
			Regex:    regexp.MustCompile(`\b(?:\d{4}[-\s.]?){3}\d{4}\b|\b\d{13,19}\b`),
			Severity: "critical",
			validate: func(m string) bool {
				d := digitsOnly(m)
				if len(d) < 13 || len(d) > 19 {
					return false
				}
				// A single repeated digit passes Luhn for some lengths
				// (sixteen zeros) and is a placeholder, not a card.
				if allSameDigit(d) {
					return false
				}
				return validLuhn(d)
			},
			// An IMEI or a MERSİS number that the text names as one
			// (pii_tr_ids.go), or a French NIR (pii_eu_ids.go).
			skip: func(text string, loc []int) bool {
				return labelledNotACard(text, loc) || namedOtherwise(text, loc)
			},
			// Luhn passes one number in ten. In a checked reading the
			// number must also start the way a card of its length does.
			checked:    cardIssuerShape,
			confidence: 0.95,
		},
		{
			Name:       "ssn",
			Regex:      regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			Severity:   "critical",
			validate:   nil,
			confidence: 0.88,
		},
		{
			Name:     "tc_kimlik",
			Regex:    regexp.MustCompile(`\b[1-9]\d{10}\b`),
			Severity: "critical",
			validate: func(m string) bool {
				d := digitsOnly(m)
				if len(d) != 11 {
					return false
				}
				return validTCKN(d)
			},
			skip: namedNotTurkish,
			// Two check digits: one number in a hundred passes.
			checked:    func(string) bool { return true },
			confidence: 0.95,
		},
		{
			Name: "iban",
			Regex: regexp.MustCompile(
				`(?i)\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){11,30}\b`,
			),
			Severity: "critical",
			// The pattern runs on into the words after the number
			// ("TR33… hesabıma"); the country's length says where it ends.
			refine: ibanSpan,
			// The country's length and the mod-97 check.
			checked:    func(string) bool { return true },
			confidence: 0.95,
		},
		{
			Name: "email",
			Regex: regexp.MustCompile(
				`(?i)\b[a-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\b`,
			),
			Severity: "high",
			validate: func(m string) bool {
				return validEmailRFC5322Pragmatic(m)
			},
			// "https://user:password@example.com" holds no address. Its
			// credentials are the secret scanner's (url_credentials).
			skip: func(text string, loc []int) bool {
				return isAgentTrailerAddress(text[loc[0]:loc[1]]) || inURLUserinfo(text, loc)
			},
			confidence: 0.82,
		},
		{
			Name: "phone_tr",
			Regex: regexp.MustCompile(
				// No leading \b: '+' is non-word; "Ara +90 ..." would otherwise miss.
				// Mobile (5xx) and landline (2xx–4xx) area codes, with or
				// without brackets: "0 (532) 123 45 67", "+90 212 555 11 22".
				`(?i)(?:\+90|\b0)[\s-]?\(?[2-5]\d{2}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}\b`,
			),
			Severity: "high",
			validate: func(m string) bool {
				return validTRPhone(m)
			},
			skip: namedNotPhoneTR,
			// The reversed reading is for an identity number written
			// backwards. Turned round, eleven digits of a version string
			// ("26.1215.22330") read as a landline number.
			forwardOnly: true,
			confidence:  0.88,
		},
		{
			Name: "phone",
			Regex: regexp.MustCompile(
				// International numbers are only taken with their "+" prefix;
				// a bare digit run is an order number as often as a phone.
				`\+[1-9]\d{0,2}[\s-]?(?:\(\d{1,4}\)|\d{1,4})(?:[\s-]?\d{2,5}){1,4}\b`,
			),
			Severity: "high",
			validate: func(m string) bool {
				d := digitsOnly(m)
				// E.164: at most 15 digits. Turkish numbers are phone_tr's.
				return len(d) >= 10 && len(d) <= 15 && !strings.HasPrefix(d, "90")
			},
			forwardOnly: true,
			confidence:  0.85,
		},
		{
			Name: "vkn",
			// A ten digit run is a tax number only next to a word that says so.
			Regex:    regexp.MustCompile(`\b\d{10}\b`),
			Severity: "high",
			validate: func(m string) bool {
				return validVKN(m)
			},
			needsContext: []string{"vergi", "vkn", "tax id", "tax number"},
			skip:         namedNotTurkish,
			forwardOnly:  true,
			confidence:   0.85,
		},
		{
			Name:       "passport_number",
			Regex:      regexp.MustCompile(`(?i)\b(passport\s*(no|number|#)?[:\s]*[A-Z0-9]{6,12})\b`),
			Severity:   "high",
			validate:   nil,
			confidence: 0.85,
		},
		{
			Name:     "date_of_birth",
			Regex:    regexp.MustCompile(`(?i)\b((?:DOB|birth|born|doğum\s*tarihi)[:\s]*\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4})\b`),
			Severity: "high",
			validate: func(m string) bool {
				return len(m) >= 8 && len(m) <= 30
			},
			confidence: 0.75,
		},
		{
			Name:       "medical_record",
			Regex:      regexp.MustCompile(`(?i)\b(medical\s*record\s*(?:number|no|#)?[:\s]*\d{4,12})\b`),
			Severity:   "high",
			validate:   nil,
			confidence: 0.80,
		},
		{
			Name:       "npi_number",
			Regex:      regexp.MustCompile(`(?i)\b(NPI[:\s]*\d{10}|National\s+Provider\s+ID[:\s]*\d{10})\b`),
			Severity:   "high",
			validate:   nil,
			confidence: 0.85,
		},
		{
			Name:       "dea_number",
			Regex:      regexp.MustCompile(`(?i)\b(DEA\s*(?:number|#)?[:\s]*[A-Z]{2}\d{7})\b`),
			Severity:   "high",
			validate:   nil,
			confidence: 0.85,
		},
	}
	piiPatterns = append(piiPatterns, trIDPatterns()...)
	piiPatterns = append(piiPatterns, euIDPatterns()...)
}

// PIIScanner detects personally identifiable information using compiled regexp patterns.
// Patterns are compiled once (sync.Once) and reused across all requests.
type PIIScanner struct{}

// NewPIIScanner creates a scanner that detects personally identifiable information.
func NewPIIScanner() *PIIScanner {
	piiOnce.Do(compilePIIPatterns)
	return &PIIScanner{}
}

func (s *PIIScanner) Name() string { return "pii" }

// Scan stops between two patterns when the context ends, and then returns
// what it found together with an ErrScanDegraded error: the text was not
// searched completely, and the caller must not read the result as clean.
func (s *PIIScanner) Scan(ctx context.Context, content []byte) ([]Finding, error) {
	piiOnce.Do(compilePIIPatterns)
	st := &scanStop{ctx: ctx, scanner: s.Name()}
	if st.stopped() {
		return nil, st.err
	}
	var findings []Finding
	contentStr := string(content)

	// Normalize to detect Unicode-evaded PII (mathematical bold, fullwidth, homoglyphs).
	// De-leeting maps digits to letters ("1000" → "iooo") to unmask leet
	// words. That is right for injection phrases and wrong for identifiers:
	// it would erase the digits that number-word expansion just produced.
	normOpts := normalize.Default()
	normOpts.Deleet = false
	views := readingsFor(ctx, contentStr, normOpts)

	// The text as written.
	if !scanPIIView(st, &findings, normalize.SourceView(contentStr), "", readAll) {
		return findings, st.err
	}
	findings = append(findings, scanIPv4(content)...)

	// The same text read for what its characters show (fullwidth and
	// mathematical digits, look-alike letters, zero-width splits, entities,
	// number words). A match there is put back on the bytes it was read
	// from, so it can be masked like any other.
	if views.Canonical.Text != contentStr {
		if !scanPIIView(st, &findings, views.Canonical, viaNormalized, readAll) {
			return findings, st.err
		}
	}
	if views.Rot13.Text != "" {
		if !scanPIIView(st, &findings, views.Rot13, viaNormalized, readAll) {
			return findings, st.err
		}
	}
	if !scanDigitReadings(st, &findings, views.Canonical) {
		return findings, st.err
	}

	// What the text decodes to (base64, hex, hidden characters) is another
	// text. A value found only there has no place in this one.
	if len(views.Decoded) > 0 {
		decoded := normalize.View{Text: strings.Join(views.Decoded, "\n")}
		if !scanPIIView(st, &findings, decoded, viaNormalized, readAll) {
			return findings, st.err
		}
		if !scanDigitReadings(st, &findings, decoded) {
			return findings, st.err
		}
	}

	return findings, nil
}

// Bounds of the runs the reversed-text reading turns round: from the
// shortest card number to the longest IBAN with room to spare. Eleven
// digits, a TCKN, are the reversed-digits reading's.
const (
	minReversedRun = 13
	maxReversedRun = 64
)

// scanDigitReadings runs the patterns over the readings of v that move the
// digits of a number about, each made from the one before:
//
//   - the separators between digits removed (dots, spaces, dashes);
//   - eleven-digit runs read backwards, a TCKN written in reverse.
//     Reversing is an evasion for checksummed identifiers; any number read
//     backwards looks like some phone number, so the forward-only patterns
//     stay off it;
//   - groups of digits joined across slashes, underscores, commas, tabs
//     and line breaks, and runs of 13 to 64 letters and digits turned
//     round: a card, an IBAN or a TCKN written "4111/1111/1111/1111" or
//     "623148754687915001600033RT". These two readings are checked: only
//     the patterns with a check digit are run on them.
//
// It returns false when the scan was stopped.
func scanDigitReadings(st *scanStop, findings *[]Finding, v normalize.View) bool {
	stripped := normalize.StripDigitSeparators(v)
	if stripped.Text != v.Text {
		if !scanPIIView(st, findings, stripped, viaDigitSeparators, readAll) {
			return false
		}
	}
	if reversed := normalize.ReverseDigitRuns(stripped); reversed.Text != stripped.Text {
		if !scanPIIView(st, findings, reversed, viaReversedDigits, readReversed) {
			return false
		}
	}
	joined := normalize.JoinDigitGroups(stripped)
	if joined.Text != stripped.Text {
		if !scanPIIView(st, findings, joined, viaDigitSeparators, readChecked) {
			return false
		}
	}
	if turned := normalize.ReverseRuns(joined, "", minReversedRun, maxReversedRun); turned.Text != joined.Text {
		if !scanPIIView(st, findings, turned, viaReversedText, readChecked) {
			return false
		}
	}
	return true
}

// How a finding says the reading it was made in (Metadata["detected_via"]).
const (
	viaNormalized      = "unicode_normalization"
	viaDigitSeparators = "digit_separators_removed"
	viaReversedDigits  = "reversed_digits"
	viaReversedText    = "reversed_text"
)

// Which of the patterns scanPIIView runs on a reading.
type piiReading int

const (
	// readAll runs every pattern.
	readAll piiReading = iota
	// readReversed keeps the forward-only patterns off a reading whose
	// digits were turned round.
	readReversed
	// readChecked runs only the patterns that have a checked test, and
	// that test as well.
	readChecked
)

// scanPIIView runs the patterns over one reading of the text and appends
// what they find. via names the reading and is empty for the text as
// written. mode says which of the patterns run on it. It returns false when
// the scan was stopped.
//
// A match in a reading that knows where its bytes came from (a located
// view) is reported at the span of the text it was read from. One in a
// reading that does not keeps the offsets of the reading, which
// placeFinding discards: the value is known to be there, not where.
func scanPIIView(st *scanStop, findings *[]Finding, view normalize.View, via string, mode piiReading) bool {
	text := view.Text
	raw := []byte(text)
	hints := idHints(text)
	for _, p := range piiPatterns {
		if (mode == readReversed && p.forwardOnly) || (mode == readChecked && p.checked == nil) {
			continue
		}
		if len(p.gate) > 0 && !anyStemFold(text, p.gate) {
			continue
		}
		if p.hints != 0 && hints&p.hints == 0 {
			continue
		}
		if st.stopped() {
			return false
		}
		var matches [][]int
		if p.find != nil {
			matches = p.find(text)
		} else {
			matches = p.Regex.FindAllIndex(raw, -1)
		}
		for _, loc := range matches {
			loc, ok := p.accept(text, loc)
			if !ok {
				continue
			}
			matched := text[loc[0]:loc[1]]
			if mode == readChecked && !p.checked(matched) {
				continue
			}
			masked := maskContent(matched)
			if p.Name == "credit_card" {
				masked = maskPAN(matched)
			}
			score := calculatePIIConfidence(p.Name, text, loc[0], matched)
			metadata := map[string]string{}
			var fp uint64
			if p.Name == "credit_card" {
				addCardMetadata(metadata, matched)
				fp = cardFingerprint(matched)
			}
			if p.fingerprint != nil {
				fp = p.fingerprint(matched)
			}
			if p.factor.Format > 0 {
				score = CalculateConfidence(p.factor)
			}
			if p.Name == "tc_kimlik" {
				d := digitsOnly(matched)
				if reason, ok := tckn.IsDenylisted(d); ok {
					metadata["denylist_reason"] = reason
					metadata["denylist_match"] = "true"
					// Recalculate the full score so Action, Total, and Reasoning stay consistent.
					score = CalculateConfidence(ConfidenceFactor{
						Format:    WFormat,
						Algorithm: WAlgorithm,
						Context:   WContext,
						Database:  WDatabase,
					})
				}
			}
			f := Finding{
				Type:            "pii",
				Category:        p.Name,
				Severity:        p.Severity,
				Match:           masked,
				StartPos:        loc[0],
				EndPos:          loc[1],
				Confidence:      float64(score.Total) / 100.0,
				ConfidenceScore: &score,
				Metadata:        metadata,
				fp:              fp,
			}
			if via != "" {
				f.ActionTaken = string(ActionRedact)
				locateInView(&f, view, via)
			}
			*findings = append(*findings, f)
		}
	}
	return true
}

func scanIPv4(content []byte) []Finding {
	var findings []Finding
	if ipv4Regex == nil {
		return nil
	}
	matches := ipv4Regex.FindAllIndex(content, -1)
	for _, loc := range matches {
		matched := string(content[loc[0]:loc[1]])
		ip := net.ParseIP(matched)
		if ip == nil || ip.To4() == nil {
			continue
		}
		if isPrivateOrSpecialIPv4(ip) {
			score := CalculateConfidence(ConfidenceFactor{Format: WFormat})
			findings = append(findings, Finding{
				Type:            "pii",
				Category:        "ip_private",
				Severity:        "low",
				Match:           maskContent(matched),
				StartPos:        loc[0],
				EndPos:          loc[1],
				Confidence:      float64(score.Total) / 100.0,
				ConfidenceScore: &score,
			})
		} else {
			score := CalculateConfidence(ConfidenceFactor{Format: WFormat, Context: WContext})
			findings = append(findings, Finding{
				Type:            "pii",
				Category:        "ip_public",
				Severity:        "medium",
				Match:           maskContent(matched),
				StartPos:        loc[0],
				EndPos:          loc[1],
				Confidence:      float64(score.Total) / 100.0,
				ConfidenceScore: &score,
			})
		}
	}
	return findings
}

func calculatePIIConfidence(category, content string, pos int, matched string) ConfidenceScore {
	factor := ConfidenceFactor{Format: WFormat}
	category = strings.ToLower(strings.TrimSpace(category))

	switch category {
	case "credit_card":
		d := digitsOnly(matched)
		if validLuhn(d) {
			factor.Algorithm = WAlgorithm
		}
		if LookupBIN(d) != nil {
			factor.Database = WDatabase
		}
		if hasContextNearby(content, pos, []string{"credit card", "kredi kartı", "card", "cvv", "cvc", "expiry"}) {
			factor.Context = WContext
		}
	case "tc_kimlik":
		if validTCKN(digitsOnly(matched)) {
			factor.Algorithm = WAlgorithm
		}
		if hasContextNearby(content, pos, []string{"kimlik", "tc", "tckn"}) {
			factor.Context = WContext
		}
	case "iban":
		if validIBAN(matched) {
			factor.Algorithm = WAlgorithm
		}
		if hasContextNearby(content, pos, []string{"iban", "hesap", "account"}) {
			factor.Context = WContext
		}
	case "email":
		if validEmailRFC5322Pragmatic(matched) {
			factor.Algorithm = 20
		}
		if hasContextNearby(content, pos, []string{"email", "e-posta", "mail"}) {
			factor.Context = WContext
		}
	case "phone_tr":
		if validTRPhone(matched) {
			factor.Algorithm = 20
		}
		if hasContextNearby(content, pos, []string{"telefon", "phone", "gsm", "cep"}) {
			factor.Context = WContext
		}
	default:
		// ssn/ip and other categories keep baseline format confidence for now.
	}

	return CalculateConfidence(factor)
}

func hasContextNearby(content string, pos int, keywords []string) bool {
	if hasContextNearbyDFA(content, pos, keywords) {
		return true
	}
	start := max(0, pos-60)
	end := min(len(content), pos+60)
	window := strings.ToLower(content[start:end])
	for _, kw := range keywords {
		if strings.Contains(window, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func hasContextNearbyDFA(content string, pos int, keywords []string) bool {
	dfa := LoadDFA()
	if dfa == nil || len(content) == 0 || len(keywords) == 0 {
		return false
	}
	start := max(0, pos-60)
	end := min(len(content), pos+60)
	window := []byte(content[start:end])
	matches := dfa.ScanBytes(window)
	if len(matches) == 0 {
		return false
	}
	kwSet := make(map[string]struct{}, len(keywords))
	for _, kw := range keywords {
		kwSet[strings.ToLower(strings.TrimSpace(kw))] = struct{}{}
	}
	for _, m := range matches {
		if m.Type != "context" {
			continue
		}
		if _, ok := kwSet[m.Pattern]; ok {
			return true
		}
	}
	return false
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func validLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		n := int(c - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// validTCKN validates an 11-digit Turkish national ID number (algorithmic).
func validTCKN(d string) bool {
	if len(d) != 11 {
		return false
	}
	if d[0] == '0' {
		return false
	}
	digs := make([]int, 11)
	for i := 0; i < 11; i++ {
		if d[i] < '0' || d[i] > '9' {
			return false
		}
		digs[i] = int(d[i] - '0')
	}
	odd := digs[0] + digs[2] + digs[4] + digs[6] + digs[8]
	even := digs[1] + digs[3] + digs[5] + digs[7]
	v := ((odd*7-even)%10 + 10) % 10
	if v != digs[9] {
		return false
	}
	sum10 := 0
	for i := 0; i < 10; i++ {
		sum10 += digs[i]
	}
	return sum10%10 == digs[10]
}

// validIBAN validates IBAN (ISO 13616) check digits (mod 97).
//
// White space anywhere in raw is dropped: ibanSpan counts past spaces, tabs
// and line breaks, and an IBAN written one group to a line is the same
// IBAN.
func validIBAN(raw string) bool {
	s := strings.ToUpper(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, raw))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	if len(s) < 4 {
		return false
	}
	rearranged := s[4:] + s[:4]
	var num strings.Builder
	for _, r := range rearranged {
		switch {
		case r >= '0' && r <= '9':
			num.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			v := int(r - 'A' + 10)
			num.WriteString(strconv.Itoa(v))
		default:
			return false
		}
	}
	rem := 0
	ns := num.String()
	for i := 0; i < len(ns); i++ {
		rem = (rem*10 + int(ns[i]-'0')) % 97
	}
	return rem == 1
}

// userinfoLookBack bounds the walk back from an "@" to the "://" of its URL.
// The url_credentials pattern takes a user name of up to 64 characters and a
// password of up to 128.
const userinfoLookBack = 256

// inURLUserinfo reports whether the "@" of the e-mail shaped match at loc is
// the one that ends the userinfo part of a URL (RFC 3986, section 3.2.1):
// "scheme://user:password@host" or "scheme://user@host". What stands before
// it is then a user name or a password, and what follows a host.
//
// Userinfo runs from the "://" to the "@" without a "/", "?" or "#", so an
// address in a path or a query ("https://example.com/?email=a@b.com") is
// not in it, and neither is one after "mailto:", which has no "//".
func inURLUserinfo(text string, loc []int) bool {
	at := strings.LastIndexByte(text[loc[0]:loc[1]], '@')
	if at < 0 {
		return false
	}
	at += loc[0]
	for i := at - 1; i >= 2 && at-i <= userinfoLookBack; i-- {
		switch c := text[i]; {
		case c == '/':
			// The first slash before the "@" is either the end of "://",
			// with a scheme before it, or part of a path.
			return text[i-1] == '/' && text[i-2] == ':' && i >= 3 && isSchemeChar(text[i-3])
		case c == '?' || c == '#' || c == '@' || c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>':
			return false
		}
	}
	return false
}

// agentTrailerAddress is the sender Claude Code writes in the co-author line
// of a commit message. It stands in the instructions of every request, takes
// no mail and names nobody. Masked, the mask ended up in the user's commits.
//
// The second spelling is the first one in ROT13, a reading the scanner also
// makes of a text: the address as written is an e-mail shape there again. No
// mailbox can have it, since "pbz" is no top-level domain.
const (
	agentTrailerAddress      = "noreply@anthropic.com"
	agentTrailerAddressRot13 = "abercyl@naguebcvp.pbz"
)

// isAgentTrailerAddress reports whether an e-mail match is that address and
// nothing more. Any other address, another "noreply" one included, is a
// finding: whether it names a person cannot be told from its text.
func isAgentTrailerAddress(match string) bool {
	return strings.EqualFold(match, agentTrailerAddress) || strings.EqualFold(match, agentTrailerAddressRot13)
}

func isSchemeChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
}

func validEmailRFC5322Pragmatic(s string) bool {
	at := strings.LastIndex(s, "@")
	if at <= 0 || at >= len(s)-1 {
		return false
	}
	local, domain := s[:at], s[at+1:]
	if len(local) > 64 || len(domain) > 253 {
		return false
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") {
		return false
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		strings.Contains(domain, "..") {
		return false
	}
	for _, r := range local {
		if !isEmailLocalChar(r) {
			return false
		}
	}
	if !strings.Contains(domain, ".") {
		return false
	}
	for _, r := range domain {
		if !isEmailDomainChar(r) {
			return false
		}
	}
	// No top-level domain is all digits (RFC 3696, section 2). What looks
	// like an address there is a package pinned to a version, "chartkit@4.2.1",
	// or a user at an IP address, which is written in brackets.
	if allDigits(domain[strings.LastIndexByte(domain, '.')+1:]) {
		return false
	}
	return true
}

func isEmailLocalChar(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case strings.ContainsRune("!#$%&'*+/=?^_`{|}~.-", r):
		return true
	default:
		return false
	}
}

func isEmailDomainChar(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '-' || r == '.':
		return true
	default:
		return false
	}
}

// validTRPhone accepts a Turkish number with its trunk prefix: 0 or +90,
// then an area code starting 2–5 (landline 2xx–4xx, mobile 5xx) and seven
// digits.
func validTRPhone(s string) bool {
	n := digitsOnly(s)
	switch len(n) {
	case 12:
		return strings.HasPrefix(n, "90") && n[2] >= '2' && n[2] <= '5'
	case 11:
		return n[0] == '0' && n[1] >= '2' && n[1] <= '5'
	default:
		return false
	}
}

// allDigits reports whether s is one or more ASCII digits.
func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func allSameDigit(d string) bool {
	for i := 1; i < len(d); i++ {
		if d[i] != d[0] {
			return false
		}
	}
	return len(d) > 0
}

// validVKN checks the check digit of a Turkish tax number (vergi kimlik
// numarası): ten digits, the tenth computed from the first nine.
func validVKN(s string) bool {
	if len(s) != 10 || allSameDigit(s) {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		a := (int(s[i]-'0') + 9 - i) % 10
		b := (a * (1 << (9 - i))) % 9
		if a != 0 && b == 0 {
			b = 9
		}
		sum += b
	}
	return (10-sum%10)%10 == int(s[9]-'0')
}

// ibanLengths is the registered IBAN length per country (ISO 13616 registry).
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
	"BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
	"CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
	"FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
	"GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
	"IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
	"MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29,
	"PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19,
	"SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20,
}

// ibanSpan finds the IBAN at the start of m and returns its length in m.
// m may run on past the number; the country code fixes how many characters
// belong to it, and the mod-97 check confirms them.
func ibanSpan(m string) (int, bool) {
	if len(m) < 4 {
		return 0, false
	}
	want, known := ibanLengths[strings.ToUpper(m[:2])]
	if !known {
		return 0, false
	}
	seen := 0
	for i := 0; i < len(m); i++ {
		c := m[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		seen++
		if seen == want {
			// The number must end here, not sit inside a longer token.
			if i+1 < len(m) && isASCIIAlnum(m[i+1]) {
				return 0, false
			}
			if !validIBAN(m[:i+1]) {
				return 0, false
			}
			return i + 1, true
		}
	}
	return 0, false
}

// cardIssuerShape reports whether a card number's digits start the way the
// numbers of a network of that length do (the issuer ranges the networks
// publish): Visa, Mastercard, American Express, Discover, JCB, Diners Club,
// UnionPay and Troy. It is the further test of the checked readings, where
// Luhn alone would take one number in ten.
func cardIssuerShape(m string) bool {
	d := digitsOnly(m)
	n := len(d)
	if n < 13 || n > 19 {
		return false
	}
	prefix := func(k int) int {
		v, _ := strconv.Atoi(d[:k])
		return v
	}
	p2, p3, p4 := prefix(2), prefix(3), prefix(4)
	switch {
	case d[0] == '4': // Visa
		return n == 13 || n == 16 || n == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		return n == 16
	case p2 == 34, p2 == 37: // American Express
		return n == 15
	case p4 == 6011, p3 >= 644 && p3 <= 649, p2 == 65: // Discover
		return n >= 16
	case p4 >= 3528 && p4 <= 3589: // JCB
		return n >= 16
	case p3 >= 300 && p3 <= 305, p2 == 36, p2 == 38, p2 == 39: // Diners Club
		return n >= 14
	case p2 == 62: // UnionPay
		return n >= 16
	case p4 == 9792: // Troy
		return n == 16
	}
	return false
}

func isASCIIAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isPrivateOrSpecialIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4[0] == 10 {
		return true
	}
	if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	if ip4[0] == 127 {
		return true
	}
	if ip4[0] == 169 && ip4[1] == 254 {
		return true
	}
	return false
}

// maskPAN keeps the last four digits of a card number and nothing else of
// it, as a receipt does.
// Example: 4532015112830366 → ************0366
//
// The first six and the last four are the most PCI DSS lets be shown, and
// only to someone who needs to see them (v4.0, 3.4.1). A finding's match
// goes to a log, a live feed and an export that anyone who may read events
// reads, so it holds the least that still lets an operator tell which card
// a row is about. The number of digits is kept: the network, which the
// finding names beside the match (card_brand), gives it away anyhow.
func maskPAN(pan string) string {
	d := digitsOnly(pan)
	if len(d) < 13 {
		return maskContent(pan) // fallback to generic masking
	}
	return strings.Repeat("*", len(d)-4) + d[len(d)-4:]
}

// addCardMetadata notes what the issuer table says about a card: its
// network, whether it is a credit or a debit card, and the issuer and its
// country. All four come from a public table and say what kind of card it
// is. The prefix they were looked up by (the BIN, the number's first six or
// eight digits) is part of the number and is not written down.
func addCardMetadata(metadata map[string]string, pan string) {
	bin := LookupBIN(pan)
	if bin == nil {
		return
	}
	metadata["card_brand"] = bin.Brand
	metadata["card_type"] = bin.Type
	metadata["bank_name"] = bin.BankName
	metadata["country"] = bin.CountryCode
}

// cardFingerprint tells two card numbers apart whose matches are the same
// because they end in the same four digits, as secretFingerprint does for
// secrets. Separators are ignored: one number found as written and again in
// a view without its spaces is one number.
func cardFingerprint(pan string) uint64 {
	return secretFingerprint(digitsOnly(pan))
}

// maskContent replaces middle characters with asterisks for safe logging.
func maskContent(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	runes := []rune(s)
	for i := 2; i < len(runes)-2; i++ {
		if runes[i] != ' ' && runes[i] != '-' {
			runes[i] = '*'
		}
	}
	return string(runes)
}

// RedactContent replaces the matches of the given findings in content with
// placeholder tokens. It masks every finding it is given that can be masked
// (see maskableTypes); the caller decides which the policy wants masked.
// It builds the redacted output from scratch by walking findings in ascending
// StartPos order, copying non-finding regions and inserting placeholders.
// This eliminates index-drift bugs caused by in-place replacement on a
// changing buffer where stale original offsets were used.
//
// Findings that overlap are one stretch of text and get one placeholder, the
// first one's: the same value reported twice used to be masked twice, and a
// finding starting inside another left the tail of the first in the output.
// A finding made in a reading of the text that does not know where its bytes
// came from is skipped: its offsets are not offsets into content.
func RedactContent(content []byte, findings []Finding) []byte {
	var redactFindings []Finding
	for _, f := range findings {
		if !redactable(f) || viewOnly(f) {
			continue
		}
		if f.StartPos < 0 || f.EndPos < 0 || f.StartPos >= f.EndPos || f.EndPos > len(content) {
			continue
		}
		redactFindings = append(redactFindings, f)
	}

	if len(redactFindings) == 0 {
		out := make([]byte, len(content))
		copy(out, content)
		return out
	}

	sort.SliceStable(redactFindings, func(i, j int) bool {
		if redactFindings[i].StartPos != redactFindings[j].StartPos {
			return redactFindings[i].StartPos < redactFindings[j].StartPos
		}
		return redactFindings[i].EndPos > redactFindings[j].EndPos
	})

	var buf bytes.Buffer
	pos := 0
	for i, f := range redactFindings {
		if i > 0 && f.StartPos < pos {
			// Overlaps what was just masked: the mask grows to cover it.
			if f.EndPos > pos {
				pos = f.EndPos
			}
			continue
		}
		buf.Write(content[pos:f.StartPos])
		buf.WriteString(MaskMarker(f))
		pos = f.EndPos
	}
	if pos < len(content) {
		buf.Write(content[pos:])
	}
	return buf.Bytes()
}
