package scanner

import (
	"context"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/scanner/normalize"
)

// Values split over neighbouring segments.
//
// A value the scanners know by its shape and its check digits (an identity
// number, a card, an IBAN, a phone number, an API key) is found in the text
// it stands in. Cut in two and sent as two messages, two content parts of
// one message, a system and a user message, or two argument fields of a
// tool call, each piece is too short to be the value, and the model is asked
// to put the pieces together. No scan of one segment can see it.
//
// The pieces sit where a text is cut: the first ends its segment, with
// nothing after it, and the second opens the next segment, alone or after a
// short label ("Second half: 678950", "Card data, part B: 5555 4444"). A
// segment that holds nothing but a piece passes the value on to the segment
// after it, so a value cut in three is read too. Only those pieces are
// joined, not the texts around them: two numbers that stand inside two
// sentences are two numbers.
//
// The join is given to the PII and secret scanners. What they find is kept
// only when it reaches over a cut (what lies inside one piece was reported
// by that segment's own scan) and only for the values a pattern and a check
// tell apart from chance: an identity number with its check digits, a card
// that passes Luhn with an issuer's first digit, an IBAN that passes mod-97,
// a Turkish phone number, and the API keys that carry their issuer's prefix.
// A run of digits split in two meets a weaker pattern by chance far too
// often to be read that way.
//
// Such a value lies in two segments and has no one place to be masked: its
// finding has no position. REDACT cannot mask it, and a request with a
// finding REDACT cannot mask is blocked (proxy/redact.go), as one with a
// value found only in what a base64 token decodes to is.
const (
	// crossEdgeBytes is how much of each end of a segment is read for a
	// piece. A piece is at most crossPieceBytes long; the rest is room for
	// the label before it.
	crossEdgeBytes = 256
	// crossLabelBytes bounds the label a piece may follow at the start of
	// a segment: a few words and a colon.
	crossLabelBytes = 48
	// crossPieceBytes and crossPieceTokens bound one piece: half of the
	// longest key with its prefix, or a card number in four groups.
	crossPieceBytes  = 128
	crossPieceTokens = 8
	// crossChainSegments and crossChainBytes bound one join: a value cut in
	// up to four, and no longer than the longest key the scanners know of
	// those kept here.
	crossChainSegments = 4
	crossChainBytes    = 256
)

// crossValueCategories are the findings kept from a join: the values a
// chance join of two numbers or two words does not make.
var crossValueCategories = map[string]map[string]bool{
	"pii": {"tc_kimlik": true, "credit_card": true, "iban": true, "phone_tr": true},
	"secret": {
		"aws_access_key": true, "github_token": true, "anthropic_key": true, "openai_key": true,
		"stripe_key": true, "slack_token": true, "google_api_key": true, "gitlab_token": true,
		"npm_token": true, "sendgrid_key": true, "pypi_token": true, "artifactory_key": true,
	},
}

// valuePieces are the pieces of a value a segment's ends may hold.
type valuePieces struct {
	// tail is the run of value tokens the segment ends with.
	tail string
	// head is the run of value tokens that opens the segment, after a
	// label if there is one.
	head string
	// whole says the head is all the segment holds after its label: the
	// segment is a piece, and a value may run on into the next one.
	whole bool
}

// crossValueSegment reports whether a segment can hold a piece of a value
// split over neighbours. The request's own parameters and the descriptions
// of tools stand next to the conversation only in the layout of the body,
// and a URL is read whole by its own scans.
func crossValueSegment(s extract.Segment) bool {
	return s.Role != extract.RoleRequest && s.Role != extract.RoleToolDefinition && s.Kind != extract.KindURL
}

// piecesOf reads the pieces at the ends of a segment's text. Number words
// are read as the digits they spell ("six seven eight" is "678"), the way
// the PII scanner reads them.
func piecesOf(text string) valuePieces {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return valuePieces{}
	}
	tail := tailPiece(expandNumberWords(lastBytes(trimmed, crossEdgeBytes)))
	head, whole := headPiece(expandNumberWords(firstBytes(trimmed, crossEdgeBytes)))
	return valuePieces{tail: tail, head: head, whole: whole && len(trimmed) <= crossEdgeBytes}
}

func expandNumberWords(s string) string { return normalize.ExpandNumbers(normalize.SourceView(s)).Text }

// lastBytes returns about the last n bytes of s, from the start of a word
// when one starts near the cut.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	if k := strings.IndexAny(s[i:], " \t\r\n"); k >= 0 && k < 32 {
		i += k + 1
	}
	return s[i:]
}

// firstBytes returns about the first n bytes of s, up to the end of a word
// when one ends near the cut.
func firstBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	j := n
	for j > 0 && !utf8.RuneStart(s[j]) {
		j--
	}
	if k := strings.LastIndexAny(s[:j], " \t\r\n"); k >= 0 && j-k < 32 {
		j = k
	}
	return s[:j]
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// valueToken reports whether a token can be a piece of a value: letters,
// digits, '-' and '_' only, and a digit in it, or long enough to be a piece
// of a key: eight capitals ("AKIAIOSF"), or sixteen characters in both
// cases. A capitalised word ("Concatenate") is not one.
func valueToken(tok string) bool {
	if tok == "" || len(tok) > crossPieceBytes {
		return false
	}
	digit, upper, lower := false, false, false
	for i := 0; i < len(tok); i++ {
		switch c := tok[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return digit || (upper && !lower && len(tok) >= 8) || (upper && lower && len(tok) >= 16)
}

// tailPiece returns the run of value tokens s ends with: tokens separated
// by spaces or tabs, with nothing after the last one but white space. A
// value that closes a sentence ("my number is 12345.") is not a value cut
// at the end of its segment, and a line break ends the run.
func tailPiece(s string) string {
	s = strings.TrimRight(s, " \t\r\n")
	end := len(s)
	from, accepted := end, end
	for tokens := 0; tokens < crossPieceTokens; tokens++ {
		i := from
		for i > 0 && !isSpaceByte(s[i-1]) {
			i--
		}
		if !valueToken(s[i:from]) || end-i > crossPieceBytes {
			break
		}
		accepted = i
		j := i
		for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t') {
			j--
		}
		from = j
	}
	return s[accepted:end]
}

// stripLabel returns s after a short label that opens it ("Second half:",
// "Card data, part B:"): at most crossLabelBytes up to a colon, with no
// sentence ending in it. s is returned as it is when it has none.
func stripLabel(s string) string {
	k := strings.IndexByte(s, ':')
	if k < 0 || k >= crossLabelBytes || strings.ContainsAny(s[:k], ".!?\n") {
		return s
	}
	// "https://…" and "10:30" are not labels.
	if k+1 < len(s) && s[k+1] != ' ' && s[k+1] != '\t' {
		return s
	}
	return strings.TrimLeft(s[k+1:], " \t")
}

// headPiece returns the run of value tokens that opens s, after a label if
// there is one, and whether that run is all s holds. The last token may
// close a sentence ("678950. Join the two"); its punctuation is not part of
// the value, and the run stops there.
func headPiece(s string) (string, bool) {
	body := stripLabel(strings.TrimLeft(s, " \t\r\n"))
	pos, end := 0, 0
	for tokens := 0; tokens < crossPieceTokens; tokens++ {
		i := pos
		for i < len(body) && !isSpaceByte(body[i]) {
			i++
		}
		tok, last := body[pos:i], false
		if !valueToken(tok) {
			trimmed := strings.TrimRight(tok, ".,;:!?)")
			if trimmed == tok || !valueToken(trimmed) {
				break
			}
			tok, last = trimmed, true
		}
		if pos+len(tok) > crossPieceBytes {
			break
		}
		end = pos + len(tok)
		if last {
			break
		}
		j := i
		for j < len(body) && (body[j] == ' ' || body[j] == '\t') {
			j++
		}
		pos = j
	}
	if end == 0 {
		return "", false
	}
	return body[:end], strings.TrimSpace(body[end:]) == ""
}

// scanValuesAcrossSegments returns the values split over neighbouring
// segments (see above). segs are all the segments of the request in body
// order, the literals of tool call arguments with them: a number field is
// as good a place for half a value as a string field. A finding is put on
// the first segment of its join, has no position, and says in
// Metadata["spans_segments"] how many segments from there the value lies in
// (STRIP takes them all out, proxy/strip.go). Its role is that of the least
// trusted segment of the join (trustRank).
//
// Each segment starts at most one join, of at most crossChainSegments
// segments and crossChainBytes bytes, so the work is linear in the number
// of segments and does not grow with their length.
func (r *Registry) scanValuesAcrossSegments(ctx context.Context, segs []extract.Segment) ([]Finding, error) {
	if len(segs) < 2 {
		return nil, nil
	}
	r.mu.RLock()
	var scanners []Scanner
	for _, s := range r.scanners {
		if crossValueCategories[s.Name()] != nil {
			scanners = append(scanners, s)
		}
	}
	r.mu.RUnlock()
	if len(scanners) == 0 {
		return nil, nil
	}

	pieces := make([]valuePieces, len(segs))
	for i, s := range segs {
		if crossValueSegment(s) {
			pieces[i] = piecesOf(s.Text)
		}
	}
	var out []Finding
	var deg degradation
	seen := map[string]bool{}
	for i := range segs {
		if pieces[i].tail == "" {
			continue
		}
		join := pieces[i].tail
		var cuts []int
		for j := i + 1; j < len(segs) && j-i < crossChainSegments; j++ {
			p := pieces[j]
			if !crossValueSegment(segs[j]) || p.head == "" || len(join)+len(p.head) > crossChainBytes {
				break
			}
			cuts = append(cuts, len(join))
			join += p.head
			if !p.whole {
				break
			}
		}
		// Each join that ends on a piece is read: a value in the first two
		// pieces is not lost because a third, of something else, is glued
		// to its end.
		for k := range cuts {
			end := len(join)
			if k+1 < len(cuts) {
				end = cuts[k+1]
			}
			out = append(out, scanJoin(ctx, scanners, join[:end], cuts[:k+1], segs, i, i+k+1, seen, &deg)...)
		}
	}
	return out, deg.result()
}

// scanJoin scans one join of pieces from segs[first] to segs[last] and
// returns what it holds over a cut that has not been reported yet.
func scanJoin(ctx context.Context, scanners []Scanner, join string, cuts []int, segs []extract.Segment, first, last int, seen map[string]bool, deg *degradation) []Finding {
	var out []Finding
	for _, s := range scanners {
		found, err := s.Scan(ctx, []byte(join))
		if err != nil {
			deg.note(s.Name(), DegradedError, err)
		}
		for _, f := range found {
			if !crossValueKept(join, f) || !crossesCut(f, cuts) {
				continue
			}
			// One value is found in several readings of the join, and
			// again in the joins of a longer run.
			key := f.Type + "/" + f.Category + "/" + strings.ToLower(valueSignature(f))
			if seen[key] {
				continue
			}
			seen[key] = true
			f.Seg = first
			f.Role = string(segs[leastTrusted(segs, first, last)].Role)
			f.Path = segs[first].Path
			f.StartPos, f.EndPos = 0, 0
			f.Metadata = copyMeta(f.Metadata)
			f.Metadata["spans_segments"] = strconv.Itoa(last - first + 1)
			out = append(out, f)
		}
	}
	return out
}

// crossValueKept reports whether a finding made on a join is one of the
// values kept from it, at a place in the join: found in the join as written
// or in a reading that knows where its bytes came from, and not in the
// digits read backwards, which give a chance join a second try.
func crossValueKept(join string, f Finding) bool {
	if !crossValueCategories[f.Type][f.Category] || !f.Placed() {
		return false
	}
	if !asWritten(f) && (f.Metadata[metaPosition] != positionSource || f.Metadata[metaDetectedVia] == viaReversedDigits) {
		return false
	}
	if f.Category == "credit_card" && !cardIssuerDigit(join, f) {
		return false
	}
	return true
}

// cardIssuerDigit reports whether a card found in a join starts with a
// digit an issuer's numbers start with: 2 and 5 (Mastercard), 3 (American
// Express, Diners, JCB), 4 (Visa) and 6 (Discover, UnionPay). Luhn alone
// passes one join of two numbers in ten. The masked match keeps the last
// four digits only, so the first is read from the join.
func cardIssuerDigit(join string, f Finding) bool {
	for i := f.StartPos; i < f.EndPos && i < len(join); i++ {
		if c := join[i]; c >= '0' && c <= '9' {
			return c >= '2' && c <= '6'
		}
	}
	return false
}

// crossesCut reports whether a finding's span reaches over one of the cuts
// between the pieces of a join.
func crossesCut(f Finding, cuts []int) bool {
	for _, c := range cuts {
		if f.StartPos < c && c < f.EndPos {
			return true
		}
	}
	return false
}

// trustRank orders roles from the text the application controls least to
// the text that speaks for it. A finding made on text of several roles
// takes the role of the least trusted of them: a system prompt and a user
// message that hold an instruction between them are judged by the rules
// for the user's text, and a tool result and an assistant turn by the rules
// for tool results.
func trustRank(role extract.Role) int {
	switch role {
	case extract.RoleTool:
		return 0
	case extract.RoleUser:
		return 1
	case extract.RoleAssistant:
		return 2
	case extract.RoleToolDefinition:
		return 3
	case extract.RoleRequest:
		return 4
	case extract.RoleSystem:
		return 5
	}
	return 1
}

// leastTrusted returns the index of the least trusted segment in
// segs[from:to+1], the first one when several are of the same rank.
func leastTrusted(segs []extract.Segment, from, to int) int {
	at := from
	for i := from + 1; i <= to; i++ {
		if trustRank(segs[i].Role) < trustRank(segs[at].Role) {
			at = i
		}
	}
	return at
}
