package extract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrExtracted is the error of a rewrite that would change the text of a
// segment read out of an attached file (EncodingExtracted). The file is
// sent as it came or not at all: the text cannot be written back into a
// PDF or a spreadsheet, and the request is blocked instead.
var ErrExtracted = errors.New("extract: the text was read out of an attached file and cannot be rewritten")

// Edit replaces Text[From:To] of segment Seg (an index into the segments
// Extract returned) with Replacement.
type Edit struct {
	Seg         int
	From, To    int
	Replacement string
}

// Rewrite applies edits to the text of their segments and returns the body
// with those strings re-encoded in place.
//
// Only the string tokens that hold an edited segment change. Every other
// byte — key order, number formatting, whitespace, fields this proxy does not
// know — is copied as it was, so the provider receives the request the client
// built, minus what was redacted.
//
// Edits that overlap inside one segment are merged: the union of their ranges
// is replaced by the replacement of the first. Rewrite fails, changing
// nothing, when an edit does not fit its segment.
func Rewrite(body []byte, segs []Segment, edits []Edit) ([]byte, error) {
	if len(edits) == 0 {
		return body, nil
	}
	reps, err := tokenReplacements(body, segs, edits)
	if err != nil {
		return nil, err
	}
	return applyReplacements(body, reps)
}

// replacement puts token in place of body[start:end].
type replacement struct {
	start, end int
	token      []byte
}

// tokenReplacements turns edits into one replacement per string token of
// the body that holds an edited segment.
func tokenReplacements(body []byte, segs []Segment, edits []Edit) ([]replacement, error) {
	bySeg := map[int][]Edit{}
	for _, e := range edits {
		if e.Seg < 0 || e.Seg >= len(segs) {
			return nil, fmt.Errorf("extract: edit for segment %d of %d", e.Seg, len(segs))
		}
		if e.From < 0 || e.To > len(segs[e.Seg].Text) || e.From >= e.To {
			return nil, fmt.Errorf("extract: edit [%d,%d) outside segment %s", e.From, e.To, segs[e.Seg].Path)
		}
		if segs[e.Seg].Encoding == EncodingExtracted {
			return nil, ErrExtracted
		}
		bySeg[e.Seg] = append(bySeg[e.Seg], e)
	}

	// New text per edited segment.
	newText := map[int]string{}
	for i, list := range bySeg {
		newText[i] = applyEdits(segs[i].Text, list)
	}

	// One replacement per string token of the body. Nested segments share
	// their outer token, so they are grouped by it.
	type tokenKey struct{ start, end int }
	tokens := map[tokenKey][]int{}
	for i := range newText {
		k := tokenKey{segs[i].Start, segs[i].End}
		tokens[k] = append(tokens[k], i)
	}
	var reps []replacement
	for k, idxs := range tokens {
		first := segs[idxs[0]]
		var tok []byte
		var err error
		switch {
		case first.Nested:
			tok, err = rewriteNested(body[k.start:k.end], segs, idxs, newText)
		case first.Encoding == "base64":
			tok, err = rewriteBase64(body[k.start:k.end], newText[idxs[0]])
		case first.Literal == LiteralNumberValue:
			// The member holds a number only; the mask goes in the string
			// member a partial argument can have instead.
			tok = append([]byte(`"stringValue":`), encodeString(newText[idxs[0]])...)
		default:
			// A string, and also a number or a key in a tool call's
			// arguments: a masked number is a string from here on, which
			// keeps the document JSON.
			tok = encodeString(newText[idxs[0]])
		}
		if err != nil {
			return nil, err
		}
		reps = append(reps, replacement{k.start, k.end, tok})
	}
	return reps, nil
}

// applyReplacements writes body with the replacements made. Two that
// overlap are an error.
func applyReplacements(body []byte, reps []replacement) ([]byte, error) {
	sort.Slice(reps, func(i, j int) bool { return reps[i].start < reps[j].start })

	var out bytes.Buffer
	out.Grow(len(body) + 64)
	pos := 0
	for _, r := range reps {
		if r.start < pos {
			return nil, fmt.Errorf("extract: overlapping tokens at byte %d", r.start)
		}
		out.Write(body[pos:r.start])
		out.Write(r.token)
		pos = r.end
	}
	out.Write(body[pos:])
	return out.Bytes(), nil
}

// applyEdits rewrites text, merging edits whose ranges touch or overlap.
func applyEdits(text string, edits []Edit) string {
	sort.Slice(edits, func(i, j int) bool {
		if edits[i].From != edits[j].From {
			return edits[i].From < edits[j].From
		}
		return edits[i].To > edits[j].To
	})
	var b strings.Builder
	pos := 0
	for i := 0; i < len(edits); i++ {
		e := edits[i]
		end := e.To
		for i+1 < len(edits) && edits[i+1].From < end {
			if edits[i+1].To > end {
				end = edits[i+1].To
			}
			i++
		}
		b.WriteString(text[pos:e.From])
		b.WriteString(e.Replacement)
		pos = end
	}
	b.WriteString(text[pos:])
	return b.String()
}

// encodeString returns s as a JSON string token. HTML escaping is off: the
// token goes to an API, and "<" must not turn into "<" on the way.
func encodeString(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// rewriteNested re-encodes a string token that holds a JSON document, after
// replacing the inner string tokens of the edited segments.
func rewriteNested(outerToken []byte, segs []Segment, idxs []int, newText map[int]string) ([]byte, error) {
	var doc string
	if err := json.Unmarshal(outerToken, &doc); err != nil {
		return nil, fmt.Errorf("extract: nested document is not a string: %w", err)
	}
	sort.Slice(idxs, func(a, b int) bool { return segs[idxs[a]].InnerStart > segs[idxs[b]].InnerStart })
	for _, i := range idxs {
		s := segs[i]
		if s.InnerStart < 0 || s.InnerEnd > len(doc) || s.InnerStart >= s.InnerEnd {
			return nil, fmt.Errorf("extract: nested range of %s outside its document", s.Path)
		}
		doc = doc[:s.InnerStart] + string(encodeString(newText[i])) + doc[s.InnerEnd:]
	}
	return encodeString(doc), nil
}

// rewriteBase64 re-encodes a base64 text attachment, keeping a data URI
// prefix when the token had one.
func rewriteBase64(token []byte, text string) ([]byte, error) {
	var old string
	if err := json.Unmarshal(token, &old); err != nil {
		return nil, fmt.Errorf("extract: attachment is not a string: %w", err)
	}
	prefix := ""
	if head, _, ok := strings.Cut(old, ";base64,"); ok {
		prefix = head + ";base64,"
	}
	return encodeString(prefix + base64.StdEncoding.EncodeToString([]byte(text))), nil
}

// RewriteChecked is Rewrite followed by proof that it did what was asked: the
// new body is extracted again and every segment must read exactly as the
// edits say, the edited ones changed and all others untouched. A rewrite that
// cannot be confirmed is returned as an error, never as a body.
//
// This is the guard against the rewriter and the extractor disagreeing with
// each other or with the JSON they produce; a redaction that silently did not
// happen would send the original text to the provider.
func RewriteChecked(provider string, body []byte, segs []Segment, edits []Edit) ([]byte, error) {
	return rewriteChecked(Extract, provider, body, segs, edits)
}

// RewriteResponseChecked is RewriteChecked for a provider response.
func RewriteResponseChecked(provider string, body []byte, segs []Segment, edits []Edit) ([]byte, error) {
	return rewriteChecked(ExtractResponse, provider, body, segs, edits)
}

func rewriteChecked(extractFn func(string, []byte) (*Result, bool), provider string, body []byte, segs []Segment, edits []Edit) ([]byte, error) {
	if HasCompressed(segs) {
		return nil, ErrCompressedEnvelope
	}
	if isProto(segs) {
		return RewriteProto(body, segs, edits)
	}
	out, err := Rewrite(body, segs, edits)
	if err != nil {
		return nil, err
	}
	if len(edits) == 0 {
		return out, nil
	}
	want := make([]string, len(segs))
	for i, s := range segs {
		want[i] = s.Text
	}
	bySeg := map[int][]Edit{}
	for _, e := range edits {
		bySeg[e.Seg] = append(bySeg[e.Seg], e)
	}
	for i, list := range bySeg {
		want[i] = applyEdits(segs[i].Text, list)
	}

	wantPath := keyEditPaths(segs, want)

	after, ok := extractFn(provider, out)
	if !ok {
		return nil, fmt.Errorf("extract: rewritten body is no longer a recognised shape")
	}
	// A segment edited down to nothing is no longer emitted. One read out
	// of an attached file is not emitted by the extractor at all, and no
	// edit reached it (tokenReplacements).
	j := 0
	for i := range segs {
		if want[i] == "" || segs[i].Encoding == EncodingExtracted {
			continue
		}
		if j >= len(after.Segments) || after.Segments[j].Path != wantPath[i] || after.Segments[j].Text != want[i] {
			return nil, fmt.Errorf("extract: rewrite of %s could not be confirmed", segs[i].Path)
		}
		j++
	}
	if j != len(after.Segments) {
		return nil, fmt.Errorf("extract: rewritten body has %d segments, expected %d", len(after.Segments), j)
	}
	return out, nil
}

// keyEditPaths returns the path each segment has once the texts are as want
// says: a key in a tool call's arguments that was masked is the masked text
// in the path of everything under it. Keys are taken in order, so a key
// under a masked key has its object's new path.
func keyEditPaths(segs []Segment, want []string) []string {
	paths := make([]string, len(segs))
	for i, s := range segs {
		paths[i] = s.Path
	}
	for i, s := range segs {
		if s.Literal != LiteralKey || want[i] == s.Text {
			continue
		}
		from, to := MemberPath(paths[i], s.Text), MemberPath(paths[i], want[i])
		for j := i + 1; j < len(segs); j++ {
			p := paths[j]
			if p == from || strings.HasPrefix(p, from) && (p[len(from)] == '.' || p[len(from)] == '[') {
				paths[j] = to + p[len(from):]
			}
		}
	}
	return paths
}

// ApplyEdits applies edits to one text and returns the result. It is what
// Rewrite does to the text of a segment, for a body that has no segments: Seg
// is not looked at, and edits that overlap are merged as they are there.
func ApplyEdits(text string, edits []Edit) string {
	list := make([]Edit, 0, len(edits))
	for _, e := range edits {
		if e.From < 0 || e.To > len(text) || e.From >= e.To {
			continue
		}
		list = append(list, e)
	}
	return applyEdits(text, list)
}
