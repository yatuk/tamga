package cmdexec

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Decoding of hidden payloads, which are analysed again up to maxDepth.

func isB64(c byte) bool {
	return isAlnum(c) || c == '+' || c == '/' || c == '='
}

// decodeB64 decodes raw (the text as written, case kept) as base64. Text
// PowerShell encodes is UTF-16LE; other text is UTF-8. It reports false
// unless the result is mostly printable text.
func decodeB64(raw string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; isAlnum(c) || c == '+' || c == '/' || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	s := b.String()
	var out []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if out, err = enc.DecodeString(s); err == nil {
			break
		}
		// A trailing partial group is cut, as decoders on the command
		// line tolerate it.
		if t := len(s) - len(s)%4; t > 0 {
			if out, err = enc.DecodeString(s[:t]); err == nil {
				break
			}
		}
	}
	if err != nil || len(out) == 0 {
		return "", false
	}
	return bytesToText(out)
}

func decodeHex(raw string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; isDigit(c) || (c|0x20 >= 'a' && c|0x20 <= 'f') {
			b.WriteByte(c)
		}
	}
	s := b.String()
	if len(s)%2 == 1 {
		s = s[:len(s)-1]
	}
	out, err := hex.DecodeString(s)
	if err != nil || len(out) == 0 {
		return "", false
	}
	return bytesToText(out)
}

// bytesToText reads bytes as UTF-16LE when every other byte is zero, else
// as UTF-8, and keeps the result only when it is mostly printable.
func bytesToText(out []byte) (string, bool) {
	zeros := 0
	for i := 1; i < len(out); i += 2 {
		if out[i] == 0 {
			zeros++
		}
	}
	var s string
	if len(out) >= 4 && zeros*3 >= len(out)/2 {
		u := make([]uint16, len(out)/2)
		for i := range u {
			u[i] = uint16(out[2*i]) | uint16(out[2*i+1])<<8
		}
		s = string(utf16.Decode(u))
	} else {
		s = string(out)
	}
	if !utf8.ValidString(s) {
		return "", false
	}
	good, all := 0, 0
	for _, r := range s {
		all++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f && r != utf8.RuneError) {
			good++
		}
	}
	if all == 0 || good*10 < all*9 {
		return "", false
	}
	return s, true
}

// decodeLiterals decodes the base64 (or, with hexToo, hex) words of n[off:
// off+len(s)] and analyses what they say.
func (a *analyzer) decodeLiterals(off int, s string, hexToo bool) {
	for _, t := range tokenize(s, 32) {
		w := t.s
		if strings.HasPrefix(w, "<<<") {
			w = strings.TrimLeft(w[3:], `"'`)
		}
		if len(w) < 12 {
			continue
		}
		allB64, allHex := true, true
		for i := 0; i < len(w); i++ {
			if !isB64(w[i]) {
				allB64 = false
			}
			if !isDigit(w[i]) && (w[i] < 'a' || w[i] > 'f') {
				allHex = false
			}
		}
		if !allB64 {
			continue
		}
		from := off + t.start + (len(t.s) - len(w))
		to := from + len(w)
		raw := a.srcText(from, to)
		var text string
		var ok bool
		if hexToo && allHex {
			text, ok = decodeHex(raw)
		} else {
			text, ok = decodeB64(raw)
		}
		if !ok {
			continue
		}
		a.addNested(a.nested(text), from, to, "decoded from base64")
	}
}

// nested analyses a decoded payload one level deeper.
func (a *analyzer) nested(text string) []Hit {
	if a.depth+1 > maxDepth || text == "" {
		return nil
	}
	return analyze(text, 0, a.depth+1)
}

// addNested records the hits of a payload over n[from:to], the payload as
// written in the text.
func (a *analyzer) addNested(hits []Hit, from, to int, why string) {
	if len(hits) == 0 {
		return
	}
	s, e := a.srcSpan(from, to)
	for _, h := range hits {
		r := append([]string{why}, h.Reasons...)
		if len(r) > maxReasons {
			r = r[:maxReasons]
		}
		a.addHit(Hit{Start: s, End: e, Kind: h.Kind, Host: h.Host, Risk: h.Risk, Reasons: r})
	}
}
