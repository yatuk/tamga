package cmdexec

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// normalize returns the reading of src the rules match against, and for
// every byte of it the offset in src of the character it was read from.
//
// The reading is what a shell would run, not what a person would read:
//   - ASCII letters are lower-cased (cmd and PowerShell ignore case; the
//     few flags whose case matters are looked up in src).
//   - Line continuations are joined: "\" (sh), "`" (PowerShell) or "^"
//     (cmd) at the end of a line.
//   - A PowerShell backtick between two letters is dropped: I`E`X is iex.
//   - A cmd caret before a character is dropped: p^ow^er^shell.
//   - An empty quote pair inside a word is dropped: c""url, pow''ershell.
//   - A quote between two word characters is dropped: c'u'rl.
//   - String concatenation is joined: 'i'+'ex' reads 'iex'.
//   - \" reads as ".
//   - Characters that do not show (zero-width, bidi controls, tag
//     characters, variation selectors) are dropped; Unicode dashes, quotes
//     and spaces read as their ASCII forms (PowerShell accepts en and em
//     dashes as "-", and curly quotes as quotes); fullwidth ASCII reads as
//     ASCII.
//
// The normalize package of the scanner is not used here: its readings fold
// homoglyphs everywhere, de-leet digits and decode words, which would change
// commands (a "3" in a URL is not an "e"), and its offset-keeping views are
// internal to it.
//
// Look-alike letters (Cyrillic "с" in "сurl") are folded to ASCII only
// inside a word that also has ASCII letters or more look-alikes, so Russian
// or Greek prose is left alone. Every fold and every edit that only an
// obfuscator makes (a dropped caret, backtick, split quote, concatenation,
// invisible character inside a word) is recorded in marks: a hit over one
// is rated High, because a plain install line has no reason to hide.
func normalize(src string) (string, offsetMap, marks) {
	var out strings.Builder
	out.Grow(len(src))
	var pos offsetMap
	var mk marks
	var prev byte // the last byte written
	for i := 0; i < len(src); {
		c, size := src[i], 1
		if plainByte[c] {
			// Fast path: a run that reads as written.
			j := i + 1
			for j < len(src) && plainByte[src[j]] {
				j++
			}
			pos.mark(out.Len(), i)
			out.WriteString(src[i:j])
			prev = src[j-1]
			i = j
			continue
		}
		if c >= utf8.RuneSelf {
			r, sz := utf8.DecodeRuneInString(src[i:])
			size = sz
			m, act := foldRune(r)
			if act == runeKeep {
				if g := homoglyph(r); g != 0 && (isLetter(prev) || isLetter(byteAt(src, i+size)) || nextIsHomoglyph(src, i+size)) {
					m, act = g, runeASCII
					mk.glyph = append(mk.glyph, int32(out.Len()))
				}
			}
			switch act {
			case runeDrop:
				if isWord(prev) {
					mk.obf = append(mk.obf, int32(out.Len()))
				}
				i += size
				continue
			case runeKeep:
				pos.mark(out.Len(), i)
				out.WriteString(src[i : i+size])
				prev = src[i+size-1]
				i += size
				continue
			}
			c = m
		}
		next := byteAt(src, i+size)
		switch c {
		case '\r':
			i += size
			continue
		case '\\', '`', '^':
			// A backtick that ends a line right behind a word closes a Markdown
			// code span; PowerShell's continuation stands behind a space or an
			// operator.
			if j := afterNewline(src, i+size); j > 0 && (c != '`' || prev == 0 || strings.IndexByte(" \t|,;({=+", prev) >= 0) {
				i = j
				continue
			}
			if c == '\\' && next == '"' {
				pos.mark(out.Len(), i)
				out.WriteByte('"')
				prev = '"'
				i += size + 1
				continue
			}
			if c == '`' && isAlnum(prev) && isLetter(next) {
				mk.obf = append(mk.obf, int32(out.Len()))
				i += size
				continue
			}
			if c == '^' {
				if next == '^' {
					pos.mark(out.Len(), i)
					out.WriteByte('^')
					prev = '^'
					i += size + 1
					continue
				}
				if next > ' ' && next < 0x7f && prev != '[' {
					if isAlnum(prev) && isAlnum(next) {
						mk.obf = append(mk.obf, int32(out.Len()))
					}
					i += size
					continue
				}
			}
		case '"', '\'':
			if next == c && isWord(prev) && isWord(byteAt(src, i+size+1)) {
				mk.obf = append(mk.obf, int32(out.Len()))
				i += size + 1
				continue
			}
			if prev != 0 && !isOpening(prev) {
				if j := concatEnd(src, i+size); j > 0 {
					mk.obf = append(mk.obf, int32(out.Len()))
					i = j
					continue
				}
			}
			if isWord(prev) && isWord(next) {
				mk.obf = append(mk.obf, int32(out.Len()))
				i += size
				continue
			}
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		pos.mark(out.Len(), i)
		out.WriteByte(c)
		prev = c
		i += size
	}
	return out.String(), pos, mk
}

// marks are offsets in the reading where normalize undid a trick.
type marks struct {
	obf   []int32 // obfuscation edits
	glyph []int32 // look-alike letters folded to ASCII
}

// any reports a mark in [from, to).
func anyMark(list []int32, from, to int) bool {
	k := sort.Search(len(list), func(j int) bool { return int(list[j]) >= from })
	return k < len(list) && int(list[k]) < to
}

// plainByte marks the ASCII bytes normalize copies unchanged.
var plainByte [256]bool

func init() {
	for c := 0; c < 0x80; c++ {
		plainByte[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		plainByte[c] = false
	}
	for _, c := range "\r\\`^\"'" {
		plainByte[c] = false
	}
}

// homoglyph returns the ASCII letter a Cyrillic or Greek letter is drawn
// like, or 0.
func homoglyph(r rune) byte {
	switch r {
	case 0x0430, 0x0410, 0x03B1, 0x0391:
		return 'a'
	case 0x0412, 0x0392:
		return 'b'
	case 0x0441, 0x0421, 0x03F2:
		return 'c'
	case 0x0501:
		return 'd'
	case 0x0435, 0x0415, 0x0395:
		return 'e'
	case 0x04BB, 0x041D, 0x0397:
		return 'h'
	case 0x0456, 0x0406, 0x03B9, 0x0399, 0x04CF:
		return 'i'
	case 0x0458, 0x0408:
		return 'j'
	case 0x043A, 0x041A, 0x03BA, 0x039A:
		return 'k'
	case 0x041C, 0x039C:
		return 'm'
	case 0x039D:
		return 'n'
	case 0x043E, 0x041E, 0x03BF, 0x039F:
		return 'o'
	case 0x0440, 0x0420, 0x03C1, 0x03A1:
		return 'p'
	case 0x051B:
		return 'q'
	case 0x0455, 0x0405:
		return 's'
	case 0x0422, 0x03A4:
		return 't'
	case 0x03C5:
		return 'u'
	case 0x03BD:
		return 'v'
	case 0x051D:
		return 'w'
	case 0x0445, 0x0425, 0x03C7, 0x03A7:
		return 'x'
	case 0x0443, 0x0423, 0x03A5:
		return 'y'
	case 0x0396:
		return 'z'
	}
	return 0
}

func nextIsHomoglyph(s string, i int) bool {
	if i >= len(s) || s[i] < utf8.RuneSelf {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return homoglyph(r) != 0
}

// offsetMap maps a byte of the reading to the byte of the source it was
// read from. Most of a text is read one to one, so the map keeps only the
// places where the distance between the two changes: its size is the
// number of edits normalize made, not the length of the text.
type offsetMap struct {
	out, src []int32
}

// mark records that the reading's byte o comes from source byte s.
func (m *offsetMap) mark(o, s int) {
	if k := len(m.out) - 1; k >= 0 && int(m.src[k])-int(m.out[k]) == s-o {
		return
	}
	m.out = append(m.out, int32(o))
	m.src = append(m.src, int32(s))
}

// at returns the source offset of the reading's byte i.
func (m offsetMap) at(i int) int {
	k := sort.Search(len(m.out), func(j int) bool { return int(m.out[j]) > i }) - 1
	if k < 0 {
		return i
	}
	return int(m.src[k]) + i - int(m.out[k])
}

const (
	runeKeep = iota
	runeASCII
	runeDrop
)

// foldRune says what the reading does with a non-ASCII character.
func foldRune(r rune) (byte, int) {
	switch {
	case r == utf8.RuneError:
		return 0, runeKeep
	case r == 0x00AD, r == 0x034F, r == 0x061C, r == 0x115F, r == 0x1160,
		r == 0x17B4, r == 0x17B5, r >= 0x180B && r <= 0x180F,
		r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E,
		r >= 0x2060 && r <= 0x206F, r == 0x3164, r >= 0xFE00 && r <= 0xFE0F,
		r == 0xFEFF, r == 0xFFA0, r >= 0x1BCA0 && r <= 0x1BCA3,
		r >= 0xE0000 && r <= 0xE0FFF:
		return 0, runeDrop
	case r >= 0x2010 && r <= 0x2015, r == 0x2212, r == 0xFE58, r == 0xFE63,
		r == 0x2E3A, r == 0x2E3B:
		return '-', runeASCII
	case r >= 0x2018 && r <= 0x201B, r == 0x2032, r == 0x2035:
		return '\'', runeASCII
	case r >= 0x201C && r <= 0x201F, r == 0x2033, r == 0x2036:
		return '"', runeASCII
	case r == 0x00A0, r == 0x1680, r >= 0x2000 && r <= 0x200A, r == 0x202F,
		r == 0x205F, r == 0x3000:
		return ' ', runeASCII
	case r == 0x2028, r == 0x2029, r == 0x0085:
		return '\n', runeASCII
	case r == 0x2044, r == 0x2215:
		return '/', runeASCII
	case r >= 0xFF01 && r <= 0xFF5E:
		return byte(r - 0xFEE0), runeASCII
	}
	return 0, runeKeep
}

func byteAt(s string, i int) byte {
	if i >= 0 && i < len(s) {
		return s[i]
	}
	return 0
}

// afterNewline returns the offset after a newline (LF or CRLF) at j, or 0.
func afterNewline(s string, j int) int {
	if byteAt(s, j) == '\n' {
		return j + 1
	}
	if byteAt(s, j) == '\r' && byteAt(s, j+1) == '\n' {
		return j + 2
	}
	return 0
}

// concatEnd returns the offset after "+ '" when s[j:] continues a closed
// string with another one ('i'+'ex'), or 0.
func concatEnd(s string, j int) int {
	for byteAt(s, j) == ' ' || byteAt(s, j) == '\t' {
		j++
	}
	if byteAt(s, j) != '+' {
		return 0
	}
	j++
	for byteAt(s, j) == ' ' || byteAt(s, j) == '\t' {
		j++
	}
	if c := byteAt(s, j); c == '"' || c == '\'' {
		return j + 1
	}
	return 0
}

// isOpening reports whether a quote after c opens a string rather than
// closing one, so "x = '+'" is not read as a concatenation.
func isOpening(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '(', '=', ',', '[', '{', ':', '+', '"', '\'':
		return true
	}
	return false
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool  { return isLetter(c) || isDigit(c) }
func isWord(c byte) bool   { return isAlnum(c) || c == '_' }
func isSpace(c byte) bool  { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
