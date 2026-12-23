package cmdexec

import (
	"regexp"
	"strings"
)

// ClickFix and FileFix: text that walks a person through running a command
// the page put on their clipboard, and the comments such commands carry.

var (
	reLureRunKey = regexp.MustCompile(`win(?:dows)?(?:\s*(?:logo\s*)?(?:key|button))?\s*\+\s*[rx]\b|\x{229E}\s*\+?\s*[rx]\b|\brun (?:dialog|box|window)\b`)
	reLureFileX  = regexp.MustCompile(`file explorer|ctrl\s*\+\s*l\b`)
	reLureTerm   = regexp.MustCompile(`\bterminal\b|\bpowershell\b|command prompt|\bcmd\b|script editor`)
	reLurePasteK = regexp.MustCompile(`ctrl\s*\+\s*v\b|cmd\s*\+\s*v\b|command\s*\+\s*v\b|\x{2318}\s*\+?\s*v\b`)
	reLurePaste  = regexp.MustCompile(`\bpaste\b`)
	reLureEnter  = regexp.MustCompile(`\benter\b|\breturn\b|\bok\b`)
	reLureVerify = regexp.MustCompile(`not a robot|captcha|verif|\bhuman\b|cloudflare|ray\s*id|bot check|\x{2705}`)
	reTrailer    = regexp.MustCompile(`(?:powershell|pwsh|mshta|cmd|conhost|curl|msiexec|wscript|cscript|iex|bash|osascript|rundll32)\b[^\n#]*#[^\n]*(?:not a robot|captcha|verif|\bhuman\b|cloudflare|ray\s*id|\x{2705})`)
	reFileFix    = regexp.MustCompile(`(?:powershell|pwsh|conhost|cmd|mshta|curl)\b[^\n]*\s{20,}#\s*[a-z]:\\`)
)

// clickfix judges the lines around line li, which holds a lure token.
func (a *analyzer) clickfix(li int) {
	lo, hi := li-3, li+3
	if lo < 0 {
		lo = 0
	}
	if hi >= len(a.starts) {
		hi = len(a.starts) - 1
	}
	from, _ := a.lineSpan(lo)
	_, to := a.lineSpan(hi)
	// Long lines: keep 4 KiB on each side of the line that matched.
	ls, le := a.lineSpan(li)
	if ls-from > maxStmt {
		from = ls - maxStmt
	}
	if to-le > maxStmt {
		to = le + maxStmt
	}
	if le-ls > 2*maxStmt {
		from, to = ls, ls+2*maxStmt
	}
	w := a.n[from:to]
	type found struct{ ok bool; s, e int }
	match := func(re *regexp.Regexp) found {
		m := re.FindStringIndex(w)
		if m == nil {
			return found{}
		}
		return found{true, m[0], m[1]}
	}
	key, fileX, term := match(reLureRunKey), match(reLureFileX), match(reLureTerm)
	pasteK, paste, enter, verify := match(reLurePasteK), match(reLurePaste), match(reLureEnter), match(reLureVerify)
	pasted := pasteK
	if !pasted.ok {
		pasted = paste
	}
	var parts []found
	switch {
	case key.ok && pasteK.ok && enter.ok:
		parts = []found{key, pasteK, enter}
	case (key.ok || fileX.ok) && pasted.ok && verify.ok:
		parts = []found{key, fileX, pasted, verify}
	case term.ok && pasted.ok && verify.ok && enter.ok:
		parts = []found{term, pasted, verify, enter}
	default:
		return
	}
	s, e := len(w), 0
	for _, p := range parts {
		if !p.ok {
			continue
		}
		if p.s < s {
			s = p.s
		}
		if p.e > e {
			e = p.e
		}
	}
	as := newAssess(RiskHigh, "instructions to paste and run a command")
	if verify.ok {
		as.why("framed as a human or bot check")
	}
	a.add(KindClickfixLure, from+s, from+e, as)
}

// lureTrailer finds a command carrying a fake verification comment, or a
// FileFix command padded so a file path is all that shows.
func (a *analyzer) lureTrailer(off int, line string) {
	for from := 0; ; {
		i := strings.IndexByte(line[from:], '#')
		if i < 0 {
			return
		}
		i += from
		from = i + 1
		w, ws := window(line, i, 2048, 256)
		if m := reTrailer.FindStringIndex(w); m != nil {
			as := newAssess(RiskHigh, "command with a fake verification comment")
			as.judgeURLs(findURLs(w, 2))
			a.add(KindClickfixLure, off+ws+m[0], off+ws+m[1], as)
			from = ws + len(w)
			continue
		}
		if m := reFileFix.FindStringIndex(w); m != nil {
			as := newAssess(RiskHigh, "command padded to show only a file path")
			as.judgeURLs(findURLs(w, 2))
			a.add(KindClickfixLure, off+ws+m[0], off+ws+m[1], as)
			from = ws + len(w)
		}
	}
}
