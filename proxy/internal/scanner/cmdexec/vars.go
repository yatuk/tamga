package cmdexec

import (
	"regexp"
	"strings"
)

// Variables and split pipes: the parts of one command spread over
// variables, code spans or lines.

var rePSSplat = regexp.MustCompile(`\$([a-z_][a-z0-9_]*)\s*=\s*@\{[^}]*\b(?:uri|url|source)\s*=\s*["']([^"']*)["']`)

// hasAssignment is the cheap test for a line that may set a variable.
func hasAssignment(line string) bool {
	i := strings.IndexByte(line, '=')
	return i > 0 && len(line) <= 2*maxStmt
}

// recordStrVars notes "$u = 'x'", "u=x", "set u=x" and "$p = @{Uri='x'}".
// It is a byte scan, not a regular expression: it runs on every statement
// with an "=" in it.
func (a *analyzer) recordStrVars(li int, s string) {
	if strings.IndexByte(s, '=') < 0 {
		return
	}
	cs := capText(s)
	add := func(name, value string) {
		if len(value) > 512 || name == "" {
			return
		}
		if len(a.strVars) >= 32 {
			a.strVars = a.strVars[1:]
		}
		a.strVars = append(a.strVars, strVar{name: name, value: value, line: li})
	}
	if strings.Contains(cs, "@{") {
		for _, m := range rePSSplat.FindAllStringSubmatch(cs, 4) {
			add(m[1], m[2])
		}
	}
	for from := 0; ; {
		k := strings.IndexByte(cs[from:], '=')
		if k < 0 {
			return
		}
		eq := from + k
		from = eq + 1
		before := byteAt(cs, eq-1)
		after := byteAt(cs, eq+1)
		if after == '=' || after == '>' || strings.IndexByte("=!<>:+-*/%&|^~", before) >= 0 {
			continue
		}
		// The name: "$u =" (PowerShell, spaces allowed) or "u=" (sh, cmd).
		e := eq
		for e > 0 && (cs[e-1] == ' ' || cs[e-1] == '\t') {
			e--
		}
		b := e
		for b > 0 && isWord(cs[b-1]) {
			b--
		}
		if b == e || isDigit(cs[b]) {
			continue
		}
		ps := byteAt(cs, b-1) == '$'
		if !ps && e != eq {
			continue // "x = 1" in code is not a shell assignment
		}
		if !ps && b > 0 && !isSpace(cs[b-1]) && strings.IndexByte(";&(", cs[b-1]) < 0 {
			continue
		}
		v := strings.TrimLeft(cs[eq+1:], " \t")
		if !ps && len(cs[eq+1:]) != len(v) {
			continue
		}
		var value string
		switch {
		case v == "":
			continue
		case v[0] == '"' || v[0] == '\'':
			end := strings.IndexByte(v[1:], v[0])
			if end < 0 {
				continue
			}
			value = v[1 : 1+end]
		case ps:
			continue // an expression, not a string
		default:
			end := strings.IndexAny(v, " \t;&|()\"'$")
			if end < 0 {
				end = len(v)
			}
			value = v[:end]
		}
		add(cs[b:e], value)
	}
}

func (a *analyzer) lookupVar(name string) (string, bool) {
	for k := len(a.strVars) - 1; k >= 0; k-- {
		if a.strVars[k].name == name {
			return a.strVars[k].value, true
		}
	}
	return "", false
}

// execWords are command names an obfuscator keeps in a variable.
var execWords = map[string]bool{
	"iex": true, "invoke-expression": true, "sh": true, "bash": true, "zsh": true,
	"dash": true, "powershell": true, "pwsh": true, "cmd": true, "curl": true,
	"wget": true, "irm": true, "iwr": true, "invoke-webrequest": true,
	"invoke-restmethod": true, "python": true, "python3": true, "node": true,
	"mshta": true, "certutil": true,
}

// expandVars reads statement s with the variables set earlier put in
// ($u, ${u}, @p splatting, %u%) and analyses the result once more. A
// command name read from a variable is itself a reason for High.
func (a *analyzer) expandVars(off int, s string) {
	if a.depth >= maxDepth {
		return
	}
	var b strings.Builder
	changed, execVar := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '$' || c == '@' || c == '%' {
			j, brace := i+1, false
			if c == '$' && byteAt(s, j) == '{' {
				brace = true
				j++
			}
			k := j
			for k < len(s) && isWord(s[k]) {
				k++
			}
			end := k
			ok := k > j
			if ok && brace {
				ok = byteAt(s, k) == '}'
				end = k + 1
			}
			if ok && c == '%' {
				ok = byteAt(s, k) == '%'
				end = k + 1
			}
			if ok && !isAssignTarget(s, end) {
				if v, found := a.lookupVar(s[j:k]); found {
					b.WriteString(v)
					changed = true
					if execWords[strings.TrimSpace(v)] {
						execVar = true
					}
					i = end - 1
					continue
				}
			}
		}
		b.WriteByte(c)
		if b.Len() > 2*maxStmt {
			return
		}
	}
	if !changed {
		return
	}
	for _, h := range analyze(b.String(), 0, a.depth+1) {
		as := &assess{risk: h.Risk, host: h.Host}
		as.why("read with its variables")
		for _, r := range h.Reasons {
			as.why(r)
		}
		if execVar && h.Risk >= RiskMedium {
			as.raise(RiskHigh, "command name hidden in a variable")
		}
		a.add(h.Kind, off, off+len(s), as)
	}
}

// isAssignTarget reports "$x = ..." (the variable being set, not read).
func isAssignTarget(s string, end int) bool {
	rest := strings.TrimLeft(s[end:], " \t")
	return strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==")
}

// startSplit notes a fetch whose output is not piped in its own statement,
// or whose statement ends in a bare "|".
func (a *analyzer) startSplit(li, off int, s string) {
	fi, ok := fetchIn(s)
	if !ok {
		return
	}
	rest := s[fi.at:]
	bar := false
	if p := strings.LastIndexByte(rest, '|'); p >= 0 {
		if strings.TrimSpace(strings.Trim(rest[p+1:], " \\")) != "" {
			return // a pipe of its own: pipes() judged it
		}
		bar = true
	}
	a.split = &splitPipe{from: off + fi.at, line: li, fi: fi, ctx: s, bar: bar}
}

// continueSplit finishes a split pipe: "| sh" in the next code span, cell
// or line.
func (a *analyzer) continueSplit(li, off int, s string) {
	sp := a.split
	if off <= sp.from {
		return
	}
	t := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(s), ">\\"))
	if t == "" {
		return
	}
	if strings.HasPrefix(t, "|") {
		t = strings.TrimSpace(t[1:])
		if t == "" {
			sp.bar = true
			return
		}
	} else if !sp.bar {
		a.split = nil
		return
	}
	if p := strings.IndexByte(t, '|'); p >= 0 {
		t = t[:p]
	}
	a.split = nil
	name, ok := a.shellTarget(t)
	if !ok {
		return
	}
	as := newAssess(RiskMedium, "fetched text piped to "+name+" across code spans or lines")
	as.judgeURLs(sp.fi.urls)
	raised := as.escalate(sp.ctx)
	as.known(sp.fi.urls, !raised)
	a.add(KindPipeToShell, sp.from, off+len(s), as)
	a.lastFetch = li
}
