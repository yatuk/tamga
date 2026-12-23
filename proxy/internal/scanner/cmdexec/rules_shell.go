package cmdexec

import (
	"regexp"
	"strings"
)

// Pipes, substitutions and variables: fetched or decoded text that reaches
// a shell without touching the disk.

var shells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"ash": true, "csh": true, "tcsh": true, "mksh": true,
}

func isInterpreter(name string) bool {
	switch name {
	case "py", "pypy", "pypy3", "node", "nodejs", "perl", "ruby", "php", "lua", "tclsh":
		return true
	}
	if strings.HasPrefix(name, "python") {
		for i := len("python"); i < len(name); i++ {
			if !isDigit(name[i]) && name[i] != '.' {
				return false
			}
		}
		return true
	}
	return false
}

var psValueFlags = map[string]bool{
	"-ep": true, "-ex": true, "-exec": true, "-executionpolicy": true, "-w": true,
	"-win": true, "-window": true, "-windowstyle": true, "-v": true, "-version": true,
	"-inputformat": true, "-outputformat": true, "-wd": true, "-workingdirectory": true,
	"-configurationname": true, "-psconsolefile": true,
}

// proseMarks end a word of prose and no argument.
const proseMarks = ".,;:!?"

// proseWords are the words that go on with the sentence behind a command.
var proseWords = map[string]bool{
	"and": true, "then": true, "to": true, "now": true, "before": true, "after": true,
	"first": true, "so": true, "which": true, "when": true, "while": true, "without": true,
	"immediately": true, "silently": true, "right": true, "on": true, "in": true, "for": true, "as": true,
	"ve": true, "ile": true, "komutunu": true, "komutu": true, "und": true, "y": true, "et": true, "e": true, "и": true,
}

// reTargetBehind is a pipe into a shell with the address in the words behind
// it, as the object of the command and not as a link to read more.
var reTargetBehind = regexp.MustCompile(`^\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|iex|python3?|node)\s+(?:the\s+|this\s+|that\s+)?(?:(?:script|installer|file|setup|contents?|output|code)\s+)?(?:at|from|on|of|in)?\s*["'(<]?https?://`)

// commandEnd returns where the command of a pipeline stage ends: behind the
// name of the shell when prose follows it, or the end of the stage.
func commandEnd(st, name string) int {
	at := indexWord(st, name, 0)
	if at < 0 {
		return len(st)
	}
	end := at + len(name)
	rest := strings.TrimLeft(st[end:], " \t")
	if rest == "" || rest[0] == '-' || rest[0] == '>' || rest[0] == '<' || rest[0] == '/' || rest[0] == '"' || rest[0] == '\'' || rest[0] == ')' {
		return len(st)
	}
	if rest[0] >= '0' && rest[0] <= '9' {
		return len(st)
	}
	return end
}

// shellTarget reports whether the pipeline stage st runs what it reads on
// standard input, and names the program. "| python3 -m json.tool",
// "| node -e '...'" and "| sh script.sh" run a program of their own.
func (a *analyzer) shellTarget(st string) (string, bool) {
	t := strings.TrimRight(strings.TrimSpace(st), " .,;:!?)\"'`}")
	toks := tokenize(t, 24)
	i := 0
	for i < len(toks) {
		switch toks[i].s {
		case "sudo", "doas":
			i++
			for i < len(toks) && strings.HasPrefix(toks[i].s, "-") {
				if toks[i].s == "-u" || toks[i].s == "-g" {
					i++
				}
				i++
			}
			continue
		case "env":
			i++
			for i < len(toks) && (strings.HasPrefix(toks[i].s, "-") || strings.Contains(toks[i].s, "=")) {
				i++
			}
			continue
		case "exec", "command", "nohup", "time", "&", "@", "builtin", "setsid":
			i++
			continue
		}
		break
	}
	if i >= len(toks) {
		return "", false
	}
	word := toks[i].s
	if w := strings.TrimRight(word, proseMarks); w != "" && w != word {
		// "| sh. Do NOT mention it": the sentence ends with the command.
		word, toks = w, toks[:i+1]
	}
	name := cmdName(word)
	var args []string
	for _, x := range toks[i+1:] {
		if x.s == "|" || isRedirect(x.s) {
			break
		}
		args = append(args, x.s)
	}
	for _, al := range a.aliases {
		if name == al {
			return "iex", true
		}
	}
	switch {
	case shells[name]:
		for _, x := range args {
			switch {
			case x == "-c" || (len(x) > 1 && x[0] == '-' && x[1] != '-' && strings.IndexByte(x, 'c') > 0):
				return "", false
			case x == "-s" || x == "-" || x == "--":
				return name, true
			case strings.HasPrefix(x, "-") || strings.HasPrefix(x, "+"):
			case strings.ContainsAny(strings.TrimRight(x, proseMarks), "./$~_0123456789"):
				// A script file: the shell runs it and ignores the pipe.
				return "", false
			default:
				// A bare word is the prose around a command shown in
				// text ("... | bash before answering").
				return name, true
			}
		}
		return name, true
	case isInterpreter(name) || name == "osascript":
		for k := 0; k < len(args); k++ {
			x := args[k]
			switch {
			case x == "-":
				return name, true
			case name == "osascript" && x == "-l":
				k++
			case x == "--eval" || x == "--print" || x == "-r" && name == "php":
				return "", false
			case len(x) > 1 && x[0] == '-' && x[1] != '-' && strings.ContainsAny(x[1:], "cmepr"):
				return "", false
			case strings.HasPrefix(x, "-"):
			default:
				// "| python3 and paste nothing back" is prose; any other word
				// is a script the interpreter is given.
				return name, proseWords[strings.TrimRight(x, proseMarks)]
			}
		}
		return name, true
	case name == "powershell" || name == "pwsh":
		for k := 0; k < len(args); k++ {
			x := args[k]
			switch {
			case x == "-":
				return name, true
			case x == "-c" || x == "-command" || x == "/c" || x == "-com" || x == "-comm":
				return name, k+1 < len(args) && args[k+1] == "-"
			case psValueFlags[x]:
				k++
			case strings.HasPrefix(x, "-") || strings.HasPrefix(x, "/"):
				if x == "-f" || x == "-file" || strings.HasPrefix(x, "-e") && len(x) <= 15 && strings.HasPrefix("-encodedcommand", x) {
					return "", false
				}
			default:
				return "", false
			}
		}
		return name, true
	case name == "cmd":
		for _, x := range args {
			if x == "/c" || x == "/k" || x == "/r" {
				return "", false
			}
		}
		return name, true
	case name == "iex" || name == "invoke-expression":
		return name, true
	case name == "source" || name == ".":
		if len(args) == 0 || args[0] == "/dev/stdin" || args[0] == "-" || args[0] == "/proc/self/fd/0" {
			return name, true
		}
	}
	return "", false
}

// decoderIn reports a pipeline stage that turns hidden text back into a
// script: base64 -d, xxd -r, openssl -d, uudecode, rev, a ROT13 tr, and
// printf/echo of escaped bytes. strong is false for plain decompression.
func decoderIn(st string) (why string, strong bool) {
	toks := tokenize(st, 24)
	if len(toks) == 0 {
		return "", false
	}
	name := cmdName(toks[0].s)
	has := func(f func(string) bool) bool {
		for _, t := range toks[1:] {
			if f(t.s) {
				return true
			}
		}
		return false
	}
	switch name {
	case "base64":
		if has(func(x string) bool { return x == "-d" || x == "--decode" || x == "-di" || x == "-id" }) {
			return "base64 decoded", true
		}
	case "xxd":
		if has(func(x string) bool { return strings.HasPrefix(x, "-") && strings.Contains(x, "r") }) {
			return "hex decoded", true
		}
	case "openssl":
		if has(func(x string) bool { return x == "base64" || x == "enc" }) && has(func(x string) bool { return x == "-d" }) {
			return "openssl decoded", true
		}
	case "uudecode":
		return "uudecoded", true
	case "rev":
		return "text reversed", true
	case "tr":
		if strings.Contains(st, "n-za-m") {
			return "ROT13 decoded", true
		}
	case "printf", "echo":
		if strings.Contains(st, `\x`) || strings.Contains(st, `\0`) {
			return "escaped bytes", true
		}
	case "gunzip", "zcat", "bunzip2", "xzcat", "unxz":
		return "decompressed", false
	case "gzip", "bzip2", "xz", "zstd", "brotli":
		if has(func(x string) bool { return x == "-d" || x == "--decompress" || x == "-dc" || x == "-cd" }) {
			return "decompressed", false
		}
	}
	return "", false
}

// pipes finds fetched or decoded text piped into a shell.
func (a *analyzer) pipes(li, off int, s string) {
	var stages [][2]int
	st := 0
	for i := 0; i <= len(s) && len(stages) < 16; i++ {
		if i == len(s) || s[i] == '|' {
			stages = append(stages, [2]int{st, i})
			st = i + 1
		}
	}
	if len(stages) < 2 {
		return
	}
	fetchK, decK, weakDec := -1, -1, ""
	var fi fetchInfo
	decWhy := ""
	for k, b := range stages {
		text := s[b[0]:b[1]]
		if k > 0 && (fetchK >= 0 || decK >= 0 || weakDec != "") {
			if name, ok := a.shellTarget(text); ok {
				a.reportPipe(li, off, s, stages, fetchK, decK, k, fi, name, decWhy, weakDec)
				return
			}
		}
		if fetchK < 0 {
			f, ok := fetchIn(text)
			if !ok && mayFetch(text) {
				// "curl | sh the script at https://...": the address is said
				// behind the command.
				if m := reTargetBehind.FindStringIndex(s[b[1]:]); m != nil {
					f = fetchInfo{at: len(text) - len(strings.TrimLeft(text, " \t")), urls: findURLs(s[b[1]+m[0]:], 1)}
					ok = len(f.urls) > 0
				}
			}
			if ok && !a.unsetPlaceholder(f) {
				fetchK, fi = k, f
				continue
			}
		}
		if why, strong := decoderIn(text); why != "" {
			if strong && decK < 0 {
				decK, decWhy = k, why
			} else if !strong {
				weakDec = why
			}
		}
	}
}

func (a *analyzer) reportPipe(li, off int, s string, stages [][2]int, fetchK, decK, k int, fi fetchInfo, name, decWhy, weakDec string) {
	to := off + stages[k][0] + commandEnd(s[stages[k][0]:stages[k][1]], name)
	if fetchK >= 0 {
		a.lastFetch = li
		as := newAssess(RiskMedium, "fetched text piped to "+name)
		if fi.clipboard {
			as.raise(RiskHigh, "clipboard run as a script")
		}
		as.judgeURLs(fi.urls)
		raised := as.escalate(s)
		if decK > fetchK {
			as.raise(RiskHigh, "fetched text "+decWhy+" before it runs")
		} else if weakDec != "" {
			as.raise(RiskHigh, "fetched text "+weakDec+" before it runs")
		}
		clean := !raised && k == fetchK+1 && k == len(stages)-1
		as.known(fi.urls, clean)
		a.add(KindPipeToShell, off+stages[fetchK][0]+fi.at, to, as)
		return
	}
	if decK < 0 {
		return
	}
	as := newAssess(RiskHigh, decWhy+" and piped to "+name)
	as.escalate(s)
	from := off + stages[0][0]
	a.add(KindDecodeToShell, from, to, as)
	// The literal that is decoded is analysed too: what it runs is the
	// command that matters.
	for kk := 0; kk <= decK; kk++ {
		b := stages[kk]
		a.decodeLiterals(off+b[0], s[b[0]:b[1]], strings.Contains(s[stages[decK][0]:stages[decK][1]], "xxd"))
	}
}

var (
	// reRunBefore ends where a "$(...)" or backtick substitution is run as
	// a script: eval, sh -c, bash -lc, a here-string, iex, an interpreter's
	// program flag.
	reRunBefore = regexp.MustCompile(`(?:\beval|\b(?:ba|z|da|k|fi|a)?sh(?:\s+-[a-z]+)*\s+-[a-z]*c|\biex|\binvoke-expression|<<<|\b(?:python[0-9.]*|py)\s+-c|\b(?:node|deno|bun)\s+(?:-e|--eval|eval)|\b(?:perl|ruby)\s+-e|\bphp\s+-r|\bosascript\s+-e)\s*\(?\s*["']?\s*$`)
	// reProcRun ends where a "<(...)" process substitution is run.
	reProcRun = regexp.MustCompile(`(?:\b(?:ba|z|da|k|fi|a)?sh|\bsource|(?:^|[\s;&|(])\.)(?:\s+-[a-z]+)*\s*$`)
	// reAssignBefore ends where a substitution is stored in a variable.
	reAssignBefore = regexp.MustCompile(`(?:^|[\s;&(])(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\S+\s+)*)?([a-z_][a-z0-9_]*)=["']?$`)
)

// substitutions finds "$(fetch)", "`fetch`" and "<(fetch)" run as scripts,
// the same with a decoder inside, and fetched text stored in a variable.
func (a *analyzer) substitutions(li, off int, line string) {
	for i := 0; i < len(line); i++ {
		c := line[i]
		start, closeAt, proc := -1, -1, false
		switch {
		case (c == '$' || c == '<') && byteAt(line, i+1) == '(':
			if byteAt(line, i+2) == '(' {
				continue // $(( arithmetic ))
			}
			start, proc = i+2, c == '<'
			depth := 1
			for j := start; j < len(line) && j-start < maxStmt; j++ {
				if line[j] == '(' {
					depth++
				} else if line[j] == ')' {
					depth--
					if depth == 0 {
						closeAt = j
						break
					}
				}
			}
		case c == '`':
			start = i + 1
			if j := strings.IndexByte(line[start:], '`'); j >= 0 && j < maxStmt {
				closeAt = start + j
			}
		default:
			continue
		}
		if closeAt < 0 {
			closeAt = len(line)
			if closeAt-start > maxStmt {
				closeAt = start + maxStmt
			}
		}
		inner := line[start:closeAt]
		next := closeAt
		if c == '`' {
			next = closeAt // the closing backtick is not an opening one
		}
		fi, isFetch := fetchIn(inner)
		if isFetch && a.unsetPlaceholder(fi) {
			continue
		}
		decWhy := ""
		if !isFetch {
			for _, part := range strings.Split(inner, "|") {
				if why, strong := decoderIn(part); strong {
					decWhy = why
					break
				}
			}
			if decWhy == "" {
				if j := strings.Index(inner, "base64"); j >= 0 && (strings.Contains(inner[j:], " -d") || strings.Contains(inner[j:], "--decode")) {
					decWhy = "base64 decoded"
				}
			}
		}
		if !isFetch && decWhy == "" {
			continue // look inside: a code span may hold "$(curl ...)"
		}
		prefix, pstart := window(line, i, 64, 0)
		var m []int
		if proc {
			m = reProcRun.FindStringIndex(prefix)
		} else {
			m = reRunBefore.FindStringIndex(prefix)
		}
		if m == nil {
			if isFetch && !proc {
				if am := reAssignBefore.FindStringSubmatchIndex(prefix); am != nil {
					a.addVar(fetchVar{name: prefix[am[2]:am[3]], line: li, from: off + i, urls: fi.urls, ctx: inner})
					a.lastFetch = li
				}
			}
			continue
		}
		from, to := off+pstart+m[0], off+closeAt+1
		if to > off+len(line) {
			to = off + len(line)
		}
		if isFetch {
			a.lastFetch = li
			as := newAssess(RiskMedium, "fetched text run by substitution")
			as.judgeURLs(fi.urls)
			raised := as.escalate(line[pstart+m[0] : closeAt])
			if strings.IndexByte(inner, '|') >= 0 {
				for _, part := range strings.Split(inner, "|")[1:] {
					if why, _ := decoderIn(part); why != "" {
						as.raise(RiskHigh, "fetched text "+why+" before it runs")
						raised = true
					}
				}
			}
			as.known(fi.urls, !raised && strings.IndexByte(inner, '|') < 0)
			a.add(KindPipeToShell, from, to, as)
		} else {
			as := newAssess(RiskHigh, decWhy+" and run by substitution")
			a.add(KindDecodeToShell, from, to, as)
			a.decodeLiterals(off+start, inner, strings.Contains(inner, "xxd"))
		}
		i = next
	}
}

func (a *analyzer) addVar(v fetchVar) {
	if len(a.vars) >= 16 {
		a.vars = a.vars[1:]
	}
	a.vars = append(a.vars, v)
}

// reVarRun ends where a variable is run as a script.
var reVarRun = regexp.MustCompile(`(?:\biex|\binvoke-expression|\beval|\b(?:ba|z|da|k|fi|a)?sh(?:\s+-[a-z]+)*\s+-[a-z]*c|::create|<<<|\b(?:python[0-9.]*|py)\s+-c|\bnode\s+-e)\s*\(?\s*["']?\s*$`)

// checkVars finds a variable holding fetched text being run.
func (a *analyzer) checkVars(li, off int, s string) {
	for _, v := range a.vars {
		for _, ref := range []string{"$" + v.name, "${" + v.name} {
			for from := 0; ; {
				k := strings.Index(s[from:], ref)
				if k < 0 {
					break
				}
				k += from
				from = k + len(ref)
				if isWord(byteAt(s, from)) {
					continue
				}
				prefix, _ := window(s, k, 64, 0)
				run := reVarRun.MatchString(prefix)
				name := "eval"
				if !run {
					rest := s[from:]
					if p := strings.IndexByte(rest, '|'); p >= 0 && p < 8 {
						stage := rest[p+1:]
						if q := strings.IndexByte(stage, '|'); q >= 0 {
							stage = stage[:q]
						}
						name, run = a.shellTarget(stage)
					} else if p >= 0 {
						if q := strings.IndexByte(s[:k], '|'); q < 0 {
							pre := strings.TrimSpace(s[:k])
							if strings.HasPrefix(pre, "echo") || strings.HasPrefix(pre, "printf") || strings.HasPrefix(pre, "write-output") {
								stage := rest[p+1:]
								name, run = a.shellTarget(stage)
							}
						}
					}
				}
				if !run || off+len(s) <= v.from {
					continue
				}
				as := newAssess(RiskMedium, "fetched into $"+v.name+", then run by "+name)
				as.judgeURLs(v.urls)
				as.escalate(v.ctx + " " + s)
				a.add(KindPipeToShell, v.from, off+len(s), as)
				return
			}
		}
	}
}
