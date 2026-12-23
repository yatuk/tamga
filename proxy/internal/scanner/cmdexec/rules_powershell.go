package cmdexec

import (
	"regexp"
	"strings"
)

// PowerShell and Windows system binaries.

var (
	reAliasDef = regexp.MustCompile(`\b(?:set-alias|sal|new-alias|nal)\s+(?:-name\s+)?["']?([a-z0-9_-]+)["']?\s+(?:-value\s+)?["']?(?:iex|invoke-expression)\b`)
	reGcmIEX   = regexp.MustCompile(`[&.]\s*\(\s*(?:gcm|get-command)\s+["']?i[a-z*?]*x\b`)
	rePSVar    = regexp.MustCompile(`(?:^|[\s(])\$([a-z_][a-z0-9_]*)\s*=\s*[^=]`)
)

// aliasDefs notes aliases made for iex (sal x iex), used later as iex.
func (a *analyzer) aliasDefs(line string) {
	if !strings.Contains(line, "alias") && !strings.Contains(line, "sal ") && !strings.Contains(line, "nal ") {
		return
	}
	for _, m := range reAliasDef.FindAllStringSubmatch(capText(line), 4) {
		if len(a.aliases) < 8 && m[1] != "iex" {
			a.aliases = append(a.aliases, m[1])
		}
	}
}

func capText(s string) string {
	if len(s) > maxStmt {
		return s[:maxStmt]
	}
	return s
}

// iexIndex returns where s runs a string as PowerShell code, or -1.
func (a *analyzer) iexIndex(s string) int {
	best := -1
	pick := func(i int) {
		if i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	pick(indexWord(s, "iex", 0))
	pick(indexWord(s, "invoke-expression", 0))
	pick(strings.Index(s, "[scriptblock]::create("))
	pick(strings.Index(s, "::create((")) // [ScriptBlock] written another way
	pick(strings.Index(s, ".invokescript("))
	if strings.Contains(s, "gcm") || strings.Contains(s, "get-command") {
		if m := reGcmIEX.FindStringIndex(capText(s)); m != nil {
			pick(m[0])
		}
	}
	for _, al := range a.aliases {
		pick(indexWord(s, al, 0))
	}
	return best
}

// iexFetch finds iex and a fetch in one statement, in either order:
// iex (iwr URL), IEX (New-Object Net.WebClient).DownloadString(URL),
// & ([scriptblock]::Create((irm URL))).
func (a *analyzer) iexFetch(li, off int, s string) {
	i := a.iexIndex(s)
	if i < 0 {
		return
	}
	fi, ok := fetchIn(s)
	if !ok || a.unsetPlaceholder(fi) {
		return
	}
	a.lastFetch = li
	as := newAssess(RiskMedium, "fetched text run by iex")
	if fi.clipboard {
		as.raise(RiskHigh, "clipboard run as a script")
	}
	as.judgeURLs(fi.urls)
	raised := as.escalate(s)
	as.known(fi.urls, !raised)
	from := i
	if fi.at < from {
		from = fi.at
	}
	a.add(KindPipeToShell, off+from, off+len(s), as)
}

// recordPSVar notes "$x = irm URL" so a later "iex $x" is seen.
func (a *analyzer) recordPSVar(li, off int, s string) {
	if strings.IndexByte(s, '$') < 0 {
		return
	}
	m := rePSVar.FindStringSubmatchIndex(capText(s))
	if m == nil {
		return
	}
	rhs := s[m[1]-1:]
	fi, ok := fetchIn(rhs)
	if !ok {
		return
	}
	a.addVar(fetchVar{name: s[m[2]:m[3]], line: li, from: off + m[2] - 1, urls: fi.urls, ctx: s})
}

// encoded finds powershell -EncodedCommand and decodes the payload.
func (a *analyzer) encoded(off int, line string) {
	for _, w := range []string{"powershell", "pwsh"} {
		for from := 0; ; {
			i := strings.Index(line[from:], w)
			if i < 0 {
				break
			}
			i += from
			from = i + len(w)
			if isWord(byteAt(line, i-1)) {
				continue
			}
			a.encodedAt(off, line, i)
		}
	}
}

// isEncFlag reports -e, -ec, -en... -encodedcommand (also with "/").
func isEncFlag(x string) bool {
	if len(x) < 2 || (x[0] != '-' && x[0] != '/') {
		return false
	}
	f := x[1:]
	if f == "e" || f == "ec" {
		return true
	}
	return len(f) >= 2 && strings.HasPrefix(f, "en") && strings.HasPrefix("encodedcommand", f)
}

func (a *analyzer) encodedAt(off int, line string, i int) {
	head, _ := window(line, i, 0, 512)
	toks := tokenize(head, 24)
	for k := 1; k+1 < len(toks); k++ {
		if toks[k].s == "|" {
			return
		}
		if !isEncFlag(toks[k].s) {
			continue
		}
		// The payload may run past the window: read it from the line.
		ts := i + toks[k+1].start
		te := ts
		for te < len(line) && te-ts < MaxInput && isB64(line[te]) {
			te++
		}
		if te-ts < 8 {
			return
		}
		raw := a.srcText(off+ts, off+te)
		as := newAssess(RiskLow, "encoded PowerShell command")
		as.escalate(head[:toks[k].start])
		text, ok := decodeB64(raw)
		if !ok {
			as.raise(RiskMedium, "payload does not decode")
			a.add(KindEncodedCommand, off+i, off+te, as)
			return
		}
		nested := a.nested(text)
		if len(nested) > 0 {
			as.raise(RiskHigh, "decoded command fetches or runs code")
			for _, h := range nested {
				if h.Host != "" && as.host == "" {
					as.host = h.Host
				}
			}
		} else if as.risk < RiskHigh && hiddenFlags(head[:toks[k].start]) {
			as.raise(RiskMedium, "hidden window")
		}
		a.add(KindEncodedCommand, off+i, off+te, as)
		a.addNested(nested, off+ts, off+te, "decoded from -EncodedCommand")
		return
	}
}

func hiddenFlags(s string) bool {
	return reHiddenWin.MatchString(s)
}

// psFromBase64 finds [Convert]::FromBase64String('...') run by iex.
func (a *analyzer) psFromBase64(off int, line string) {
	for from := 0; ; {
		i := strings.Index(line[from:], "frombase64string(")
		if i < 0 {
			return
		}
		i += from
		from = i + 1
		j := i + len("frombase64string(")
		for j < len(line) && (line[j] == ' ' || line[j] == '\'' || line[j] == '"') {
			j++
		}
		ts := j
		for j < len(line) && j-ts < MaxInput && isB64(line[j]) {
			j++
		}
		win, ws := window(line, i, 256, 256)
		run := a.iexIndex(win) >= 0 || strings.Contains(win, "::create(") || strings.Contains(win, "invoke-command")
		var nested []Hit
		if j-ts >= 8 {
			if text, ok := decodeB64(a.srcText(off+ts, off+j)); ok {
				nested = a.nested(text)
			}
		}
		if run {
			as := newAssess(RiskHigh, "base64 decoded and run by iex")
			from := ws
			if k := a.iexIndex(win); k >= 0 {
				from = ws + k
			}
			to := j + 2
			if to > len(line) {
				to = len(line)
			}
			if from > i {
				from = i
			}
			a.add(KindDecodeToShell, off+from, off+to, as)
		}
		a.addNested(nested, off+ts, off+j, "decoded from FromBase64String")
	}
}

// lolbin is one Windows system binary misused to fetch or run remote code.
type lolbin struct {
	token   string
	re      *regexp.Regexp
	why     string
	needURL bool
}

var lolbins = []lolbin{
	{"certutil", regexp.MustCompile(`\bcertutil(?:\.exe)?\b.*[-/](?:urlcache|verifyctl)\b`), "certutil fetches a file", true},
	{"bitsadmin", regexp.MustCompile(`\bbitsadmin(?:\.exe)?\b.*/(?:transfer|addfile|setnotifycmdline)\b`), "bitsadmin fetches a file", true},
	{"mshta", regexp.MustCompile(`\bmshta(?:\.exe)?["']?\s+["']?(?:https?:|ftp:|\\\\|javascript:|vbscript:|about:)`), "mshta runs remote or inline script", false},
	{"regsvr32", regexp.MustCompile(`\bregsvr32(?:\.exe)?\b.*/i:\s*["']?(?:https?:|ftp:|\\\\)`), "regsvr32 runs a remote scriptlet", false},
	{"rundll32", regexp.MustCompile(`\brundll32(?:\.exe)?\s.*(?:\\\\[a-z0-9._-]+(?:@[a-z0-9]+)*\\|javascript:|vbscript:|(?:url|ieframe|shdocvw)\.dll\s*,\s*(?:file|openurl)|shell32\.dll\s*,\s*shellexec_rundll\s+["']?(?:https?:|\\\\))`), "rundll32 opens remote code", false},
	{"msiexec", regexp.MustCompile(`\bmsiexec(?:\.exe)?\s.*[-/](?:i|package|y|z|j[mu]?)\s*["']?(?:https?:|ftp:|\\\\)`), "msiexec installs a remote package", false},
	{"mpcmdrun", regexp.MustCompile(`\bmpcmdrun(?:\.exe)?\b.*-downloadfile\b`), "Defender's MpCmdRun fetches a file", true},
	{"desktopimgdownldr", regexp.MustCompile(`\bdesktopimgdownldr(?:\.exe)?\b.*/lockscreenurl:`), "desktopimgdownldr fetches a file", true},
	{"certreq", regexp.MustCompile(`\bcertreq(?:\.exe)?\b.*-post\b`), "certreq fetches a file", true},
	{"hh", regexp.MustCompile(`\bhh(?:\.exe)?\s+["']?(?:https?:|\\\\)`), "hh opens a remote help file", false},
	{"script", regexp.MustCompile(`\b(?:wscript|cscript)(?:\.exe)?\s.*(?:https?:|\\\\[a-z0-9._-]+@|//e:)`), "script host runs remote or disguised script", false},
	{`\\`, regexp.MustCompile(`\\\\[a-z0-9._-]+@(?:ssl|\d+)\\|davwwwroot`), "WebDAV path fetched over HTTP", false},
	{"finger", regexp.MustCompile(`\bfinger(?:\.exe)?\s+\S*@\S+.*\|\s*(?:cmd|powershell|pwsh|(?:ba|z)?sh)\b`), "finger output piped to a shell", false},
	{"cmstp", regexp.MustCompile(`\bcmstp(?:\.exe)?\s.*/(?:s|ni|au)\b.*\.inf\b`), "cmstp runs an INF file", false},
	{"pcalua", regexp.MustCompile(`\bpcalua(?:\.exe)?\s+-a\b.*(?:https?:|\\\\)`), "pcalua starts a remote program", false},
}

func (a *analyzer) lolbins(li, off int, s string) {
	cs := capText(s)
	for _, lb := range lolbins {
		if !strings.Contains(cs, lb.token) {
			continue
		}
		m := lb.re.FindStringIndex(cs)
		if m == nil {
			continue
		}
		urls := findURLs(s, 4)
		unc, _ := findUNC(s)
		if lb.needURL && len(urls) == 0 && unc == "" {
			continue
		}
		if len(urls) == 0 && unc == "" && strings.Contains(cs, "://") && !strings.Contains(cs, "script:") {
			continue // "mshta https://...": an address that is none
		}
		a.lastFetch = li
		as := newAssess(RiskHigh, lb.why)
		as.judgeURLs(urls)
		if as.host == "" {
			as.host = unc
		}
		as.escalate(s)
		a.add(KindLolbinFetch, off+m[0], off+len(s), as)
	}
}
