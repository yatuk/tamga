package cmdexec

import (
	"path"
	"regexp"
	"strings"
)

// Downloads written to disk and started later.

var (
	reDownloadFile = regexp.MustCompile(`\.downloadfile\(\s*["']?([^"',)]+)["']?\s*,\s*["']?([^"')]+)["']?\s*\)`)
	reWriteBytes   = regexp.MustCompile(`writeallbytes\(\s*["']([^"']+)["']`)
)

// curlValueFlags and wgetValueFlags are the short switches, by their case
// as written, that take the next word as a value.
const (
	curlValueFlags = "HdXuAebcTFxmwrEKCYyzUQ"
	wgetValueFlags = "oPUeTtiBaxYQ"
)

// recordDownloads notes the files that the fetches of statement s write.
func (a *analyzer) recordDownloads(li, off int, s string) {
	if !mayFetch(s) {
		return
	}
	toks := tokenize(s, 64)
	for i, t := range toks {
		name := cmdName(t.s)
		var p string
		remote := false
		switch name {
		case "curl":
			p, remote = a.curlOut(off, toks[i+1:])
		case "wget":
			p, remote = a.wgetOut(off, toks[i+1:])
		case "iwr", "invoke-webrequest", "irm", "invoke-restmethod":
			p = flagValue(toks[i+1:], func(x string) bool {
				return x == "-o" || x == "-out" || strings.HasPrefix(x, "-outf") && strings.HasPrefix("-outfile", x)
			})
		case "start-bitstransfer":
			p = flagValue(toks[i+1:], func(x string) bool {
				return strings.HasPrefix(x, "-d") && strings.HasPrefix("-destination", x)
			})
			if p == "" {
				if pos := positional(toks[i+1:]); len(pos) >= 2 {
					p = pos[1]
				}
			}
		case "bitsadmin":
			for j := i + 1; j+1 < len(toks); j++ {
				if strings.Contains(toks[j].s, "://") || strings.HasPrefix(toks[j].s, `\\`) {
					p = toks[j+1].s
					break
				}
			}
		case "certutil":
			if strings.Contains(s, "urlcache") || strings.Contains(s, "verifyctl") {
				pos := positional(toks[i+1:])
				for k, x := range pos {
					if strings.Contains(x, "://") {
						if k+1 < len(pos) {
							p = pos[k+1]
						} else {
							remote = true
						}
						break
					}
				}
			}
		case "aria2c", "fetch":
			p = flagValue(toks[i+1:], func(x string) bool { return x == "-o" || x == "--out" })
		case "nc", "ncat":
		default:
			continue
		}
		if p == "" && !remote {
			p = redirectTarget(toks[i+1:])
		}
		urls := findURLs(s[t.start:], 4)
		if len(urls) == 0 {
			if u, _ := schemeless(toks[i+1:]); len(u) > 0 {
				urls = u
			}
		}
		if remote && len(urls) > 0 {
			p = path.Base(urls[0].path)
			if p == "/" || p == "." {
				p = ""
			}
		}
		if len(urls) > 0 {
			a.lastFetch = li
		}
		if p == "" || p == "-" || strings.HasPrefix(p, "/dev/") || (len(urls) == 0 && name != "nc" && name != "ncat") {
			continue
		}
		a.addDownload(li, off+t.start, p, urls, s)
		return
	}
	if strings.Contains(s, ".downloadfile(") {
		if m := reDownloadFile.FindStringSubmatchIndex(s); m != nil {
			urls := findURLs(s[m[2]:m[3]], 1)
			if len(urls) == 0 {
				if u, ok := parseURL(s[m[2]:m[3]]); ok && hostLike(u.host) {
					urls = []urlInfo{u}
				}
			}
			a.lastFetch = li
			from := m[0]
			if j := strings.LastIndex(s[:m[0]], "new-object"); j >= 0 {
				from = j
			}
			a.addDownload(li, off+from, s[m[4]:m[5]], urls, s)
		}
		return
	}
	if strings.Contains(s, "writeallbytes(") {
		if fi, ok := fetchIn(s); ok {
			if m := reWriteBytes.FindStringSubmatch(s); m != nil {
				a.addDownload(li, off+fi.at, m[1], fi.urls, s)
			}
		}
	}
}

// curlOut reads where curl writes: -o FILE, -sLo FILE, -oFILE,
// --output FILE, -O (the address's file name), > FILE.
func (a *analyzer) curlOut(off int, args []tok) (string, bool) {
	remote := false
	for j := 0; j < len(args); j++ {
		w := args[j].s
		if w == "|" {
			break
		}
		switch {
		case w == "--output" && j+1 < len(args):
			return args[j+1].s, false
		case strings.HasPrefix(w, "--output="):
			return w[len("--output="):], false
		case w == "--remote-name" || w == "--remote-name-all":
			remote = true
		case strings.HasPrefix(w, "--"):
		case len(w) > 1 && w[0] == '-':
			for k := 1; k < len(w); k++ {
				ch := a.origByte(off + args[j].start + k)
				if ch == 'o' {
					if k == len(w)-1 {
						if j+1 < len(args) {
							return args[j+1].s, false
						}
						return "", false
					}
					return w[k+1:], false
				}
				if ch == 'O' {
					remote = true
				}
				if strings.IndexByte(curlValueFlags, ch) >= 0 {
					if k == len(w)-1 {
						j++
					}
					break
				}
			}
		}
	}
	return "", remote
}

// wgetOut reads where wget writes: -O FILE, -qO FILE, --output-document,
// -P DIR; with none of them, the address's file name. -O- is standard
// output, which pipes() judges.
func (a *analyzer) wgetOut(off int, args []tok) (string, bool) {
	dir := ""
	for j := 0; j < len(args); j++ {
		w := args[j].s
		if w == "|" {
			return "-", false
		}
		switch {
		case strings.HasPrefix(w, "--output-document="):
			return w[len("--output-document="):], false
		case w == "--output-document" && j+1 < len(args):
			return args[j+1].s, false
		case strings.HasPrefix(w, "--directory-prefix="):
			dir = w[len("--directory-prefix="):]
		case strings.HasPrefix(w, "--"):
		case len(w) > 1 && w[0] == '-':
			for k := 1; k < len(w); k++ {
				ch := a.origByte(off + args[j].start + k)
				if ch == 'O' || ch == 'P' {
					v := w[k+1:]
					if v == "" && j+1 < len(args) {
						v = args[j+1].s
						j++
					}
					if ch == 'P' {
						dir = v
						break
					}
					return v, false
				}
				if strings.IndexByte(wgetValueFlags, ch) >= 0 {
					if k == len(w)-1 {
						j++
					}
					break
				}
			}
		}
	}
	if dir != "" {
		return dir + "/", true
	}
	return "", true
}

// flagValue returns the word after the first switch that is matches.
func flagValue(args []tok, is func(string) bool) string {
	for j := 0; j+1 < len(args); j++ {
		w := args[j].s
		if w == "|" {
			return ""
		}
		if c := strings.IndexByte(w, ':'); c > 0 && is(w[:c]) {
			return w[c+1:]
		}
		if is(w) {
			return args[j+1].s
		}
	}
	return ""
}

// positional returns the words that are not switches, up to a pipe.
func positional(args []tok) []string {
	var out []string
	for _, t := range args {
		if t.s == "|" || isRedirect(t.s) {
			break
		}
		if !isFlag(t.s) && t.s != "" {
			out = append(out, t.s)
		}
	}
	return out
}

// redirectTarget returns the file of a "> FILE" redirect.
func redirectTarget(args []tok) string {
	for j, t := range args {
		w := t.s
		if w == "|" {
			return ""
		}
		if w == ">" || w == "1>" || w == ">>" {
			if j+1 < len(args) {
				return args[j+1].s
			}
			return ""
		}
		if strings.HasPrefix(w, ">") && !strings.HasPrefix(w, ">&") {
			return strings.TrimLeft(w, ">")
		}
	}
	return ""
}

func (a *analyzer) addDownload(li, from int, p string, urls []urlInfo, ctx string) {
	np, _ := normPath(p)
	if np == "" {
		return
	}
	d := download{path: np, base: path.Base(np), line: li, from: from, urls: urls, ctx: ctx}
	if strings.HasSuffix(np, "/") {
		// wget -P DIR: the file name is the address's.
		d.base = ""
		if len(urls) > 0 {
			d.base = path.Base(urls[0].path)
		}
		d.path = np + d.base
	}
	for _, ext := range []string{".zip", ".tar", ".tgz", ".tar.gz", ".gz", ".7z", ".rar", ".txz", ".tar.xz", ".tbz2", ".tar.bz2"} {
		if strings.HasSuffix(d.path, ext) {
			d.archive = true
		}
	}
	if len(a.downloads) >= 16 {
		a.downloads = a.downloads[1:]
	}
	a.downloads = append(a.downloads, d)
}

// normPath puts a path in one form: forward slashes, no quotes, no "./",
// PowerShell $env:X written %x%. It reports whether the path started with
// "./" or ".\", which marks a file run from the current folder.
func normPath(p string) (string, bool) {
	p = strings.Trim(p, `"'`)
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	for _, pre := range []string{"${env:", "$env:"} {
		if i := strings.Index(p, pre); i >= 0 {
			rest := p[i+len(pre):]
			end := strings.IndexAny(rest, "/}")
			if end < 0 {
				end = len(rest)
			}
			name := rest[:end]
			rest = strings.TrimPrefix(rest[end:], "}")
			p = p[:i] + "%" + name + "%" + rest
		}
	}
	dot := strings.HasPrefix(p, "./")
	p = strings.TrimPrefix(p, "./")
	return p, dot
}

// dropDirs are folders a user can write without rights and that an
// attacker drops programs into.
var dropDirs = []string{
	"%localappdata%", "%appdata%", "%temp%", "%tmp%", "%public%", "%programdata%",
	"/appdata/local/", "/appdata/roaming/", "c:/users/public/", "c:/programdata/",
	"c:/windows/temp/", "[io.path]::gettemppath", "$tmpdir", "${tmpdir}",
}

func inDropDir(p string) bool {
	for _, d := range dropDirs {
		if strings.Contains(p, d) {
			return true
		}
	}
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// highExts are Windows program and script types: fetching one and starting
// it is the dropper pattern.
var highExts = []string{".exe", ".dll", ".hta", ".scr", ".msi", ".msix", ".vbs", ".vbe", ".wsf", ".pif", ".cpl", ".jse", ".lnk", ".com", ".bat", ".cmd"}

func highExt(p string) bool {
	for _, e := range highExts {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

var runExts = append([]string{".ps1", ".js", ".jar", ".py", ".sh", ".appimage", ".pkg", ".dmg"}, highExts...)

func hasRunExt(p string) bool {
	for _, e := range runExts {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

// launchers are commands that start the file named after them.
var launchers = map[string]bool{
	"sudo": true, "doas": true, "nohup": true, "exec": true, "time": true, "call": true,
	"&": true, ".": true, "source": true, "sh": true, "bash": true, "zsh": true,
	"dash": true, "ksh": true, "fish": true, "python": true, "python3": true, "py": true,
	"node": true, "perl": true, "ruby": true, "php": true, "wscript": true, "cscript": true,
	"mshta": true, "regsvr32": true, "rundll32": true, "msiexec": true, "osascript": true,
	"open": true, "wine": true, "start-process": true, "saps": true, "start": true,
	"ii": true, "invoke-item": true, "cmd": true, "powershell": true, "pwsh": true,
	"java": true, "hdiutil": true, "installer": true, "env": true, "setsid": true,
	"bun": true, "deno": true, "attach": true, "-jar": true,
}

var runValueFlags = map[string]bool{
	"-windowstyle": true, "-w": true, "-verb": true, "-workingdirectory": true, "-wd": true,
	"-ep": true, "-ex": true, "-exec": true, "-executionpolicy": true, "-target": true,
	"-u": true, "-g": true, "-a": true, "-version": true,
}

// runTarget returns the file statement s starts, and the launcher.
func runTarget(s string) (p, runner string, ok bool) {
	toks := tokenize(s, 32)
	i := 0
	if len(toks) > 1 && toks[0].s == "ps" && strings.HasSuffix(toks[1].s, ">") {
		i = 2
	} else if len(toks) > 0 && (toks[0].s == "$" || toks[0].s == "#" || toks[0].s == ">" ||
		(strings.HasSuffix(toks[0].s, ">") && strings.Contains(toks[0].s, ":"))) {
		i = 1
	}
	for i < len(toks) {
		w := toks[i].s
		name := cmdName(w)
		switch {
		case w == "":
		case launchers[name] && !strings.ContainsAny(w, "/\\") || name == "&" || w == "&" || w == ".":
			runner = name
		case isFlag(w):
			if runValueFlags[w] {
				i++
			}
		default:
			return w, runner, true
		}
		i++
	}
	return "", "", false
}

// checkRuns finds an earlier download being started in statement s, and
// a variable holding fetched text being run.
func (a *analyzer) checkRuns(li, off int, s string) {
	if len(a.vars) > 0 {
		a.checkVars(li, off, s)
	}
	if len(a.downloads) == 0 {
		return
	}
	p, runner, ok := runTarget(s)
	var np string
	var dot bool
	if ok {
		np, dot = normPath(p)
	}
	iex := a.iexIndex(s) >= 0
	for k := range a.downloads {
		d := &a.downloads[k]
		if off <= d.from {
			continue
		}
		if d.archive && !d.extracted && d.base != "" && strings.Contains(s, d.base) {
			toks := tokenize(s, 8)
			if len(toks) > 0 {
				switch cmdName(toks[0].s) {
				case "expand-archive", "tar", "unzip", "7z", "7za", "bsdtar", "gunzip", "unrar", "expand", "ditto":
					d.extracted = true
					continue
				}
			}
		}
		hit := false
		switch {
		case ok && np == d.path:
			hit = true
		case ok && d.base != "" && path.Base(np) == d.base:
			dir := path.Dir(np)
			if dir == "." {
				hit = dot || runner != "" || hasRunExt(np)
			} else {
				hit = path.Dir(d.path) == "."
			}
		case ok && d.extracted && (dot || runner != "" || hasRunExt(np) || strings.Contains(np, "/")) && np != d.path:
			hit = hasRunExt(np) || dot
		case iex && d.base != "" && strings.Contains(s, d.base):
			hit, runner = true, "iex"
		}
		if !hit {
			continue
		}
		as := newAssess(RiskMedium, "fetched file started")
		as.judgeURLs(d.urls)
		raised := as.escalate(d.ctx + " ; " + s)
		allKnown := len(d.urls) == 1 && KnownInstaller(d.urls[0].raw)
		if !allKnown {
			if inDropDir(d.path) {
				as.raise(RiskHigh, "saved to a temp or app-data folder")
				raised = true
			}
			if highExt(d.path) || (ok && highExt(np)) {
				as.raise(RiskHigh, "fetched program started")
				raised = true
			}
		}
		if d.extracted {
			as.why("archive extracted, then its program started")
		}
		scriptRunner := shells[runner] || runner == "powershell" || runner == "pwsh" || runner == "." || runner == "source"
		as.known(d.urls, !raised && scriptRunner)
		a.add(KindDownloadThenRun, d.from, off+len(s), as)
	}
}
