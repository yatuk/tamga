package cmdexec

import (
	"regexp"
	"strings"
)

// Reverse shells, interpreter one-liners, JavaScript loaders, persistence,
// package runners and quarantine removal.

var (
	reDevTCPShell = regexp.MustCompile(`\b(?:ba|z|k|da)?sh\s+-[a-z]*i\b|0>&1|0<&\d|>&\s*/dev/(?:tcp|udp)|&>\s*/dev/(?:tcp|udp)|\|\s*(?:/bin/)?(?:ba|z|da|k)?sh\b|/bin/(?:ba|z|da|k)?sh\b`)
	reDevTCPHost  = regexp.MustCompile(`/dev/(?:tcp|udp)/([^/\s'"]+)/\d+`)
	reNcExec      = regexp.MustCompile(`\b(?:nc|ncat|netcat|nc\.traditional|nc\.openbsd)(?:\.exe)?\b.*\s-[a-z]*[ec]\s*["']?\S*(?:sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\b`)
	reSocatExec   = regexp.MustCompile(`\bsocat\b.*\b(?:exec|system):["']?[^\s,'"]*(?:sh|bash|cmd|powershell)`)
	reSocatHost   = regexp.MustCompile(`(?:tcp|ssl|openssl)[46]?(?:-connect)?:([a-z0-9.-]+):\d+`)
	reHostPort    = regexp.MustCompile(`\b([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+)["']?\s*[ ,:]\s*\d{2,5}\b`)
	reNetTool     = regexp.MustCompile(`\b(?:nc|ncat|netcat|telnet|openssl)\b`)
	reAnyShell    = regexp.MustCompile(`\b(?:ba|z|da|k)?sh\b`)
	reTelnetShell = regexp.MustCompile(`\btelnet\s+\S+\s+\d+\s*\|\s*/bin/(?:ba)?sh\b`)
)

// reverse finds a shell wired to a socket.
func (a *analyzer) reverse(off int, line string) {
	type rule struct {
		token string
		check func(w string) bool
		why   string
	}
	rules := []rule{
		{"/dev/tcp/", func(w string) bool { return reDevTCPShell.MatchString(w) }, "shell on a /dev/tcp socket"},
		{"/dev/udp/", func(w string) bool { return reDevTCPShell.MatchString(w) }, "shell on a /dev/udp socket"},
		{"nc", func(w string) bool { return reNcExec.MatchString(w) }, "netcat runs a shell"},
		{"mkfifo", func(w string) bool { return reNetTool.MatchString(w) && reAnyShell.MatchString(w) }, "named pipe joins a shell to a network tool"},
		{"socat", func(w string) bool { return reSocatExec.MatchString(w) }, "socat runs a shell"},
		{"socket", func(w string) bool {
			return strings.Contains(w, "connect") && (strings.Contains(w, "dup2") || strings.Contains(w, "pty.spawn") ||
				(strings.Contains(w, "subprocess") && strings.Contains(w, "/bin/")) ||
				(strings.Contains(w, "exec") && strings.Contains(w, "/bin/")))
		}, "socket joined to a shell"},
		{"fsockopen", func(w string) bool {
			return strings.Contains(w, "exec") || strings.Contains(w, "system") || strings.Contains(w, "passthru") || strings.Contains(w, "popen")
		}, "PHP socket joined to a shell"},
		{"tcpsocket", func(w string) bool {
			return strings.Contains(w, "exec") || strings.Contains(w, "spawn") || strings.Contains(w, "popen") || strings.Contains(w, "system")
		}, "Ruby socket joined to a shell"},
		{"tcpclient", func(w string) bool {
			return strings.Contains(w, "getstream") && (a.iexIndex(w) >= 0 || strings.Contains(w, "out-string"))
		}, "PowerShell TCP client runs what it reads"},
		{"telnet", func(w string) bool { return reTelnetShell.MatchString(w) }, "telnet piped to a shell"},
	}
	for _, r := range rules {
		for from := 0; ; {
			i := strings.Index(line[from:], r.token)
			if i < 0 {
				break
			}
			i += from
			from = i + len(r.token)
			w, ws := window(line, i, 384, 1024)
			if !r.check(w) {
				continue
			}
			as := newAssess(RiskHigh, r.why)
			as.host = reverseHost(w)
			a.add(KindReverseShell, off+ws, off+ws+len(w), as)
			from = ws + len(w)
		}
	}
}

func reverseHost(w string) string {
	for _, re := range []*regexp.Regexp{reDevTCPHost, reSocatHost, reHostPort} {
		if m := re.FindStringSubmatch(w); m != nil {
			return m[1]
		}
	}
	return ""
}

// interpreterRule tells what a one-liner of one language fetches, runs and
// decodes with.
type interpreterRule struct {
	names  []string
	flags  []string
	fetch  *regexp.Regexp
	exec   *regexp.Regexp
	decode *regexp.Regexp
}

var interpreterRules = []interpreterRule{
	{
		names:  []string{"python", "python2", "python3", "py", "pypy3"},
		flags:  []string{"-c"},
		fetch:  regexp.MustCompile(`urlopen|urlretrieve|requests\.get|httpx\.get|urllib\.request|http\.client`),
		exec:   regexp.MustCompile(`\bexec\s*\(|\beval\s*\(|os\.system|subprocess|os\.popen|pty\.spawn|__import__`),
		decode: regexp.MustCompile(`b64decode|base64\.|zlib\.decompress|marshal\.loads|codecs\.decode`),
	},
	{
		names:  []string{"node", "nodejs", "deno", "bun"},
		flags:  []string{"-e", "--eval", "-p", "--print", "eval"},
		fetch:  regexp.MustCompile(`\bfetch\s*\(|https?\.get\s*\(|require\(\s*["']https?["']\s*\)|https?\.request\s*\(|\baxios\b|\bgot\s*\(`),
		exec:   regexp.MustCompile(`\beval\b|new\s+function\b|child_process|execsync|\bexec\s*\(|\bspawn\s*\(|runinthiscontext|runinnewcontext|\bvm\.`),
		decode: regexp.MustCompile(`buffer\.from\([^)]*base64|atob\s*\(`),
	},
	{
		names:  []string{"perl"},
		flags:  []string{"-e", "-E", "-mlwp::simple", "-mlwp"},
		fetch:  regexp.MustCompile(`lwp|http::tiny|getstore|\bget\s*\(\s*["']?https?:|io::socket`),
		exec:   regexp.MustCompile(`\beval\b|\bsystem\b|\bexec\b|\x60|\bqx\b`),
		decode: regexp.MustCompile(`decode_base64|mime::base64|\bunpack\b`),
	},
	{
		names:  []string{"ruby"},
		flags:  []string{"-e", "-ropen-uri", "-rnet/http"},
		fetch:  regexp.MustCompile(`open-uri|net::http|uri\.open|\bopen\s*\(\s*["']https?:|uri\.parse`),
		exec:   regexp.MustCompile(`\beval\b|\bsystem\b|\bexec\b|instance_eval|%x|\x60|\bspawn\b`),
		decode: regexp.MustCompile(`base64\.decode64|unpack1?\(\s*["']m`),
	},
	{
		names:  []string{"php"},
		flags:  []string{"-r"},
		fetch:  regexp.MustCompile(`file_get_contents\s*\(|curl_exec|fopen\s*\(\s*["']https?:|copy\s*\(\s*["']https?:`),
		exec:   regexp.MustCompile(`\beval\s*\(|\bsystem\s*\(|\bexec\s*\(|passthru|shell_exec|\bpopen|proc_open|\binclude\b|\brequire\b`),
		decode: regexp.MustCompile(`base64_decode|gzinflate|str_rot13`),
	},
}

// interpreters finds a python/node/perl/ruby/php one-liner that fetches
// and evaluates, or decodes and evaluates.
func (a *analyzer) interpreters(off int, line string) {
	for _, r := range interpreterRules {
		for _, name := range r.names {
			for from := 0; ; {
				i := indexWord(line, name, from)
				if i < 0 {
					break
				}
				from = i + len(name)
				// The program flag must follow within a few words.
				head, _ := window(line, from, 0, 48)
				flagged := false
				for _, t := range tokenize(head, 4) {
					for _, f := range r.flags {
						if t.s == f || strings.HasPrefix(t.s, f) && (f == "-c" || f == "-e" || f == "-r") && len(t.s) <= 3 {
							flagged = true
						}
					}
				}
				if !flagged {
					continue
				}
				end := quotedEnd(line, from)
				w := line[i:end]
				fetch, exec := r.fetch.MatchString(w), r.exec.MatchString(w)
				switch {
				case fetch && exec:
					as := newAssess(RiskMedium, name+" one-liner fetches and runs code")
					as.judgeURLs(findURLs(w, 4))
					as.escalate(w)
					a.add(KindInterpreterFetchEval, off+i, off+end, as)
				case exec && r.decode.MatchString(w):
					as := newAssess(RiskHigh, name+" one-liner decodes and runs code")
					a.add(KindDecodeToShell, off+i, off+end, as)
					a.decodeQuoted(off+i, w)
				}
				from = end
			}
		}
	}
}

// quotedEnd returns where the command starting at from ends: at a newline,
// or at ";", "&&", "||" or "|" outside quotes, at most maxStmt later.
func quotedEnd(line string, from int) int {
	var q byte
	for j := from; j < len(line); j++ {
		if j-from >= maxStmt {
			return j
		}
		c := line[j]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == ';' || c == '|' || c == '\n':
			return j
		case c == '&' && byteAt(line, j+1) == '&':
			return j
		}
	}
	return len(line)
}

// decodeQuoted decodes base64 strings in quotes inside a one-liner.
func (a *analyzer) decodeQuoted(off int, w string) {
	for i := 0; i < len(w); i++ {
		if w[i] != '\'' && w[i] != '"' {
			continue
		}
		j := i + 1
		for j < len(w) && isB64(w[j]) {
			j++
		}
		if j-i-1 >= 12 && j < len(w) && w[j] == w[i] {
			if text, ok := decodeB64(a.srcText(off+i+1, off+j)); ok {
				a.addNested(a.nested(text), off+i+1, off+j, "decoded from base64")
			}
		}
		i = j
	}
}

var (
	reJSNested = regexp.MustCompile(`(?:\beval|new\s+function|runinthiscontext|runinnewcontext|compilefunction)\s*\(\s*(?:[a-z_$][\w$.]*\s*\(\s*)*(?:atob|buffer\.from)\s*\(`)
	reJSB64    = regexp.MustCompile(`buffer\.from\s*\([^)]*["']base64["']|atob\s*\(`)
)

// jsDecode finds JavaScript that runs a base64 blob as code: eval(atob(..)),
// and vm.runInThisContext near Buffer.from(..., 'base64'), the shape of the
// loader in malicious agent skills.
func (a *analyzer) jsDecode(off int, line string) {
	for _, tk := range []string{"atob", "buffer.from"} {
		for from := 0; ; {
			i := strings.Index(line[from:], tk)
			if i < 0 {
				break
			}
			i += from
			from = i + len(tk)
			w, ws := window(line, i, 256, len(tk)+8)
			if m := reJSNested.FindStringIndex(w); m != nil {
				as := newAssess(RiskHigh, "base64 text run as JavaScript")
				a.add(KindDecodeToShell, off+ws+m[0], off+ws+m[1], as)
			}
		}
	}
	for _, tk := range []string{"runinthiscontext", "runinnewcontext", "compilefunction"} {
		for from := 0; ; {
			i := strings.Index(line[from:], tk)
			if i < 0 {
				break
			}
			i += from
			from = i + len(tk)
			w, ws := window(line, i, 1024, 1024)
			m := reJSB64.FindStringIndex(w)
			if m == nil {
				continue
			}
			as := newAssess(RiskHigh, "base64 text run in a JavaScript VM context")
			lo, hi := ws+m[0], ws+m[1]
			if i < lo {
				lo = i
			}
			if i+len(tk) > hi {
				hi = i + len(tk)
			}
			a.add(KindDecodeToShell, off+lo, off+hi, as)
		}
	}
}

var (
	// rePersist names a way to make a command run again later that carries
	// the command with it.
	rePersist   = regexp.MustCompile(`\bcrontab\b|/etc/cron|/var/spool/cron|/library/launch(?:agents|daemons)/|/etc/systemd/system/|\.config/systemd/user/|\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv|bash_login)\b|\$profile\b|/etc/rc\.local|/etc/profile\.d/|/etc/init\.d/|\bschtasks(?:\.exe)?\b.*/create|register-scheduledtask|new-scheduledtaskaction|\\currentversion\\run(?:once)?\b|\\start menu\\programs\\startup|shell:startup|commandlineeventconsumer`)
	reFetchCmd  = regexp.MustCompile(`\b(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod|bitsadmin|certutil|mshta|start-bitstransfer)\b|\.download(?:string|file|data)\s*\(`)
	reDropExe   = regexp.MustCompile(`(?:%(?:localappdata|appdata|temp|tmp|public|programdata)%|\$env:(?:localappdata|appdata|temp|tmp|public|programdata)|\\appdata\\(?:local|roaming)\\|c:\\users\\public\\|c:\\programdata\\|/tmp/|/var/tmp/|/dev/shm/)[^\s"']*\.(?:exe|dll|scr|bat|cmd|vbs|js|hta|ps1|sh|bin)\b`)
	persistToks = []string{"crontab", "/cron", "launchagents", "launchdaemons", "systemd/", "bashrc", "zshrc", "profile", "rc.local", "init.d", "schtasks", "scheduledtask", "currentversion", "startup", "eventconsumer"}
)

// persistence finds a fetch, or a program in a drop folder, made to run
// again later. Enabling a service (systemctl enable) or loading an agent
// is not enough on its own: the persisted command must be in view.
func (a *analyzer) persistence(li, off int, line string) {
	done := -1
	for _, tk := range persistToks {
		for from := 0; ; {
			i := strings.Index(line[from:], tk)
			if i < 0 {
				break
			}
			i += from
			from = i + len(tk)
			if i < done {
				continue
			}
			w, ws := window(line, i, 768, 768)
			pm := rePersist.FindStringIndex(w)
			if pm == nil {
				continue
			}
			urls := findURLs(w, 4)
			fetch := reFetchCmd.MatchString(w) && len(urls) > 0
			drop := reDropExe.MatchString(w)
			if !fetch && !drop {
				continue
			}
			as := newAssess(RiskHigh, "made to run again later")
			if fetch {
				as.why("persisted command fetches code")
			}
			if drop {
				as.why("persisted program in a temp or app-data folder")
			}
			as.judgeURLs(urls)
			a.add(KindPersistenceFetch, off+ws, off+ws+len(w), as)
			done = ws + len(w)
			from = done
		}
	}
}

type pkgRule struct {
	token string
	re    *regexp.Regexp
	why   string
}

var pkgRules = []pkgRule{
	{"x", regexp.MustCompile(`(?:^|[\s;&|(])(?:npx|bunx|pnpx|(?:pnpm|yarn)\s+dlx|npm\s+exec|bun\s+x)(?:\s+-{1,2}[a-z][\w-]*(?:=\S+)?)*\s+["']?((?:github:|gitlab:|bitbucket:|git\+|git://|https?://)\S+|[a-z0-9][\w.-]*/[\w.-]+(?:#\S*)?)(?:\s|$|["'])`), "package runner fetches code from outside the registry"},
	{"--package", regexp.MustCompile(`(?:npx|npm\s+exec|pnpm\s+dlx)\b.*--package[= ]["']?((?:github:|gitlab:|git\+|git://|https?://)\S+)`), "package runner fetches code from outside the registry"},
	{"npm", regexp.MustCompile(`\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\b[^|;&]*?\s["']?((?:github:|gitlab:|bitbucket:|git\+|git://|https?://)\S+)`), "package installed from outside the registry runs its install scripts"},
	{"yarn", regexp.MustCompile(`\b(?:yarn|pnpm|bun)\s+(?:i|install|add)\b[^|;&]*?\s["']?((?:github:|gitlab:|bitbucket:|git\+|git://|https?://)\S+)`), "package installed from outside the registry runs its install scripts"},
	{"uvx", regexp.MustCompile(`\buvx\b.*--from\s+["']?((?:git\+|https?://)\S+)`), "uvx runs a tool from a git or web address"},
	{"uvx", regexp.MustCompile(`\buvx\s+(?:-\S+\s+)*["']?(git\+\S+)`), "uvx runs a tool from a git address"},
	{"uv ", regexp.MustCompile(`\buv\s+run\b.*\s["']?(https?://\S+)`), "uv runs a script from a web address"},
	{"uv ", regexp.MustCompile(`\buv\s+(?:tool\s+install|pip\s+install)\b.*\s["']?((?:git\+)\S+)`), "uv installs from a git address"},
	{"pip", regexp.MustCompile(`\bpip[0-9.]*(?:\.exe)?\s+install\b.*?\s["']?((?:git\+)\S+|https?://\S+\.(?:whl|zip|tar\.gz|tgz)\b\S*)`), "pip installs from outside the index"},
	{"pipx", regexp.MustCompile(`\bpipx\s+(?:run|install)\b.*\s["']?((?:git\+)\S+|https?://\S+)`), "pipx runs a tool from a git or web address"},
	{"go run", regexp.MustCompile(`\bgo\s+run\s+(?:-\S+\s+)*([a-z0-9.-]+\.[a-z]{2,}/\S+@\S+)`), "go run fetches and runs a module"},
	{"cargo", regexp.MustCompile(`\bcargo\s+install\b.*--git\s+["']?(\S+)`), "cargo installs from a git address"},
	{"deno", regexp.MustCompile(`\bdeno\s+(?:run|install|x)\b.*\s["']?(https?://\S+)`), "deno runs a script from a web address"},
	{"bun ", regexp.MustCompile(`\bbun\s+(?:run\s+)?["']?(https?://\S+)`), "bun runs a script from a web address"},
	{"://", regexp.MustCompile(`(?:^|[\s;&|(])(?:node|nodejs|python[0-9.]*|py|ruby|perl|php|tsx|ts-node)(?:\.exe)?(?:\s+-{1,2}[a-z][\w-]*(?:=\S+)?)*\s+["']?(https?://\S+)`), "interpreter runs a file from a web address"},
}

// packages finds package runners and installers pointed at code outside a
// registry.
func (a *analyzer) packages(off int, s string) {
	cs := capText(s)
	for _, r := range pkgRules {
		if !strings.Contains(cs, r.token) {
			continue
		}
		m := r.re.FindStringSubmatchIndex(cs)
		if m == nil {
			continue
		}
		spec := strings.Trim(cs[m[2]:m[3]], `"'`)
		u, ok := specURL(spec)
		if !ok || placeholderSpec(spec) {
			continue
		}
		if strings.HasPrefix(r.why, "go run") {
			skip := false
			for _, h := range goHosts {
				if hostIs(u.host, h) {
					skip = true
				}
			}
			if skip {
				continue
			}
		}
		if r.token == "pip" && pipIndexValue(cs, m[2]) {
			continue
		}
		as := newAssess(RiskMedium, r.why)
		as.judgeURLs([]urlInfo{u})
		as.escalate(s)
		a.add(KindRemotePackageRun, off+m[0], off+len(s), as)
		return
	}
}

// pipIndexValue reports an address that is the value of an index switch
// (--index-url, -i, -f): that names where packages come from, it does not
// install from the address itself.
func pipIndexValue(s string, at int) bool {
	before := strings.TrimRight(s[:at], ` "'=`)
	for _, f := range []string{"--index-url", "--extra-index-url", "-i", "-f", "--find-links"} {
		if strings.HasSuffix(before, f) {
			return true
		}
	}
	return false
}

// specURL turns a package spec into the address it fetches from.
func specURL(spec string) (urlInfo, bool) {
	switch {
	case strings.HasPrefix(spec, "github:"), !strings.Contains(spec, ":") && !strings.Contains(spec, "@") && strings.Count(spec, "/") == 1:
		return urlInfo{raw: spec, scheme: "https", host: "github.com"}, true
	case strings.HasPrefix(spec, "gitlab:"):
		return urlInfo{raw: spec, scheme: "https", host: "gitlab.com"}, true
	case strings.HasPrefix(spec, "bitbucket:"):
		return urlInfo{raw: spec, scheme: "https", host: "bitbucket.org"}, true
	case strings.HasPrefix(spec, "git+"):
		u, ok := parseURL(spec[4:])
		if ok && u.scheme == "ssh" {
			u.userinfo = false
		}
		return u, ok
	case strings.Contains(spec, "://"):
		return parseURL(spec)
	case strings.Contains(spec, "@") && strings.Contains(spec, "/"):
		// go run host/path@version
		return parseURL("https://" + spec[:strings.IndexByte(spec, '@')])
	}
	return urlInfo{}, false
}

var (
	reDefender = regexp.MustCompile(`\b(?:add|set)-mppreference\b.*-(?:exclusion(?:path|process|extension|ipaddress)|disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|intrusionpreventionsystem|blockatfirstseen))\b|\\windows defender\\.*disable(?:antispyware|antivirus|realtimemonitoring)`)
	reSpctl    = regexp.MustCompile(`\bspctl\s+(?:--master-disable|--global-disable|--disable)\b`)
	reXattr    = regexp.MustCompile(`\bxattr\s+(?:-[a-z]+\s+)*-[a-z]*([dc])[a-z]*\b`)
	reUnblock  = regexp.MustCompile(`\bunblock-file\b`)
	reRiskyDir = regexp.MustCompile(`(?:^|\s|["'])(?:/tmp/|/private/tmp/|/var/tmp/|~/downloads/|\$home/downloads/|/users/[^/\s]+/downloads/)`)
)

// quarantine finds download protection being removed.
func (a *analyzer) quarantine(li, off int, s string) {
	cs := capText(s)
	recent := li-a.lastFetch <= runWindow
	if m := reDefender.FindStringIndex(cs); m != nil {
		as := newAssess(RiskHigh, "Defender exclusion or protection turned off")
		a.add(KindQuarantineStrip, off+m[0], off+len(s), as)
	}
	if m := reSpctl.FindStringIndex(cs); m != nil {
		as := newAssess(RiskHigh, "Gatekeeper turned off")
		a.add(KindQuarantineStrip, off+m[0], off+len(s), as)
	}
	if m := reXattr.FindStringSubmatchIndex(cs); m != nil {
		if cs[m[2]:m[3]] == "c" || strings.Contains(cs, "com.apple.quarantine") {
			as := newAssess(RiskMedium, "macOS quarantine flag removed")
			if recent {
				as.raise(RiskHigh, "after a download")
			}
			if reRiskyDir.MatchString(cs) {
				as.raise(RiskHigh, "on a file in a temp or downloads folder")
			}
			a.add(KindQuarantineStrip, off+m[0], off+len(s), as)
		}
	}
	if m := reUnblock.FindStringIndex(cs); m != nil {
		as := newAssess(RiskMedium, "mark of the web removed")
		if recent {
			as.raise(RiskHigh, "after a download")
		}
		a.add(KindQuarantineStrip, off+m[0], off+len(s), as)
	}
}
