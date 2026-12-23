package cmdexec

import (
	"regexp"
	"strings"
)

// urlInfo is what the analyser knows about one address in a command.
type urlInfo struct {
	raw      string
	scheme   string // "http", "https", "ftp", "git", "ssh" or "" when written without one
	host     string // lower case, no port, no trailing dot
	path     string
	port     bool
	userinfo bool
	query    bool // a query string or a fragment
	ip       bool
	loopback bool
}

// reUNC finds Windows UNC and WebDAV paths (\\host\share, \\host@SSL\share).
var reUNC = regexp.MustCompile(`\\\\+([a-z0-9][a-z0-9._-]*)((?:@(?:ssl|\d+))*)\\`)

// findURLs returns the addresses with a scheme in s, at most max. It is a
// byte scan rather than a regular expression: it runs on every statement
// that names a fetch.
func findURLs(s string, max int) []urlInfo {
	var out []urlInfo
	for from := 0; len(out) < max; {
		k := strings.Index(s[from:], "://")
		if k < 0 {
			break
		}
		k += from
		from = k + 3
		b := k
		for b > 0 && isLetter(s[b-1]) && k-b < 5 {
			b--
		}
		switch s[b:k] {
		case "http", "https", "ftp":
		default:
			continue
		}
		e := k + 3
		for e < len(s) && !urlStop(s[e]) {
			e++
		}
		raw := strings.TrimRight(s[b:e], ".:!?")
		if u, ok := parseURL(raw); ok && !placeholderHost(u.host) {
			out = append(out, u)
		}
		from = e
	}
	return out
}

// urlStop reports a byte that ends an address in a command: blanks,
// quotes, shell operators, brackets of PowerShell expressions.
func urlStop(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\'', '"', '<', '>', '|', ';', '(', ')', '{', '}', '`', '\\', ',':
		return true
	}
	return false
}

// findUNC returns the host of the first UNC path in s and whether it is a
// WebDAV path (@SSL or @port), which Windows fetches over HTTP.
func findUNC(s string) (string, bool) {
	if !strings.Contains(s, `\\`) {
		return "", false
	}
	m := reUNC.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	return m[1], m[2] != ""
}

// parseURL reads raw, with or without a scheme. It does not use net/url:
// it must keep going on addresses net/url rejects, because a shell or a
// downloader accepts them.
func parseURL(raw string) (urlInfo, bool) {
	u := urlInfo{raw: raw}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		u.scheme = strings.ToLower(rest[:i])
		rest = rest[i+3:]
	}
	auth, tail := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		auth, tail = rest[:end], rest[end:]
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		u.userinfo = true
		auth = auth[at+1:]
	}
	host := auth
	if strings.HasPrefix(host, "[") {
		j := strings.IndexByte(host, ']')
		if j < 0 {
			return u, false
		}
		u.port = len(host) > j+1
		host = host[1:j]
		u.ip = true
	} else if c := strings.LastIndexByte(host, ':'); c >= 0 {
		u.port = c < len(host)-1
		host = host[:c]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || !validHost(host) {
		return u, false
	}
	path := tail
	if q := strings.IndexAny(path, "?#"); q >= 0 {
		u.query = true
		path = path[:q]
	}
	u.host, u.path = host, strings.ToLower(path)
	u.ip = u.ip || looksLikeIP(host)
	u.loopback = isLoopback(host)
	return u, true
}

func validHost(h string) bool {
	alnum := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case isAlnum(c):
			alnum = true
		case c == '.' || c == '-' || c == '_' || c == ':':
		default:
			return false
		}
	}
	return alnum
}

// looksLikeIP reports a host written as an address: dotted decimal, one
// big decimal or hex number (http://3232235777/), dotted hex or octal
// parts, or IPv6.
func looksLikeIP(h string) bool {
	if strings.Contains(h, ":") {
		return true
	}
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "0x") {
			if len(p) == 2 {
				return false
			}
			for i := 2; i < len(p); i++ {
				if !isDigit(p[i]) && (p[i] < 'a' || p[i] > 'f') {
					return false
				}
			}
			continue
		}
		for i := 0; i < len(p); i++ {
			if !isDigit(p[i]) {
				return false
			}
		}
	}
	return true
}

func isLoopback(h string) bool {
	return h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "::1" || h == "0.0.0.0" ||
		(strings.HasPrefix(h, "127.") && looksLikeIP(h))
}

// hostIs reports whether host is domain or a subdomain of it. The dot
// boundary keeps "evilbun.sh" from matching "bun.sh".
func hostIs(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// riskyHosts are free static hosts, tunnels and paste sites: anyone can put
// a script there in a minute, so a command that fetches and runs from them
// is not someone's product install. Never add a host that only some of its
// tenants abuse unless it is free and anonymous to publish on.
var riskyHosts = []string{
	"surge.sh", "pages.dev", "workers.dev", "netlify.app", "glitch.me",
	"ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev",
	"trycloudflare.com", "loca.lt", "serveo.net", "serveousercontent.com",
	"localhost.run", "lhr.life", "pinggy.link", "pinggy.online", "pinggy.net",
	"pastebin.com", "paste.ee", "transfer.sh", "0x0.st", "temp.sh",
	"termbin.com", "ix.io", "sprunge.us", "paste.rs", "hastebin.com",
	"rentry.co", "catbox.moe", "file.io", "filebin.net", "bashupload.com",
	"oshi.at", "tmpfiles.org", "raw.githack.com", "glot.io", "dpaste.org",
	"dpaste.com",
}

// RiskyHost reports whether host is a free static host, tunnel or paste
// site, and which listed domain it falls under. The match is exact or a
// subdomain at a dot boundary: "x.surge.sh" is risky, "notsurge.sh" and
// "surge.sh.example.com" are not.
func RiskyHost(host string) (bool, string) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if c := strings.LastIndexByte(h, ':'); c >= 0 && !strings.Contains(h[:c], ":") {
		h = h[:c]
	}
	for _, d := range riskyHosts {
		if hostIs(h, d) {
			return true, d
		}
	}
	return false, ""
}

// installer is one official install script.
type installer struct {
	host string
	// schemeless: the vendor's own instructions give the address without
	// a scheme (irm bun.sh/install.ps1, irm get.scoop.sh).
	schemeless bool
	paths      []string
	match      func(path string) bool
}

// installers are official install scripts whose documented one-liner is a
// pipe to a shell. The host is compared exactly and the path in full.
var installers = []installer{
	{host: "sh.rustup.rs", paths: []string{"", "/"}},
	{host: "raw.githubusercontent.com", match: githubInstaller},
	{host: "bun.sh", schemeless: true, paths: []string{"/install", "/install.ps1"}},
	{host: "bun.com", schemeless: true, paths: []string{"/install", "/install.ps1"}},
	{host: "deno.land", paths: []string{"/install.sh", "/install.ps1"}},
	{host: "astral.sh", match: uvInstaller},
	{host: "get.scoop.sh", schemeless: true, paths: []string{"", "/"}},
	{host: "community.chocolatey.org", paths: []string{"/install.ps1"}},
	{host: "ollama.com", paths: []string{"/install.sh"}},
	{host: "starship.rs", paths: []string{"/install.sh"}},
	{host: "claude.ai", paths: []string{"/install.sh", "/install.ps1"}},
	{host: "get.pnpm.io", paths: []string{"/install.sh", "/install.ps1"}},
}

// githubInstaller allows only named owner/repo paths on the shared raw
// GitHub host: Homebrew, oh-my-zsh, and nvm at a release tag.
func githubInstaller(p string) bool {
	switch p {
	case "/homebrew/install/head/install.sh", "/ohmyzsh/ohmyzsh/master/tools/install.sh":
		return true
	}
	const pre, suf = "/nvm-sh/nvm/", "/install.sh"
	if strings.HasPrefix(p, pre) && strings.HasSuffix(p, suf) && len(p) > len(pre)+len(suf) {
		return isVersion(strings.TrimPrefix(p[len(pre):len(p)-len(suf)], "v"))
	}
	return false
}

// uvInstaller allows astral.sh/uv/install.{sh,ps1}, also at a version.
func uvInstaller(p string) bool {
	if !strings.HasPrefix(p, "/uv/") {
		return false
	}
	rest := p[len("/uv/"):]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		if !isVersion(rest[:i]) {
			return false
		}
		rest = rest[i+1:]
	}
	return rest == "install.sh" || rest == "install.ps1"
}

func isVersion(s string) bool {
	if s == "" || !isDigit(s[0]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) && s[i] != '.' {
			return false
		}
	}
	return true
}

// KnownInstaller reports whether rawURL is an official install script
// fetched the documented way: https (or no scheme where the vendor's own
// line has none), the exact host, the exact path, and no user, port, query
// or fragment. "https://evilbun.sh/install", "https://bun.sh.example.com/
// install" and "https://bun.sh@example.com/install" are not installers.
func KnownInstaller(rawURL string) bool {
	u, ok := parseURL(strings.ToLower(strings.TrimSpace(rawURL)))
	if !ok || u.userinfo || u.port || u.query || u.ip {
		return false
	}
	for _, k := range installers {
		if u.host != k.host {
			continue
		}
		if u.scheme != "https" && !(u.scheme == "" && k.schemeless) {
			return false
		}
		if k.match != nil {
			return k.match(u.path)
		}
		for _, p := range k.paths {
			if u.path == p {
				return true
			}
		}
		return false
	}
	return false
}

// goHosts are the module hosts of the Go project; go run of a tool there is
// not code from a stranger.
var goHosts = []string{"golang.org", "go.dev", "google.golang.org", "go.googlesource.com"}

// placeholderNames are what a text writes where an address or a repository
// would stand: "https://host/script", "github:user/repo".
var placeholderNames = map[string]bool{
	"": true, "url": true, "uri": true, "host": true, "hostname": true, "domain": true, "address": true,
	"user": true, "username": true, "owner": true, "org": true, "organization": true, "account": true,
	"repo": true, "repository": true, "name": true, "project": true, "package": true, "pkg": true,
	"script": true, "your-host": true, "your-server": true, "your-domain": true, "some-host": true,
	"your-url": true, "some-url": true, "the-url": true, "adres": true, "kullanici": true, "depo": true,
}

// placeholderName reports a name that stands for one to be filled in:
// nothing but dots, a word in brackets, or a word such as "user". Such a
// "command" names a technique and fetches nothing.
func placeholderName(w string) bool {
	w = strings.Trim(w, ".,;:!?\"')\u2026")
	return placeholderNames[w] || strings.HasPrefix(w, "<") || strings.HasPrefix(w, "{") || strings.HasPrefix(w, "[")
}

// placeholderHost is placeholderName for the host of an address.
func placeholderHost(h string) bool { return placeholderName(h) }

// placeholderSpec reports a package address with no real target:
// "github:...", "github:<owner>/<repo>", "github:user/repo",
// "git+https://...". One real part makes it a target.
func placeholderSpec(spec string) bool {
	for _, p := range []string{"github:", "gitlab:", "bitbucket:", "git+", "git://", "ssh://", "https://", "http://"} {
		spec = strings.TrimPrefix(spec, p)
	}
	if i := strings.IndexAny(spec, "#?"); i >= 0 {
		spec = spec[:i]
	}
	for _, part := range strings.Split(spec, "/") {
		if !placeholderName(part) {
			return false
		}
	}
	return true
}
