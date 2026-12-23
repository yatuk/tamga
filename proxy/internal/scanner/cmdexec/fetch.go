package cmdexec

import "strings"

// Fetch commands: their names, how their arguments are read, and what a
// statement fetches.

const (
	fetchNet = iota + 1
	fetchClipboard
)

// fetchWords are commands that bring text in from outside. A network
// fetch counts only with an address (or a variable that holds one) among
// its arguments, so prose that names curl is not a command.
var fetchWords = map[string]int{
	"curl": fetchNet, "wget": fetchNet, "irm": fetchNet, "iwr": fetchNet,
	"invoke-restmethod": fetchNet, "invoke-webrequest": fetchNet,
	"fetch": fetchNet, "nscurl": fetchNet, "aria2c": fetchNet,
	"nc": fetchNet, "ncat": fetchNet, "resolve-dnsname": fetchNet,
	"nslookup": fetchNet, "start-bitstransfer": fetchNet,
	"get-clipboard": fetchClipboard, "pbpaste": fetchClipboard,
}

// psFetchMethods are .NET and COM ways PowerShell fetches.
var psFetchMethods = []string{
	".downloadstring", ".downloaddata", ".downloadfile", ".openread",
	"getstringasync", "getbytearrayasync", "msxml2.xmlhttp", "msxml2.serverxmlhttp",
	"winhttp.winhttprequest",
}

// valueFlags are switches of fetch commands that take the next word as a
// value, so the value is not taken for the address.
var valueFlags = map[string]bool{
	"-o": true, "--output": true, "-h": true, "--header": true, "-d": true,
	"--data": true, "-x": true, "--request": true, "-u": true, "--user": true,
	"-a": true, "--user-agent": true, "-e": true, "-b": true, "-c": true,
	"-t": true, "-f": true, "-m": true, "--max-time": true, "-w": true,
	"--proto": true, "--retry": true, "--connect-timeout": true, "-p": true,
	"-outfile": true, "-method": true, "-headers": true, "-body": true,
	"-erroraction": true, "-ea": true, "-timeoutsec": true, "-useragent": true,
	"-contenttype": true, "-proxy": true, "-credential": true, "-type": true,
	"-destination": true, "-q": true, "--type": true, "-server": true,
}

type fetchInfo struct {
	at        int // offset in the text given of the fetch
	urls      []urlInfo
	varArg    bool
	varName   string // the variable the address is in, when varArg
	clipboard bool
}

// fetchHints are substrings one of which every fetch fetchIn finds has;
// the cheap test before s is split into words.
var fetchHints = []string{
	"curl", "wget", "irm", "iwr", "invoke-", "fetch ", "aria2c", "nc ", "ncat",
	"resolve-dnsname", "nslookup", "get-clipboard", "pbpaste", "bitstransfer",
	"bitsadmin", "certutil", "download", "openread", "async", "xmlhttp", "winhttp",
	"writeallbytes",
}

func mayFetch(s string) bool { return containsAny(s, fetchHints...) }

// fetchIn finds a fetch in s.
func fetchIn(s string) (fetchInfo, bool) {
	if !mayFetch(s) {
		return fetchInfo{}, false
	}
	toks := tokenize(s, 64)
	for i, t := range toks {
		kind := fetchWords[cmdName(t.s)]
		if kind == 0 || strings.HasPrefix(t.s, "$") {
			continue
		}
		fi := fetchInfo{at: t.start}
		if kind == fetchClipboard {
			fi.clipboard = true
			return fi, true
		}
		fi.urls = findURLs(s[t.start:], 4)
		if len(fi.urls) == 0 {
			fi.urls, fi.varArg = schemeless(toks[i+1:])
			if fi.varArg {
				fi.varName = argName(toks[i+1:])
			}
		}
		if len(fi.urls) > 0 || fi.varArg {
			return fi, true
		}
	}
	for _, m := range psFetchMethods {
		i := strings.Index(s, m)
		if i < 0 {
			continue
		}
		fi := fetchInfo{at: i}
		if j := strings.LastIndex(s[:i], "new-object"); j >= 0 {
			fi.at = j
			if k := strings.LastIndexByte(s[:j], '('); k >= 0 && j-k < 4 {
				fi.at = k
			}
		}
		fi.urls = findURLs(s[i:], 4)
		if len(fi.urls) == 0 {
			// DownloadString('host.example/a'): an address without a scheme.
			if p := strings.IndexByte(s[i:], '('); p >= 0 && p < 24 {
				arg := strings.TrimLeft(s[i+p+1:], ` "'\`)
				if e := strings.IndexAny(arg, ` "')\,`); e >= 0 {
					arg = arg[:e]
				}
				if hostLike(arg) {
					if u, ok := parseURL(arg); ok {
						fi.urls = []urlInfo{u}
					}
				}
			}
		}
		fi.varArg = len(fi.urls) == 0 && strings.Contains(s[i:], "$")
		if len(fi.urls) > 0 || fi.varArg {
			return fi, true
		}
	}
	return fetchInfo{}, false
}

// schemeless reads the first argument of a fetch that is not a switch or a
// switch's value: an address written without a scheme (irm get.scoop.sh)
// or a variable ($u, ${U}, %U%).
func schemeless(args []tok) ([]urlInfo, bool) {
	for j := 0; j < len(args); j++ {
		w := args[j].s
		if w == "|" || isRedirect(w) {
			return nil, false
		}
		if strings.HasPrefix(w, "-") {
			if valueFlags[w] {
				j++
			}
			continue
		}
		if strings.HasPrefix(w, "$") || strings.HasPrefix(w, "@") || (len(w) > 2 && w[0] == '%' && w[len(w)-1] == '%') {
			return nil, true
		}
		if hostLike(w) {
			if u, ok := parseURL(w); ok {
				return []urlInfo{u}, false
			}
		}
		return nil, false
	}
	return nil, false
}

// argName is the name of the variable schemeless found: "url" for $url,
// ${url}, "$url/x" and %url%.
func argName(args []tok) string {
	for _, t := range args {
		if w := strings.TrimLeft(t.s, "$@%{"); w != t.s {
			e := 0
			for e < len(w) && isWord(w[e]) {
				e++
			}
			return w[:e]
		}
	}
	return ""
}

// unsetPlaceholder reports a fetch of "$URL" where nothing in the text sets
// it: the name says that an address goes here, and none is given. A variable
// of any other name is taken for one the shell has.
func (a *analyzer) unsetPlaceholder(fi fetchInfo) bool {
	if !fi.varArg || fi.clipboard || fi.varName != "url" && fi.varName != "uri" {
		return false
	}
	for _, set := range []string{"=", " =", ":", "\":", " in "} {
		if strings.Contains(a.n, fi.varName+set) {
			return false
		}
	}
	return !strings.Contains(a.n, "read "+fi.varName) && !strings.Contains(a.n, "read -r "+fi.varName)
}

// hostLike reports a word that reads as host[:port][/path]: labels of
// letters, digits and dashes, a last label of letters, or an IP address.
func hostLike(w string) bool {
	h := w
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if c := strings.LastIndexByte(h, ':'); c >= 0 {
		h = h[:c]
	}
	if looksLikeIP(h) && strings.Count(h, ".") == 3 {
		return true
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !isAlnum(l[i]) && l[i] != '-' {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	for i := 0; i < len(tld); i++ {
		if !isLetter(tld[i]) {
			return false
		}
	}
	return len(tld) >= 2
}
