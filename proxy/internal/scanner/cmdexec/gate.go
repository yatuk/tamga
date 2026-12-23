package cmdexec

import "strings"

// Gate categories. A line or statement is only handed to the rules of the
// categories whose tokens it contains, so ordinary prose and code cost one
// byte scan and no regular expression.
const (
	cFetch uint32 = 1 << iota
	cDecode
	cPS
	cIEX
	cLolbin
	cRev
	cPkg
	cQuar
	cPersist
	cInterp
	cJS
	cLure
)

type gateToken struct {
	s string
	c uint32
}

// gateTokens are substrings of the normalised (lower-case) text. A token
// may match inside a longer word: a false pass costs a few regular
// expressions, a missing token costs a detection.
var gateTokens = []gateToken{
	{"http", cFetch}, {"ftp://", cFetch}, {"curl", cFetch}, {"wget", cFetch},
	{"irm", cFetch}, {"iwr", cFetch}, {"invoke-webrequest", cFetch},
	{"invoke-restmethod", cFetch}, {"download", cFetch}, {"openread", cFetch},
	{"getstringasync", cFetch}, {"getbytearrayasync", cFetch}, {"xmlhttp", cFetch},
	{"winhttp", cFetch}, {"bitstransfer", cFetch}, {"resolve-dnsname", cFetch},
	{"nslookup", cFetch}, {"get-clipboard", cFetch}, {"pbpaste", cFetch},
	{"fetch", cFetch}, {"nscurl", cFetch}, {"aria2c", cFetch},
	{"nc ", cFetch | cRev}, {"ncat", cFetch | cRev}, {"netcat", cRev},
	{"/dev/tcp", cRev}, {"/dev/udp", cRev}, {"socat", cRev}, {"mkfifo", cRev},
	{"socket", cRev}, {"telnet", cRev}, {"fsockopen", cRev}, {"tcpclient", cRev},
	{"base64", cDecode}, {"b64", cDecode}, {"xxd", cDecode}, {"openssl", cDecode | cRev},
	{"uudecode", cDecode}, {`\x`, cDecode}, {"| rev", cDecode}, {"|rev", cDecode},
	{"n-za-m", cDecode}, {"frombase64", cDecode}, {"atob", cDecode | cJS},
	{"buffer.from", cJS},
	{"powershell", cPS}, {"pwsh", cPS},
	{"iex", cIEX}, {"invoke-expression", cIEX}, {"scriptblock", cIEX},
	{"invokescript", cIEX}, {"alias", cIEX}, {"sal ", cIEX}, {"gcm", cIEX},
	{"get-command", cIEX},
	{"certutil", cLolbin}, {"bitsadmin", cLolbin | cFetch}, {"mshta", cLolbin},
	{"regsvr32", cLolbin}, {"rundll32", cLolbin}, {"msiexec", cLolbin},
	{"mpcmdrun", cLolbin}, {"desktopimgdownldr", cLolbin}, {"certreq", cLolbin},
	{"hh ", cLolbin}, {"hh.exe", cLolbin}, {"wscript", cLolbin}, {"cscript", cLolbin},
	{"@ssl", cLolbin}, {"davwwwroot", cLolbin}, {"finger", cLolbin},
	{"cmstp", cLolbin}, {"pcalua", cLolbin}, {"conhost", cLolbin},
	{"npx", cPkg}, {"bunx", cPkg}, {"pnpx", cPkg}, {"dlx", cPkg}, {"npm", cPkg},
	{"pnpm", cPkg}, {"yarn", cPkg}, {"bun ", cPkg}, {"pip", cPkg}, {"uvx", cPkg},
	{"uv ", cPkg}, {"go run", cPkg}, {"cargo", cPkg}, {"deno", cPkg | cInterp},
	{"xattr", cQuar}, {"spctl", cQuar}, {"mppreference", cQuar},
	{"unblock-file", cQuar}, {"defender", cQuar},
	{"crontab", cPersist}, {"/cron", cPersist}, {"launchagents", cPersist},
	{"launchdaemons", cPersist}, {"systemd/", cPersist}, {"bashrc", cPersist},
	{"zshrc", cPersist}, {"profile", cPersist}, {"rc.local", cPersist},
	{"init.d", cPersist}, {"schtasks", cPersist}, {"scheduledtask", cPersist},
	{"currentversion", cPersist}, {"startup", cPersist}, {"eventconsumer", cPersist},
	{"python", cInterp}, {"py -c", cInterp}, {"node", cInterp}, {"perl", cInterp},
	{"ruby", cInterp}, {"php", cInterp}, {"bun -e", cInterp},
	{"runinthiscontext", cJS}, {"runinnewcontext", cJS}, {"compilefunction", cJS},
	{"+r", cLure}, {"+ r", cLure}, {"\u229e", cLure}, {"run dialog", cLure},
	{"run box", cLure}, {"win+x", cLure}, {"win + x", cLure}, {"ctrl+v", cLure},
	{"ctrl + v", cLure}, {"cmd+v", cLure}, {"cmd + v", cLure}, {"\u2318", cLure},
	{"robot", cLure}, {"captcha", cLure}, {"ray id", cLure}, {"\u2705", cLure},
	{"file explorer", cLure}, {"verify you are", cLure}, {"verification", cLure},
}

var (
	gateIndex [256][]uint8
	gatePair  [256][256]bool
)

func init() {
	for i, t := range gateTokens {
		gateIndex[t.s[0]] = append(gateIndex[t.s[0]], uint8(i))
		gatePair[t.s[0]][t.s[1]] = true
	}
}

// gateMask returns the categories whose tokens occur in s.
func gateMask(s string) uint32 {
	var m uint32
	for i := 0; i+1 < len(s); i++ {
		if !gatePair[s[i]][s[i+1]] {
			continue
		}
		for _, k := range gateIndex[s[i]] {
			t := gateTokens[k]
			if m&t.c == t.c {
				continue
			}
			if strings.HasPrefix(s[i:], t.s) {
				m |= t.c
			}
		}
	}
	return m
}
