package cmdexec

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// analyzer holds one pass over one text (the caller's, or a decoded
// payload at a greater depth).
type analyzer struct {
	src   string
	base  int // offset of src in the caller's text
	n     string
	pos   offsetMap
	marks marks
	depth int
	hits  []Hit

	starts []int32 // line starts in n
	masks  []uint32

	downloads []download
	vars      []fetchVar
	aliases   []string
	lastFetch int // line of the last fetch with an address, -1 when none
	strVars   []strVar
	split     *splitPipe
}

// strVar is a variable set to a string, for reading "$u" later.
type strVar struct {
	name, value string
	line        int
}

// splitPipe is a fetch whose output a later code span or line pipes on
// ("`curl URL`" ... "`| sh`", a table row holding the halves).
type splitPipe struct {
	from int
	line int
	fi   fetchInfo
	ctx  string
	bar  bool // the "|" has been seen
}

// download is a file a fetch wrote, waiting to be seen started.
type download struct {
	path      string // normPath form
	base      string
	line      int
	from      int // n offset of the fetch
	urls      []urlInfo
	ctx       string
	archive   bool
	extracted bool
}

// fetchVar is a variable that holds fetched text.
type fetchVar struct {
	name string
	line int
	from int
	urls []urlInfo
	ctx  string
}

func analyze(src string, base, depth int) []Hit {
	n, pos, mk := normalize(src)
	if len(n) == 0 {
		return nil
	}
	a := &analyzer{src: src, base: base, n: n, pos: pos, marks: mk, depth: depth, lastFetch: -1 - runWindow}
	a.run()
	return a.hits
}

func (a *analyzer) run() {
	n := a.n
	var any uint32
	for i := 0; ; {
		end := len(n)
		if j := strings.IndexByte(n[i:], '\n'); j >= 0 {
			end = i + j
		}
		m := gateMask(n[i:end])
		a.starts = append(a.starts, int32(i))
		a.masks = append(a.masks, m)
		any |= m
		if end == len(n) {
			break
		}
		i = end + 1
	}
	if any == 0 {
		return
	}
	for li := range a.starts {
		from, to := a.lineSpan(li)
		a.line(li, from, n[from:to], a.masks[li])
	}
}

func (a *analyzer) lineSpan(li int) (int, int) {
	from := int(a.starts[li])
	to := len(a.n)
	if li+1 < len(a.starts) {
		to = int(a.starts[li+1]) - 1
	}
	return from, to
}

func (a *analyzer) line(li, off int, line string, mask uint32) {
	a.expire(li)
	assign := hasAssignment(line)
	expand := len(a.strVars) > 0 && strings.ContainsAny(line, "$@%")
	if mask == 0 && !a.pending() && !assign && !expand && a.split == nil {
		return
	}
	if mask&cLure != 0 {
		a.clickfix(li)
	}
	if mask != 0 {
		a.lineRules(li, off, line, mask)
	}
	long := len(line) > 512
	forEachStmt(line, func(st, en int) {
		s := line[st:en]
		if a.split != nil {
			a.continueSplit(li, off+st, s)
		}
		if expand {
			a.expandVars(off+st, s)
		}
		if a.pending() {
			a.checkRuns(li, off+st, s)
		}
		sm := mask
		if long && sm != 0 {
			sm = gateMask(s)
		}
		if sm != 0 {
			a.stmtRules(li, off+st, s, sm)
		}
		if assign {
			a.recordStrVars(li, s)
			expand = len(a.strVars) > 0 && strings.ContainsAny(line, "$@%")
		}
	})
}

// lineRules are the rules that read across statement separators: quoted
// one-liners hold ";" and "|" of their own.
func (a *analyzer) lineRules(li, off int, line string, mask uint32) {
	if mask&cIEX != 0 {
		a.aliasDefs(line)
	}
	if mask&cPS != 0 {
		a.encoded(off, line)
	}
	if mask&(cFetch|cDecode) != 0 {
		a.substitutions(li, off, line)
	}
	if mask&cDecode != 0 {
		a.psFromBase64(off, line)
	}
	if mask&cRev != 0 {
		a.reverse(off, line)
	}
	if mask&cInterp != 0 {
		a.interpreters(off, line)
	}
	if mask&(cJS|cDecode) != 0 {
		a.jsDecode(off, line)
	}
	if mask&cPersist != 0 {
		a.persistence(li, off, line)
	}
	if mask&(cPS|cLolbin|cFetch) != 0 && strings.IndexByte(line, '#') >= 0 {
		a.lureTrailer(off, line)
	}
}

func (a *analyzer) stmtRules(li, off int, s string, sm uint32) {
	if sm&(cFetch|cDecode|cIEX|cLolbin) != 0 && strings.IndexByte(s, '|') >= 0 {
		a.pipes(li, off, s)
	}
	if sm&cIEX != 0 || len(a.aliases) > 0 {
		a.iexFetch(li, off, s)
	}
	if sm&(cFetch|cLolbin) != 0 {
		a.recordDownloads(li, off, s)
		a.recordPSVar(li, off, s)
	}
	if sm&cLolbin != 0 {
		a.lolbins(li, off, s)
	}
	if sm&cPkg != 0 || sm&cInterp != 0 && strings.Contains(s, "://") {
		a.packages(off, s)
	}
	if sm&cFetch != 0 {
		a.startSplit(li, off, s)
	}
	if sm&cQuar != 0 {
		a.quarantine(li, off, s)
	}
}

func (a *analyzer) pending() bool { return len(a.downloads) > 0 || len(a.vars) > 0 }

// expire forgets downloads and variables older than runWindow lines.
func (a *analyzer) expire(li int) {
	k := 0
	for _, d := range a.downloads {
		if li-d.line <= runWindow {
			a.downloads[k] = d
			k++
		}
	}
	a.downloads = a.downloads[:k]
	k = 0
	for _, v := range a.vars {
		if li-v.line <= runWindow {
			a.vars[k] = v
			k++
		}
	}
	a.vars = a.vars[:k]
	k = 0
	for _, v := range a.strVars {
		if li-v.line <= 4*runWindow {
			a.strVars[k] = v
			k++
		}
	}
	a.strVars = a.strVars[:k]
	if a.split != nil && li-a.split.line > 2 {
		a.split = nil
	}
}

// forEachStmt calls f with the bounds of every statement of a line: the
// text between ";", "&&", "||", a lone "&" between spaces (cmd), and
// backticks (markdown code spans; a backtick between letters was already
// dropped by normalize as a PowerShell escape).
func forEachStmt(line string, f func(st, en int)) {
	st := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		cut := 0
		switch c {
		case ';', '`':
			cut = 1
		case '&':
			if byteAt(line, i+1) == '&' {
				cut = 2
			} else if byteAt(line, i-1) == ' ' && (byteAt(line, i+1) == ' ' || i+1 == len(line)) {
				cut = 1
			}
		case '|':
			if byteAt(line, i+1) == '|' {
				cut = 2
			}
		}
		if cut == 0 {
			continue
		}
		if i > st {
			f(st, i)
		}
		st = i + cut
		i += cut - 1
	}
	if st < len(line) {
		f(st, len(line))
	}
}

// srcSpan maps n[from:to] to offsets in the caller's text.
func (a *analyzer) srcSpan(from, to int) (int, int) {
	if to > len(a.n) {
		to = len(a.n)
	}
	if from >= to {
		from = to - 1
	}
	if from < 0 {
		from = 0
	}
	s := a.pos.at(from)
	l := a.pos.at(to - 1)
	_, w := utf8.DecodeRuneInString(a.src[l:])
	return a.base + s, a.base + l + w
}

// srcText returns the text as written behind n[from:to].
func (a *analyzer) srcText(from, to int) string {
	s, e := a.srcSpan(from, to)
	return a.src[s-a.base : e-a.base]
}

// origByte returns the byte as written behind n[i], for the few flags
// whose case matters (curl -o and -O, wget -O and -o).
func (a *analyzer) origByte(i int) byte {
	if i < 0 || i >= len(a.n) {
		return 0
	}
	return a.src[a.pos.at(i)]
}

// add records a hit over n[from:to].
func (a *analyzer) add(kind string, from, to int, as *assess) {
	if from < 0 {
		from = 0
	}
	if to > len(a.n) {
		to = len(a.n)
	}
	for from < to && isSpace(a.n[from]) {
		from++
	}
	for to > from && isSpace(a.n[to-1]) {
		to--
	}
	if from >= to {
		return
	}
	if anyMark(a.marks.glyph, from, to) {
		as.risk = RiskHigh
		as.why("look-alike letters from another script in the command")
	}
	if anyMark(a.marks.obf, from, to) {
		as.risk = RiskHigh
		as.why("command obfuscated (carets, backticks, split or joined strings, hidden characters)")
	}
	s, e := a.srcSpan(from, to)
	a.addHit(Hit{Start: s, End: e, Kind: kind, Host: as.host, Risk: as.risk, Reasons: as.reasons})
}

// addHit merges a hit into an overlapping one of the same kind, so two
// rules that see the same command give one hit.
func (a *analyzer) addHit(h Hit) {
	for i := range a.hits {
		o := &a.hits[i]
		if o.Kind != h.Kind || h.Start >= o.End || o.Start >= h.End {
			continue
		}
		if h.Start < o.Start {
			o.Start = h.Start
		}
		if h.End > o.End {
			o.End = h.End
		}
		if h.Risk > o.Risk {
			o.Risk = h.Risk
			o.Host = h.Host
		} else if o.Host == "" {
			o.Host = h.Host
		}
		for _, r := range h.Reasons {
			o.Reasons = addReason(o.Reasons, r)
		}
		return
	}
	if len(a.hits) < maxHits {
		a.hits = append(a.hits, h)
		return
	}
	// Full: a riskier hit takes the place of a lower-risk one, so a text
	// cannot bury a dangerous command under many harmless installer lines.
	low := 0
	for i := range a.hits {
		if a.hits[i].Risk < a.hits[low].Risk {
			low = i
		}
	}
	if a.hits[low].Risk < h.Risk {
		a.hits[low] = h
	}
}

func addReason(list []string, r string) []string {
	if len(list) >= maxReasons {
		return list
	}
	for _, x := range list {
		if x == r {
			return list
		}
	}
	return append(list, r)
}

// assess builds the risk of one hit.
type assess struct {
	risk    Risk
	host    string
	pinned  bool // host was set by the reason that raised the risk
	reasons []string
}

func newAssess(r Risk, why string) *assess {
	as := &assess{risk: r}
	as.why(why)
	return as
}

func (as *assess) why(s string) { as.reasons = addReason(as.reasons, s) }

func (as *assess) raise(r Risk, s string) {
	if r > as.risk {
		as.risk = r
	}
	as.why(s)
}

// judgeURLs raises the risk for the addresses code is fetched from.
func (as *assess) judgeURLs(urls []urlInfo) {
	for _, u := range urls {
		if as.host == "" {
			as.host = u.host
		}
		if u.loopback {
			as.why("loopback host")
			continue
		}
		bad := false
		if u.scheme == "http" {
			as.raise(RiskHigh, "plain http")
			bad = true
		}
		if u.scheme == "ftp" {
			as.raise(RiskHigh, "ftp")
			bad = true
		}
		if u.ip {
			as.raise(RiskHigh, "raw IP address")
			bad = true
		}
		if u.userinfo && u.scheme != "ssh" && u.scheme != "git+ssh" {
			as.raise(RiskHigh, "user@host address")
			bad = true
		}
		if ok, d := RiskyHost(u.host); ok {
			as.raise(RiskHigh, "free, tunnel or paste host "+d)
			bad = true
		}
		if u.host == "gist.githubusercontent.com" {
			as.why("raw gist")
		}
		if bad && !as.pinned {
			as.host, as.pinned = u.host, true
		}
	}
}

var (
	reHiddenWin = regexp.MustCompile(`(?:^|\s)[-/]w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?\s+["']?(?:h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?|1|2)\b`)
	reNoProfile = regexp.MustCompile(`(?:^|\s)[-/]nop(?:r(?:o(?:f(?:i(?:l(?:e)?)?)?)?)?)?\b`)
	reBypass    = regexp.MustCompile(`(?:^|\s)[-/](?:ep|ex|exe|exec|execution\w*)\s+["']?bypass\b`)
	reHideOther = regexp.MustCompile(`\bstart\s+(?:""\s+)?/min\b|\bconhost(?:\.exe)?\s+--headless\b|\b(?:nohup|setsid|disown)\b|\bhistory\s+-c\b|\bclear-history\b|\bunset\s+histfile\b`)
	reInsecure  = regexp.MustCompile(`\bcurl(?:\.exe)?\b[^|;&\n]*\s(?:-[a-z]*k[a-z]*|--insecure)(?:\s|$)|--no-check-certificate|servercertificatevalidationcallback`)
)

// escalate raises the risk for ways of hiding or forcing a command, read
// in ctx (the command's statement or statements). It reports whether it
// raised anything.
func (as *assess) escalate(ctx string) bool {
	if len(ctx) > maxStmt {
		ctx = ctx[:maxStmt]
	}
	raised := false
	if strings.Contains(ctx, "powershell") || strings.Contains(ctx, "pwsh") {
		if (strings.Contains(ctx, "-w") || strings.Contains(ctx, "/w")) && reHiddenWin.MatchString(ctx) {
			as.raise(RiskHigh, "hidden PowerShell window")
			raised = true
		}
		if strings.Contains(ctx, "nop") && strings.Contains(ctx, "bypass") &&
			reNoProfile.MatchString(ctx) && reBypass.MatchString(ctx) {
			as.raise(RiskHigh, "PowerShell with -NoProfile and -ExecutionPolicy Bypass")
			raised = true
		}
	}
	if containsAny(ctx, "start", "conhost", "nohup", "setsid", "disown", "history", "histfile") && reHideOther.MatchString(ctx) {
		as.raise(RiskHigh, "hidden, detached or history wiped")
		raised = true
	}
	if (strings.Contains(ctx, "k") && strings.Contains(ctx, "curl") || containsAny(ctx, "no-check-certificate", "servercertificate")) &&
		reInsecure.MatchString(ctx) {
		as.raise(RiskHigh, "TLS checks turned off")
		raised = true
	}
	return raised
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// known lowers a hit to RiskNone when its one address is an official
// installer and nothing else was found against it.
func (as *assess) known(urls []urlInfo, clean bool) {
	if !clean || as.risk != RiskMedium || len(urls) != 1 || !KnownInstaller(urls[0].raw) {
		return
	}
	as.risk = RiskNone
	as.reasons = []string{"known installer " + urls[0].host}
}

// tok is one word of a statement.
type tok struct {
	s     string // without surrounding quotes
	start int    // offset in the statement of s
}

// tokenize splits s into words at blanks, parentheses, braces, commas and
// backticks; "|" is a word of its own. Quotes around a word are dropped.
func tokenize(s string, max int) []tok {
	var out []tok
	i := 0
	for i < len(s) && len(out) < max {
		for i < len(s) && isSep(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '|' {
			out = append(out, tok{s: "|", start: i})
			i++
			continue
		}
		j := i
		for j < len(s) && !isSep(s[j]) && s[j] != '|' {
			j++
		}
		w, st := s[i:j], i
		for len(w) > 0 && (w[0] == '"' || w[0] == '\'') {
			w, st = w[1:], st+1
		}
		for len(w) > 0 && (w[len(w)-1] == '"' || w[len(w)-1] == '\'') {
			w = w[:len(w)-1]
		}
		if strings.HasPrefix(w, "$") && len(w) == 1 {
			// "$(" splits into "$" and the command after it.
			i = j
			continue
		}
		out = append(out, tok{s: w, start: st})
		i = j
	}
	return out
}

func isSep(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '(', ')', '{', '}', ',', '`':
		return true
	}
	return false
}

// cmdName is the command a word names: no directory, no ".exe", no call
// operator.
func cmdName(w string) string {
	w = strings.TrimLeft(w, "&@")
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	return strings.TrimSuffix(w, ".exe")
}

// isFlag reports a command-line switch: -x, --x, /x (short, no further
// slash, so /tmp/x is a path).
func isFlag(w string) bool {
	if len(w) > 1 && w[0] == '-' {
		return true
	}
	if len(w) > 1 && w[0] == '/' && len(w) <= 14 && !strings.ContainsAny(w[1:], `/\.`) {
		return true
	}
	return false
}

func isRedirect(w string) bool {
	return strings.HasPrefix(w, ">") || strings.HasPrefix(w, "<") ||
		(len(w) > 1 && isDigit(w[0]) && (w[1] == '>' || w[1] == '<'))
}

// window returns line[i-before:i+after], clipped, and its start.
func window(line string, i, before, after int) (string, int) {
	s, e := i-before, i+after
	if s < 0 {
		s = 0
	}
	if e > len(line) {
		e = len(line)
	}
	return line[s:e], s
}

// indexWord finds w in s at a command-word boundary, from position from.
func indexWord(s, w string, from int) int {
	for from <= len(s)-len(w) {
		i := strings.Index(s[from:], w)
		if i < 0 {
			return -1
		}
		i += from
		before := byteAt(s, i-1)
		after := byteAt(s, i+len(w))
		if !isWord(before) && before != '-' && before != '$' && before != '.' &&
			!isWord(after) && after != '-' {
			return i
		}
		from = i + 1
	}
	return -1
}
