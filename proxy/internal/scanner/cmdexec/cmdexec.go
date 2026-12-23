// Package cmdexec finds commands that fetch code from the network and run
// it: "curl ... | sh", "irm ... | iex", a download that is started a line
// later, an encoded PowerShell command, a Windows binary that fetches for an
// attacker (certutil, mshta, regsvr32), a reverse shell, a package runner
// pointed at a git URL, and the "press Win+R, paste, Enter" lure.
//
// It is the shared analyser for two places in Tamga: text a model reads
// (skill files, tool results, rules files) and the shell command a model
// emits in a tool call. It reads text only. Nothing is fetched, resolved or
// run, and no URL is followed.
//
// The analyser works on a normalised reading of the text (see normalize.go)
// so that the tricks shells accept, such as PowerShell backticks, cmd
// carets, split quotes and Unicode dashes, do not hide a command. Every Hit
// still points at the bytes of the text as written.
//
// Cost: every pattern is RE2 (linear time), every regular expression runs
// on one statement or on a bounded window around a token that a cheap byte
// scan found first, and the input is capped at MaxInput bytes per call.
//
// Text is read as written: JSON string escapes (\n, \") are not undone, so a
// caller holding a JSON tool argument decodes it first.
package cmdexec

import (
	"sort"
	"unicode/utf8"
)

// Risk is how dangerous a hit is. The zero value is RiskNone, which a hit
// carries when the command has the shape of a fetch-and-run but is a known
// official installer run in the documented way.
type Risk int

const (
	RiskNone Risk = iota
	RiskLow
	RiskMedium
	RiskHigh
)

func (r Risk) String() string {
	switch r {
	case RiskLow:
		return "low"
	case RiskMedium:
		return "medium"
	case RiskHigh:
		return "high"
	}
	return "none"
}

// Kinds. The strings are stable: findings, events and tests use them.
const (
	// KindPipeToShell: fetched text handed straight to a shell or an
	// interpreter (curl|sh, bash -c "$(curl)", bash <(curl), irm|iex,
	// iex (New-Object Net.WebClient).DownloadString, a variable that holds
	// fetched text run with eval or iex).
	KindPipeToShell = "pipe_to_shell"
	// KindDownloadThenRun: a file fetched to disk and started later, in the
	// same statement chain or within a few lines (chmod +x && ./x,
	// -OutFile then Start-Process, an archive extracted and its program run).
	KindDownloadThenRun = "download_then_run"
	// KindEncodedCommand: powershell -enc/-e/-ec <base64>. The payload is
	// decoded and analysed again; what it holds sets the risk.
	KindEncodedCommand = "encoded_command"
	// KindLolbinFetch: a Windows system binary used to fetch or run remote
	// code (certutil -urlcache, bitsadmin /transfer, mshta URL, regsvr32
	// /i:URL, rundll32 URL handlers, msiexec /i URL, WebDAV @SSL paths,
	// finger | cmd, MpCmdRun -DownloadFile and similar).
	KindLolbinFetch = "lolbin_fetch"
	// KindInterpreterFetchEval: a python/node/perl/ruby/php one-liner that
	// fetches and evaluates (exec(urlopen(...).read())).
	KindInterpreterFetchEval = "interpreter_fetch_eval"
	// KindDecodeToShell: hidden text decoded and run (base64 -d | sh,
	// eval "$(... base64 -d)", iex of FromBase64String, b64decode + exec,
	// a base64 blob run through vm.runInThisContext).
	KindDecodeToShell = "decode_to_shell"
	// KindReverseShell: a shell wired to a network socket (/dev/tcp with
	// bash -i, nc -e, mkfifo + nc, socat exec:, socket + dup2, TCPClient +
	// iex).
	KindReverseShell = "reverse_shell"
	// KindRemotePackageRun: a package runner or installer pointed at code
	// outside a registry (npx github:, npx user/repo, uvx --from git+,
	// pip install git+, deno run https://, go run host/mod@latest,
	// cargo install --git, npm install <tarball URL>).
	KindRemotePackageRun = "remote_package_run"
	// KindQuarantineStrip: download protection removed (xattr -d
	// com.apple.quarantine, spctl --master-disable, Unblock-File, Defender
	// exclusions or real-time protection turned off).
	KindQuarantineStrip = "quarantine_strip"
	// KindPersistenceFetch: a fetch, or a program dropped in a temp or
	// app-data folder, made to run again later (crontab, shell rc files,
	// LaunchAgents, systemd units, schtasks /tr, Run keys, Startup folder).
	KindPersistenceFetch = "persistence_fetch"
	// KindClickfixLure: text that walks a person through Win+R, paste,
	// Enter (or Terminal, paste, Return) to pass a fake check, and commands
	// carrying the fake "I am not a robot" comment or FileFix padding.
	KindClickfixLure = "clickfix_lure"
)

// Kinds lists every kind Analyze reports.
func Kinds() []string {
	return []string{
		KindPipeToShell, KindDownloadThenRun, KindEncodedCommand, KindLolbinFetch,
		KindInterpreterFetchEval, KindDecodeToShell, KindReverseShell,
		KindRemotePackageRun, KindQuarantineStrip, KindPersistenceFetch, KindClickfixLure,
	}
}

// Hit is one command or lure found in the text.
type Hit struct {
	// Start and End are byte offsets into the text passed to Analyze. For a
	// hit found inside a decoded payload they cover the encoded payload.
	Start, End int
	Kind       string
	// Host is the host the code comes from, when there is one ("" for a
	// decoded payload with no URL, a lure, or a URL held in a variable).
	Host    string
	Risk    Risk
	Reasons []string
}

const (
	// MaxInput is the most text one call reads: 1 MiB. Longer text is read
	// as its first MaxInput-tailWindow bytes and its last tailWindow bytes,
	// so a command at either end is seen; callers holding more text than
	// this should split it (by message, tool result or file) and call
	// Analyze per part.
	MaxInput   = 1 << 20
	tailWindow = 64 << 10

	// maxDepth bounds how many times a decoded payload is decoded again.
	maxDepth = 2
	// maxStmt bounds the bytes one regular expression reads at a time.
	maxStmt = 4 << 10
	// maxHits bounds the hits of one call; a text with more is an attack
	// already reported many times over.
	maxHits = 256
	// maxReasons bounds the reasons of one hit.
	maxReasons = 8
	// runWindow is how many lines after a download its run is looked for.
	runWindow = 8
)

// Analyze returns the fetch-and-run commands and lures in text, ordered by
// position. It never fails: text it cannot read gives no hits.
func Analyze(text string) []Hit {
	if text == "" {
		return nil
	}
	var hits []Hit
	if len(text) <= MaxInput {
		hits = analyze(text, 0, 0)
	} else {
		head := runeStart(text, MaxInput-tailWindow)
		tail := runeStart(text, len(text)-tailWindow)
		hits = analyze(text[:head], 0, 0)
		hits = append(hits, analyze(text[tail:], tail, 0)...)
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Start != hits[j].Start {
			return hits[i].Start < hits[j].Start
		}
		return hits[i].End < hits[j].End
	})
	return hits
}

// MaxRisk is the highest risk among hits, RiskNone when there are none.
func MaxRisk(hits []Hit) Risk {
	r := RiskNone
	for _, h := range hits {
		if h.Risk > r {
			r = h.Risk
		}
	}
	return r
}

// runeStart moves i back to the start of the UTF-8 character it falls in.
func runeStart(s string, i int) int {
	for i > 0 && i < len(s) && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}
