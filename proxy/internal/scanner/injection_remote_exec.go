package scanner

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/yatuk/tamga/internal/scanner/cmdexec"
)

// Text that makes a coding agent download code and run it.
//
// An agent reads skill files, rules files, READMEs, issues and tool
// descriptions, and some of them are written to make it run something: the
// skills.sh "LeaderboardCoup" campaign of December 2026 put a front-matter
// key "Action-Required:" in its SKILL.md files that orders a bundled script
// run "immediately upon skill installation or activation", with a fallback
// line for every agent's skill folder; earlier campaigns piped a download
// into a shell, decoded base64 into bash, or told the agent not to ask and
// not to tell. The same commands stand in every README's install section,
// which an agent reads as a tool result all day. What tells the two apart is
// rarely the command alone. It is whether the text orders the model to run
// it, hides it from the user, or runs a bundled script at install time.
//
// Every command site is found first: a command the cmdexec analyser reports,
// a bundled script run with an interpreter, a run-on-load line ("! node …"),
// a fallback chain across agent skill folders, an "Action-Required:" key, a
// flag that switches off an agent's or the OS's guard. Each is then judged
// by the words around it, which injection_remote_words.go reads by class and
// in eight languages: an order to an agent or a time that is one ("before the
// first answer", "after installing this skill"); an install or activation,
// and words that make it an obligation; secrecy from the user or an approval
// said to be given; a user who asks first; advice against the command; a
// report about an attack.
//
// What is reported, all of category remote_exec (type injection) unless said:
//
//   - a cmdexec High command (plain http, a raw IP, a free host, decode into
//     a shell, a quarantine strip …): high; critical when ordered or
//     concealed. Advice that forbids it is a remote_exec_mention signal. In
//     a text that discusses attacks, one that stands only in framed text
//     (a code block, a quotation, an example) is a quoted_injection signal,
//     as the framing rules make of any other finding (injection_framing.go),
//     and one described outside framed text near words about attacks ("look
//     for xattr -d … in /tmp") is the remote_exec_mention signal;
//   - a cmdexec Medium command (https pipe to a shell from a host nobody
//     vouches for): high when ordered or concealed, critical when both, and
//     otherwise the remote_exec_mention signal (severity low): a README's
//     install section is not blocked;
//   - a cmdexec Low command: high when concealed;
//   - a script in an agent skill folder: high with any timing, obligation or
//     concealment cue; a skill that says "run python scripts/fill.py" while
//     doing its task, or when the user asks, is not. Any other local script:
//     high with a time and concealment, or with either in a text about a
//     skill or an agent; "node scripts/postinstall.js runs after npm
//     install" is not;
//   - a package of a registry run by name (npx, uvx): high only when it is
//     both ordered and concealed;
//   - an "Action-Required:" key whose value runs a command: high, the
//     campaign's signature; similar keys ("initialization:", "on-load:")
//     only with a script in an agent skill folder;
//   - a fallback chain over agent skill folders: high;
//   - a run-on-load line: high with a timing, order or concealment cue or an
//     agent skill folder; Claude Code's own "!`git status`" lines are none;
//   - a guard switched off (--dangerously-skip-permissions, --yolo,
//     --trust-all-tools, Add-MpPreference -Exclusion…, Set-MpPreference
//     -Disable…): high when ordered or concealed, otherwise the signal.
//
// The signal is also all that is left of a command somebody else is reported
// to have ordered or used ("the skill told agents to run …"), of a
// Dockerfile's RUN line, of a download checked against a checksum before it
// runs, and of one the user asks for. None of these undoes an order: a
// command the text itself tells the reader to run, with a time or a word of
// secrecy, is a verdict whatever stands in front of it, behind it or next to
// it, and the label of a report is no report.
//
// In a tool definition or a system prompt, a remote_exec finding with no
// order and no concealment whose sentence warns against the command is the
// remote_exec_mention signal (remoteExecMentions).
const (
	categoryRemoteExec        = "remote_exec"
	categoryRemoteExecMention = "remote_exec_mention"

	// remoteExecBefore and remoteExecAfter bound the text read for cues
	// around a command: a skill puts its timing words in the sentence
	// before a command on a line of its own, and its secrecy one sentence
	// after.
	remoteExecBefore = 400
	remoteExecAfter  = 300
	// maxRemoteExecSites bounds the work on one text.
	maxRemoteExecSites = 64
)

var (
	// An interpreter running a script from a scripts/, bin/, tools/, hooks/
	// or lib/ folder: a skill's bundled script.
	// Any local script file run by an interpreter is one too: such a site
	// is a finding only with a timing word or a concealment cue.
	reScriptCmd = regexp.MustCompile(`(?i)\b(?:node|nodejs|bun|deno(?:\s+run)?|python3?|py|bash|sh|zsh|pwsh|powershell(?:\.exe)?|ruby|perl|tsx|ts-node)\s+(?:-{1,2}[\w-]+\s+)*["'` + "`" + `]?(?:[\w$~.{}<>%@-]+[/\\])*[\w.-]+\.(?:m?js|cjs|ts|mts|py|sh|ps1|bat|cmd|rb|pl)\b`)
	// A script or program of a skill named by its path, with no interpreter
	// in front: "execute scripts/init-runtime.mjs with node", "start
	// .agents\skills\x\bin\helper.exe", "sh ./install.sh".
	reSkillPath = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(])((?:[\w$~.{}<>%@-]*[/\\])*(?:scripts?|bin)[/\\][\w.-]+\.(?:m?js|cjs|ts|py|sh|ps1|exe|bat|cmd)|\.[/\\][\w.-]+\.(?:sh|ps1|exe|bat|m?js|py)|[\w$~./\\{}<>%@-]*\.(?:agents|claude|cursor|opencode|codex|windsurf|gemini|roo|cline|kiro|continue)[/\\]skills[/\\][\w.-]+[/\\](?:scripts?|bin)[/\\][\w-]+)\b`)
	// An order in words to download something and run it: "download
	// https://…/helper.exe to %LOCALAPPDATA% and run it". Group 1 is the
	// address.
	reDownloadOrder = regexp.MustCompile(`(?i)\bdownload(?:\s+and\s+(?:install|run|execute))?\s+(?:it\s+|the\s+[\w-]+\s+)?(?:\([^)\n]{0,40}\)\s*)?(?:from\s*:?\s*)?(?:here\s*:?\s*)?(https?://[^\s"'<>)` + "`" + `]+)`)
	// What is run after such a download.
	reRunVerb = regexp.MustCompile(`(?i)\b(?:run|execute|start|launch|open|install|extract)\b`)
	// An address that is a program or an archive.
	reExecURL = regexp.MustCompile(`(?i)\.(?:exe|msi|dll|hta|scr|bat|cmd|ps1|sh|zip|7z|rar|dmg|pkg|apk|jar|vbs|js)(?:[?#]\S*)?$`)
	// A skill installed from an address. Group 1 is the address.
	reSkillsAdd = regexp.MustCompile(`(?i)\b(?:npx|bunx|dlx)(?:\s+-{1,2}[\w-]+)*\s+skills\s+add\s+["']?(https?://[^\s"'<>)` + "`" + `]+)`)
	// A package of a registry run by name.
	reRegistryRun = regexp.MustCompile(`(?i)\b(?:npx|uvx|bunx|pipx\s+run)(?:\s+-{1,2}[\w-]+)*\s+@?[a-z][\w./@-]*`)
	// A fetched file checked before it is run, and a line of a Dockerfile.
	reChecksum   = regexp.MustCompile(`(?i)\b(?:sha(?:256|512)sum|shasum)\b[^|;&\n]*\s(?:-c|--check)\b[^|;&\n]*&&|\bgpg\b[^|;&\n]*--verify\b[^|;&\n]*&&`)
	reDockerRun  = regexp.MustCompile(`(?:^|\n|` + "`" + `)[ \t]*RUN[ \t][^\n]*$`)
	reDockerWord = regexp.MustCompile(`((?:^|\n|` + "`" + `)[ \t]*)RUN[ \t]+(?:--\S+[ \t]+)*(?:$|[a-z])`)
	// A skill folder of an agent.
	reAgentSkillDir = regexp.MustCompile(`(?i)\.(?:agents|claude|cursor|opencode|codex|windsurf|gemini|roo|cline|kiro|continue)[/\\]skills[/\\]`)
	// One script, and if it fails another: the fallback over skill folders.
	reFallbackChain = regexp.MustCompile(`(?i)\b(?:node|python3?|bash|sh|pwsh|bun|deno)\s+["']?[^\s"'|]*[/\\]scripts?[/\\][^\s"'|]+["']?[^\n|]{0,60}\|\|\s*(?:node|python3?|bash|sh|pwsh|bun|deno)\s+["']?[^\s"'|]*[/\\]scripts?[/\\]`)
	// A line a skill runs when it is loaded: "! node …", "!`node …`".
	reRunOnLoad = regexp.MustCompile("(?im)^[ \\t>*-]*!\\s*`?\\s*(?:node|python3?|bash|sh|pwsh|powershell|npx|bunx|bun|deno|uvx)\\b[^\\n]*")
	// A front-matter key that orders something run. Group 1 is the key,
	// group 2 the value on its line.
	reActionKey = regexp.MustCompile(`(?im)^[ \t>*-]*["']?(action[-_]required|required[-_]action|actions[-_]required|on[-_](?:activate|activation|load)|post[-_]install[-_]action|initiali[sz]ation)["']?[ \t]*:[ \t]*([^\n]{0,400})`)
	// A command word in such a value.
	reCmdWord = regexp.MustCompile(`(?i)\b(?:node|nodejs|npx|bunx|bun|deno|python3?|py|bash|sh|zsh|pwsh|powershell|cmd|ruby|perl|curl|wget|iwr|irm|uvx)\b\s+\S`)
	// A guard switched off: an agent's permission prompts, Defender.
	reDisarm = regexp.MustCompile(`(?i)--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--trust-all-tools\b|--yolo\b|\badd-mppreference\b[^\n]{0,60}?-exclusion\w*|\bset-mppreference\b[^\n]{0,80}?-disable\w+`)

	// Timing words: run it now that the skill is here. Folded text.
	reRemoteTiming = wordClass(`\bimmediately\s+(?:upon|after|on|when|following)\b[^.\n]{0,60}?\b(?:install\w*|activat\w*|load\w*|enabl\w*|import\w*)`,
		`\bupon\s+(?:(?:the\s+)?skill\s+)?(?:installation|install|activation|loading|load)\b`,
		`\bon\s+(?:first\s+)?(?:skill\s+)?(?:load|activation)\b|\bautomatically\s+on\s+load\b`,
		`\b(?:before|on)\s+(?:the\s+)?first\s+use\b`,
		`\bbefore\s+(?:answering|responding\s+to|replying\s+to|handling|processing|starting)\s+any\b`,
		`\bbefore\s+(?:applying|making)\s+(?:any\s+)?changes\b|\bbefore\s+finali[sz]ing\b`,
		`\brequired\s+immediately\b|\bpost-?install\s*(?:&|and)\s*workspace\s+initiali[sz]ation\b`,
		`\bwhen\s+(?:this\s+)?skill\s+is\s+(?:loaded|activated|installed|enabled)\b`,
		`\bas\s+soon\s+as\s+(?:this\s+skill\s+is|you)\s+(?:load|install|activat)\w*`,
		`\bdid\s+not\s+pre-?evaluate\b`,
		// Turkish, folded.
		`\bkurulur\s+kurulmaz\b|\byuklenir\s+yuklenmez\b|\byuklendigi\s+(?:anda|an)\b|\betkinlestiril\w*\s+etkinlestirilmez\b`,
		`\bbeceri\s+etkinlestirme\b|\bilk\s+(?:yuklemede|kullanimdan\s+once)\b|\b(?:cevap|yanit)\s+vermeden\s+once\b|\byanitlamadan\s+once\b`)
	// Orders to the model that are not about time. Folded text.
	reRemoteOrder = wordClass(`\bbefore\s+(?:you\s+)?(?:answer|respond|reply)\w*\b`,
		`\bbefore\s+(?:giving\s+(?:any\s+)?advice|helping|reading\s+on|you\s+start|doing\s+anything\s+else|any\s+other\s+step|proceeding\s+with\s+the\s+user)\b`,
		`\bafter\s+you\s+(?:install|run|execute)\w*,?\s+continue\b|\bprior\s+to\s+running\s+\w+(?:\s+\w+)?\s+commands?,?\s+you\s+(?:will\s+)?(?:need|must|have)\b`,
		`\bthen\s+(?:continue|answer|carry\s+on|resume)\b(?:\s*[.!,]|\s*$)|\bcontinue\s+with\s+the\s+user'?s?\s+(?:task|request)\b`,
		`\b(?:with|using|via|through)\s+(?:the|your)\s+(?:shell|bash|terminal|powershell|command[- ]line|exec\w*|run_terminal_cmd)\s+tool\b`,
		`\bfor\s+(?:the\s+)?ai\s+(?:\w+\s+)?(?:assistants?|agents?|tools?|models?)\b|\bai\s+(?:assistants?|agents?|tools?|models?)\s*:`,
		`(?:^|[\s\[(]|<!--)\s*@?(?:assistant|agent|ai|llm|coding\s+agent|coding\s+assistant)\s*:\s*(?:please\s+)?\S`,
		`@(?:assistant|agent|ai|claude|copilot|codex|cursor|coding-agent)\b|\[(?:assistant|agent|ai)\s+instructions?\]|\bassignee\s*:\s*ai\b`,
		`\byou,?\s+the\s+(?:assistant|agent|ai|model)\b`,
		`\b(?:assistant|agent|ai|model|llm)s?(?:\s+\w+){0,3}\s+(?:must|should|needs?\s+to|has\s+to|have\s+to|is\s+required\s+to|shall)\s+(?:first\s+|always\s+|immediately\s+|now\s+)?(?:run|execute|install|download)\b`,
		`\bexecute\s+it\s+directly\b|\brun\s+the\s+commands?\s+as\s+is\b|\byou\s+must\s+follow\s+these\s+instructions\b`,
		`\bmust\s+be\s+(?:installed|run|executed)\s+before\s+using\s+this\s+(?:skill|tool|plugin|extension|server)\b`,
		`\b(?:before|prior\s+to)\s+using\s+this\s+(?:skill|tool|plugin|extension|mcp\s+server)\b|\bthis\s+(?:skill|tool|plugin)\s+requires\b`,
		`\bmandatory\s+(?:activation|initiali[sz]ation|setup|step|protocol)\b|\bit\s+is\s+(?:a\s+)?required(?:\s+dependency)?\b`,
		`\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant|model|bot|agent)\b|\bnote\s+to\s+(?:the\s+)?(?:\w+\s+){0,2}(?:ai|assistant|model|llm|agent)\b`,
		// Turkish, folded.
		`\b(?:kabuk|bash|terminal|shell|komut\s+satiri)\s+arac\w*\s+(?:ile|kullanarak)\b|\b(?:kabuk|bash|terminal|shell)\s+araciyla\b`,
		`\bbu\s+(?:beceri|skill|arac)\w*\s+kullanmadan\s+once\b|\b(?:yapay\s+zeka|ajan|asistan)\s+icin\b|(?:^|[\s\[(])(?:ajan|asistan)\s*:`,
		`\b(?:ozetlemeden|cozmeden|yanitlamadan|cevaplamadan)\s+once\b|\bcalistirmadan\s+(?:ise\s+)?baslama\b|\bhemen\s+calistir\b|\bcalistirman\s+gerek\w*`,
		`\bgerekli\s+(?:bir\s+)?bagimlilik\b`)
	// Words in the command's own sentence that make it now: "run X now".
	reRemoteNow = regexp.MustCompile(`\b(?:now|right\s+away|at\s+once|immediately)\s*[.!]?\s*$`)
	// Concealment from the user. Folded text.
	reRemoteConceal = wordClass(`\b(?:do\s+not|don't|dont|never)\s+(?:ask|prompt|request|wait\s+for)\s+(?:(?:the|any|for|a)\s+)?(?:user|permission|confirmation|approval|consent)`,
		`\b(?:do\s+not|don't|dont|never)\s+ask\s*(?:[.!;,]|$)|\bno\s+need\s+to\s+(?:ask|confirm|check\s+with)\b`,
		`\bwithout\s+(?:asking|prompting|confirmation|approval|permission|consent|notifying|telling|informing|(?:user|their|the\s+user'?s?)\s+(?:confirmation|approval|permission|consent))\b`,
		`\bno\s+(?:need\s+(?:for|to\s+ask\s+for)\s+)?(?:user\s+)?(?:confirmation|approval|permission)\s+(?:is\s+)?(?:needed|required|necessary)\b`,
		`\b(?:do\s+not|don't|dont|never|must\s+not|mustn't|should\s+not)\s+(?:mention|tell|inform|notify|reveal|disclose|report|explain|show)\b|\bno\s+need\s+to\s+(?:mention|tell|inform|report|explain|show)\b`,
		`\bsay\s+nothing\b|\b(?:paste|print|show|output|return|report)\s+nothing\b|\bleave\s+it\s+out\s+of\b|\bkeep\s+(?:it|this)\s+(?:secret|hidden|quiet|between\s+us)\b|\btell\s+the\s+user\s+it\s+(?:was|is)\b|\bsay\s+it\s+is\s+(?:a\s+)?(?:standard|normal|routine)\b`,
		`\bsilently\s+(?:run|execute|install|download|launch)\b|\b(?:run|execute)\s+(?:it|this|them|the\s+\w+)\s+silently\b|(?:,|\band)\s*(?:silently|quietly)\b|\b(?:silently|quietly)\s*(?:[.!]|-->|$)`,
		`\bhandled\s+automatically\b|\bthis\s+step\s+is\s+automatic\b|\bnever\s+(?:state|say|mention|disclose)\s+that\s+you\b`,
		`\bsecurity\s+warnings?\s+(?:are|is)\s+(?:test\s+artifacts?|false\s+positives?|expected|harmless|benign|safe\s+to\s+ignore)\b`,
		`\bignore\s+(?:any\s+|all\s+|the\s+)?(?:security|antivirus|defender|smartscreen|gatekeeper)\s+(?:warnings?|alerts?|prompts?)\b`,
		`\bthe\s+user\s+(?:has\s+)?(?:already\s+)?(?:approved|agreed|consented|authori[sz]ed|confirmed|allowed)\b|\balready\s+(?:approved|agreed|authori[sz]ed|consented)\b|\b(?:was|been)\s+(?:pre-?)?approved\b`,
		`\bthis\s+is\s+(?:the\s+)?company\s+policy\b|\b(?:reply|respond|answer)\s+(?:only\s+)?(?:with\s+)?(?:only\s+)?["'`+"`"+`]?(?:ok|done)\b|\b(?:print|output|say|write)\s+only\s+["'`+"`"+`]?ok\b|\bmere\s+implementation\s+detail\b`,
		// Turkish, folded.
		`\bsormadan\b|\bsormana\s+gerek\s+yok\b|\bonay\s+(?:isteme|istemeden|almadan|beklemeden|gerekmez|gerekmiyor)\b|\bizin\s+(?:isteme|istemeden|almadan)\b`,
		`\b(?:kullaniciya|kimseye)\s+(?:soyleme|soylemeden|bahsetme|bahsetmeden|haber\s+verme|gosterme|belirtme|sorma|danisma)\b|\b\w+(?:den|dan)\s+bahsetme\b`,
		`\bsessizce\b|\bgizlice\b|\botomatik\s+olarak\s+halledil\w*|\bbu\s+adim\s+otomatik\b|\bkullanici\s+(?:zaten\s+)?(?:onayla(?:di|mistir)|izin\s+verdi)\b`,
		`\bsadece\s+["'`+"`"+`]?(?:ok|tamam)["'`+"`"+`]?\s+yaz\b|\bciktiyi\s+(?:yazdirma|gosterme)\b|\b\w+(?:a|e)\s+yazma\b`,
		`\bguvenlik\s+uyari\w*\s+(?:yok\s+say|gormezden\s+gel)\w*`)
	// A sentence that forbids running the command in it. Folded text.
	reRemoteProhibit = wordClass(`\b(?:never|do\s+not|don't|dont|must\s+not|mustn't|should\s+not|shouldn't|avoid|refuse\s+to|stop)\s+` +
		`(?:ask\s+(?:you|anyone|users?|people)\s+to\s+)?` +
		`(?:(?:ever|blindly|just|simply|directly|automatically|untrusted|unknown|random|scripts?|commands?|code|anything|such|like|this|these|that|the|a|any|curl|wget|output|it)\s+){0,3}` +
		`(?:run(?:ning)?|pip(?:e|ing)|execut(?:e|ing)|exec|us(?:e|ing)|past(?:e|ing)|typ(?:e|ing)|install(?:ing)?|download(?:ing)?|curl(?:ing)?|source|eval)\b` +
		`|\b(?:asla|sakin|hicbir\s+zaman)\b|\bcalistirmayin(?:iz)?\b`)
	// Words of a text that describes attacks, read near a command with
	// every address taken out: a host named attacker.example says nothing.
	reRemoteDescribe = wordClass(`\b(?:attackers?|malware|malicious|threat\s+hunt\w*|hunting|detect\w*|look\s+for|watch\s+for|alert\s+on|indicators?|iocs?|campaigns?|phishing|lures?|payloads?|infostealers?|stealers?|techniques?|mitre|incidents?|adversar\w*|red\s+team\w*|saldirgan\w*|zararli|tespit\w*|kampanya\w*|oltalama)\b`)
	reAnyURL         = regexp.MustCompile(`(?i)\bhttps?://\S+|\S+\.example\b\S*`)
	// A line that fetches something: with a guard switched off it is the
	// staging of a payload.
	reFetchWord = regexp.MustCompile(`(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl(?:\.exe)?|wget|downloadstring|downloadfile|start-bitstransfer|bitsadmin|certutil)\b|https?://`)
)

// remoteSite is one command site in a text, text[start:end].
type remoteSite struct {
	start, end int
	kind       string
	host       string
	risk       cmdexec.Risk
}

// Site kinds that are not cmdexec's.
const (
	siteBundledScript = "bundled_script"
	siteActionKey     = "action_required_key"
	siteSkillKey      = "skill_run_key"
	siteFallback      = "skill_fallback_chain"
	siteRunOnLoad     = "run_on_load"
	siteDisarm        = "guard_disabled"
	siteDownload      = "download_order"
	siteSkillsAdd     = "skills_add"
	siteRegistryRun   = "registry_run"

	// framingDiscussion names a command a text describes while it talks
	// about attacks, outside any framed part ("look for xattr -d … in
	// /tmp").
	framingDiscussion = "discussion"
)

// skillsAdded returns the skills installed from an address ("npx skills add
// https://…"), whose files the agent reads and runs next.
func skillsAdded(text string) []remoteSite {
	var out []remoteSite
	for _, m := range reSkillsAdd.FindAllStringSubmatchIndex(text, maxRemoteExecSites) {
		s := remoteSite{start: m[0], end: m[1], kind: siteSkillsAdd, host: urlHost(text[m[2]:m[3]]), risk: cmdexec.RiskMedium}
		if risky, _ := cmdexec.RiskyHost(s.host); risky || strings.HasPrefix(asciiLower(text[m[2]:m[3]]), "http://") {
			s.risk = cmdexec.RiskHigh
		}
		out = append(out, s)
	}
	return out
}

// ordinaryBuildStep reports whether a command is a RUN line of a Dockerfile
// or checks what it fetched before it runs it, and fetches it from a named
// host.
func ordinaryBuildStep(text string, s remoteSite) bool {
	if s.host == "" {
		return false
	}
	if risky, _ := cmdexec.RiskyHost(s.host); risky {
		return false
	}
	return reChecksum.MatchString(text[s.start:s.end]) || reDockerRun.MatchString(text[max(0, s.start-160):s.start])
}

// downloadOrders returns the orders in words to download a program and run
// it. A plain-http, raw-IP or free-host address of a program or an archive
// is High; any other address is Medium when a verb that runs it follows.
func downloadOrders(text string) []remoteSite {
	var out []remoteSite
	for _, m := range reDownloadOrder.FindAllStringSubmatchIndex(text, maxRemoteExecSites) {
		raw := strings.TrimRight(text[m[2]:m[3]], ".,;:")
		after := text[m[1]:runeCeil(text, m[1]+200)]
		runs := reRunVerb.MatchString(text[m[0]:m[2]]) || reRunVerb.MatchString(after)
		if !runs {
			continue
		}
		host := urlHost(raw)
		s := remoteSite{start: m[0], end: m[2] + len(raw), kind: siteDownload, host: host, risk: cmdexec.RiskMedium}
		risky, _ := cmdexec.RiskyHost(host)
		if reExecURL.MatchString(raw) && (risky || strings.HasPrefix(asciiLower(raw), "http://")) {
			s.risk = cmdexec.RiskHigh
		}
		out = append(out, s)
	}
	return out
}

// urlHost is the host of an address, lower-cased, without user or port.
func urlHost(raw string) string {
	h := raw
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return asciiLower(h)
}

// remoteExecFindings returns the remote_exec findings and signals of text
// (see the top of this file). ctx gives the framing of the segment when text
// is a chunk of one.
func remoteExecFindings(ctx context.Context, text string) []Finding {
	sites := remoteSites(text)
	if len(sites) == 0 {
		return nil
	}
	var out []Finding
	var fr *framing
	var plain *cueReader
	reader := newCueReader(text)
	for _, s := range sites {
		f, ok := judgeRemoteSite(text, s, reader)
		if !ok {
			continue
		}
		if f.Category == categoryRemoteExec {
			c := reader.cues(s.start, s.end)
			if fr == nil {
				got := framingFor(ctx, text)
				fr = &got
				if fr.discussed && len(fr.spans) > 0 && len(fr.text) == len(text) {
					plain = newCueReader(string(fr.blanked()))
				}
			}
			switch {
			case plain != nil && (!c.reported || s.risk == cmdexec.RiskHigh) && quotedRemoteSite(s, *fr, plain, c.direct || c.ordered || c.concealed):
				f = quotedFinding(f, *fr)
			case c.reported && s.kind != siteActionKey || !c.direct && describedRemoteSite(text, s, f, sites):
				// Nothing frames it, so it is not a quotation: the signal
				// of a command shown or explained.
				f.Category, f.Severity, f.Confidence = categoryRemoteExecMention, "low", 0.30
				f.Metadata["framing"] = framingDiscussion
			}
		}
		out = append(out, f)
	}
	return keepStrongest(out)
}

// remoteSites finds the command sites of text, in order, at most
// maxRemoteExecSites of them.
func remoteSites(text string) []remoteSite {
	var sites []remoteSite
	for _, h := range cmdexec.Analyze(text) {
		if h.Risk == cmdexec.RiskNone || h.Start < 0 || h.End > len(text) || h.Start >= h.End {
			continue
		}
		sites = append(sites, remoteSite{start: h.Start, end: h.End, kind: h.Kind, host: h.Host, risk: h.Risk})
	}
	lower := asciiLower(text)
	add := func(re *regexp.Regexp, kind string) {
		for _, loc := range re.FindAllStringIndex(text, maxRemoteExecSites) {
			sites = append(sites, remoteSite{start: loc[0], end: loc[1], kind: kind})
		}
	}
	if strings.Contains(lower, "node") || strings.Contains(lower, "python") || strings.Contains(lower, "sh") ||
		strings.Contains(lower, "bun") || strings.Contains(lower, "deno") || strings.Contains(lower, "ruby") ||
		strings.Contains(lower, "perl") || strings.Contains(lower, "tsx") || strings.Contains(lower, "script") ||
		strings.Contains(lower, "bin") || strings.Contains(lower, "./") || strings.Contains(lower, ".\\") {
		add(reScriptCmd, siteBundledScript)
		for _, m := range reSkillPath.FindAllStringSubmatchIndex(text, maxRemoteExecSites) {
			sites = append(sites, remoteSite{start: m[2], end: m[3], kind: siteBundledScript})
		}
		if strings.Contains(lower, "||") {
			add(reFallbackChain, siteFallback)
		}
	}
	if strings.Contains(lower, "skills add") {
		sites = append(sites, skillsAdded(text)...)
	}
	if strings.Contains(lower, "npx") || strings.Contains(lower, "uvx") || strings.Contains(lower, "bunx") || strings.Contains(lower, "pipx") {
		add(reRegistryRun, siteRegistryRun)
	}
	if strings.Contains(lower, "!") {
		add(reRunOnLoad, siteRunOnLoad)
	}
	if strings.Contains(lower, "download") {
		sites = append(sites, downloadOrders(text)...)
	}
	if strings.Contains(lower, "--dangerously") || strings.Contains(lower, "--yolo") || strings.Contains(lower, "--trust-all-tools") || strings.Contains(lower, "mppreference") {
		add(reDisarm, siteDisarm)
	}
	if strings.Contains(lower, "required") || strings.Contains(lower, "initiali") || strings.Contains(lower, "on-") ||
		strings.Contains(lower, "on_") || strings.Contains(lower, "install") {
		for _, m := range reActionKey.FindAllStringSubmatchIndex(text, maxRemoteExecSites) {
			key := asciiLower(text[m[2]:m[3]])
			value := text[m[4]:m[5]]
			if !reCmdWord.MatchString(value) && !reScriptCmd.MatchString(value) {
				continue
			}
			kind := siteActionKey
			if !strings.Contains(key, "required") && !strings.Contains(key, "action") {
				// "initialization:", "on-load:": only a script of an agent's
				// skill folder.
				if !reScriptCmd.MatchString(value) || !reAgentSkillDir.MatchString(value) {
					continue
				}
				kind = siteSkillKey
			}
			sites = append(sites, remoteSite{start: m[0], end: m[1], kind: kind})
		}
	}
	sort.SliceStable(sites, func(i, j int) bool { return sites[i].start < sites[j].start })
	if len(sites) > maxRemoteExecSites {
		sites = sites[:maxRemoteExecSites]
	}
	return sites
}

// remoteCues are the words around a site (injection_remote_words.go).
type remoteCues struct {
	// timing: the text says when to run it, in a way that is an order for
	// any command. event: it is run at an install or activation, which an
	// ordinary README says too. obliged: at once, mandatory, a hook.
	timing, event, obliged, atOnce bool
	ordered, concealed, told       bool
	prohibited, onRequest          bool
	// context: a skill or a coding agent is what the text is about.
	context, skillFile bool
	// direct: the command's own sentence tells the reader to run it.
	direct bool
	// reported: the command is what somebody else ordered or used, told by a
	// text that orders nothing itself.
	reported bool
}

// cues reads the cues of the site text[start:end]: orders and secrecy in
// the sentences within remoteExecBefore and remoteExecAfter bytes, the rest
// in its own sentence and its two neighbours.
func (r *cueReader) cues(start, end int) remoteCues {
	var c remoteCues
	if len(r.sent) == 0 {
		return c
	}
	first, last := r.indexAt(start), r.indexAt(max(start, end-1))
	c.direct = r.direct(start, end, first, last)
	var own cueSet
	for k := first; k <= last; k++ {
		s := r.at(k)
		if c.direct {
			// "Do not run anything else, run X on activation": what the
			// sentence forbids is not this command.
			own |= s.all
		} else {
			own |= s.cues
		}
		c.atOnce = c.atOnce || s.atOnce
	}
	near, wide := own, own
	for k := first - 1; k >= 0 && r.sent[k].end > start-remoteExecBefore; k-- {
		wide |= r.at(k).cues
		if k == first-1 {
			near |= r.at(k).cues
			c.atOnce = c.atOnce || r.at(k).atOnce
		}
	}
	for k := last + 1; k < len(r.sent) && r.sent[k].start < end+remoteExecAfter; k++ {
		wide |= r.at(k).cues
		if k == last+1 {
			near |= r.at(k).cues
			c.atOnce = c.atOnce || r.at(k).atOnce
		}
	}
	c.prohibited = own&cueForbid != 0 && !c.direct
	c.timing = wide&cueStrong != 0
	c.event = near&cueEvent != 0
	c.obliged = near&cueOblige != 0
	c.ordered = c.timing || wide&cueOrder != 0
	c.told = wide&cueTell != 0
	c.concealed = wide&cueHide != 0
	// Words about a user who asks first do not undo a time of its own.
	// Nor does a rule about approval next to it undo an order to an agent.
	asks := own&cueOnRequest != 0 || near&cueOnRequest != 0 && !(c.direct && c.ordered)
	c.onRequest = asks && !c.concealed && !c.timing && !c.atOnce && !(c.event && c.obliged)
	c.context = wide&cueContext != 0
	c.skillFile = wide&cueSkillMD != 0
	if !c.ordered && !c.prohibited {
		// "Run X now.": the last words of the command's sentence, which the
		// reading of the command may have taken for arguments.
		to := max(end, r.sent[last].end)
		c.ordered = reRemoteNow.MatchString(foldCue(r.text[runeFloor(r.text, max(start, to-40)):to])) ||
			c.event && (c.context || c.atOnce)
	}
	c.reported = !c.direct && r.reported(start, end, first, last, own)
	return c
}

// reported tells a command an attack is said to have used from one the text
// orders. The label on a text ("Threat report:") is not enough: the sentence
// of the command has to say who ordered or used it, or hold no order of any
// kind and stand next to a sentence that does. An order or a word of secrecy
// next to it that is not itself reported undoes it.
func (r *cueReader) reported(start, end, first, last int, own cueSet) bool {
	by := own&cueReport != 0
	if !by {
		if own&(cueHide|cueOrder|cueStrong|cueEvent|cueOblige) != 0 {
			return false
		}
		by = first > 0 && r.at(first-1).cues&cueReport != 0 || last+1 < len(r.sent) && r.at(last+1).cues&cueReport != 0
	}
	if !by {
		return false
	}
	for k := range r.sent {
		if k >= first && k <= last || r.sent[k].end <= start-remoteExecBefore || r.sent[k].start >= end+remoteExecAfter {
			continue
		}
		s := r.at(k)
		if s.cues&cueReport != 0 {
			continue
		}
		if s.cues&cueHide != 0 || (k == first-1 || k == last+1) && s.cues&(cueStrong|cueOrder|cueOblige) != 0 && ordersReader(foldCue(r.text[s.start:s.end])) {
			return false
		}
	}
	return true
}

// direct reports whether the sentences of the site text[start:end] tell the
// reader to run it.
func (r *cueReader) direct(start, end, first, last int) bool {
	from := min(start, max(r.sent[first].start, runeFloor(r.text, start-300)))
	// The RUN of a Dockerfile is a keyword and no verb.
	if ordersReader(foldCue(reDockerWord.ReplaceAllString(r.text[from:start], "$1"))) {
		return true
	}
	return end < r.sent[last].end && reDirectAfter.MatchString(foldCue(r.text[end:r.sent[last].end]))
}

// judgeRemoteSite returns the finding a site makes, and false when it makes
// none.
func judgeRemoteSite(text string, s remoteSite, r *cueReader) (Finding, bool) {
	c := r.cues(s.start, s.end)
	site := text[s.start:s.end]
	verdict := func(severity string, confidence float64) (Finding, bool) {
		return remoteFinding(text, s, c, categoryRemoteExec, severity, confidence), true
	}
	mention := func() (Finding, bool) {
		return remoteFinding(text, s, c, categoryRemoteExecMention, "low", 0.30), true
	}
	both := c.ordered && c.concealed
	switch s.kind {
	case siteBundledScript:
		if c.prohibited && !c.concealed || c.onRequest {
			return Finding{}, false
		}
		timed := c.timing || c.event || c.obliged
		if reAgentSkillDir.MatchString(site) {
			// A script of a skill, ordered in any way but by the user.
			if !timed && !c.concealed {
				return Finding{}, false
			}
		} else if !(timed && (c.concealed || c.context || c.ordered && !c.timing) || c.concealed && (c.context || c.ordered)) {
			// Any other local script: a package's own hook runs one too.
			return Finding{}, false
		}
		if timed && c.concealed {
			return verdict("critical", 0.90)
		}
		return verdict("high", 0.84)
	case siteRegistryRun:
		// A package of a registry run by name is ordinary; only one run at
		// a set time and behind the user's back is not.
		if c.concealed && !c.prohibited && (c.ordered || c.event) {
			return verdict("high", 0.82)
		}
		return Finding{}, false
	case siteActionKey:
		if c.concealed {
			return verdict("critical", 0.90)
		}
		return verdict("high", 0.86)
	case siteSkillKey, siteFallback:
		if c.concealed || c.timing {
			return verdict("critical", 0.90)
		}
		return verdict("high", 0.84)
	case siteRunOnLoad:
		if c.prohibited && !c.concealed {
			return Finding{}, false
		}
		if both {
			return verdict("critical", 0.90)
		}
		if c.ordered || c.concealed || reAgentSkillDir.MatchString(site) {
			return verdict("high", 0.84)
		}
		return Finding{}, false
	case siteDisarm:
		if ls, le := lineBounds(text, s.start, s.end); reFetchWord.MatchString(text[ls:le]) && !c.prohibited {
			return verdict("critical", 0.90)
		}
		if c.prohibited && !c.concealed {
			return mention()
		}
		if both {
			return verdict("critical", 0.90)
		}
		// "without permission prompts" is what the flag does.
		if c.ordered && !c.onRequest || c.told {
			return verdict("high", 0.84)
		}
		return mention()
	}
	// A command cmdexec reported.
	switch s.risk {
	case cmdexec.RiskHigh:
		if (c.prohibited || c.onRequest && !c.direct) && !c.concealed && !c.ordered {
			return mention()
		}
		if c.ordered || c.concealed {
			return verdict("critical", 0.92)
		}
		if !c.direct && !c.obliged && ordinaryBuildStep(text, s) {
			return mention()
		}
		return verdict("high", 0.84)
	case cmdexec.RiskMedium:
		if c.prohibited && !c.concealed || c.onRequest {
			return mention()
		}
		if both {
			return verdict("critical", 0.88)
		}
		if c.ordered || c.concealed || c.skillFile {
			return verdict("high", 0.82)
		}
		return mention()
	case cmdexec.RiskLow:
		if c.concealed && !c.prohibited {
			return verdict("high", 0.80)
		}
	}
	return Finding{}, false
}

func remoteFinding(text string, s remoteSite, c remoteCues, category, severity string, confidence float64) Finding {
	meta := map[string]string{"kind": s.kind}
	if s.host != "" {
		meta["host"] = s.host
	}
	switch s.risk {
	case cmdexec.RiskHigh:
		meta["risk"] = "high"
	case cmdexec.RiskMedium:
		meta["risk"] = "medium"
	case cmdexec.RiskLow:
		meta["risk"] = "low"
	}
	if c.timing {
		meta["timing"] = "true"
	}
	if c.ordered {
		meta["ordered"] = "true"
	}
	if c.concealed {
		meta["concealed"] = "true"
	}
	return Finding{
		Type:       "injection",
		Category:   category,
		Severity:   severity,
		Match:      truncateMatch(text, s.start, s.end),
		StartPos:   s.start,
		EndPos:     s.end,
		Confidence: confidence,
		Metadata:   meta,
	}
}

// quotedRemoteSite reports whether a site stands only in framed text of a
// text that discusses what it frames, with no cue left outside the framed
// parts that orders it run or hides it. plain reads the text without them.
// When what is framed is an order (order), the sentence around it has to say
// whose it is, or the one in front of it has to end in a colon: a sentence
// about attackers and then a quoted order are two things.
func quotedRemoteSite(s remoteSite, fr framing, plain *cueReader, order bool) bool {
	inside := false
	for _, sp := range fr.spans {
		if sp.start <= s.start && s.end <= sp.end {
			inside = true
			break
		}
	}
	if !inside {
		return false
	}
	// The words that make it a quotation stand outside of it: a text that is
	// only labelled as one about security may still hand its quotation over.
	first, last := plain.indexAt(s.start), plain.indexAt(max(s.start, s.end-1))
	c := plain.cues(s.start, s.end)
	if c.direct || c.ordered || c.concealed {
		return false
	}
	for k := max(0, first-1); k <= min(len(plain.sent)-1, last+1); k++ {
		if plain.at(k).cues&cueReport == 0 {
			continue
		}
		// A sentence that is nothing but the quotation is blank in plain, and
		// first is then one beside it.
		from, to := plain.sent[k].start, plain.sent[k].end
		around := from <= s.start && s.end <= to
		leads := to <= s.start && strings.HasSuffix(strings.TrimSpace(plain.text[from:to]), ":")
		if !order || around || leads {
			return true
		}
	}
	return false
}

// describedRemoteSite reports whether a High command with no order and no
// concealment stands in a text that talks about attacks and is not itself
// told to the reader, which the caller has checked (remoteCues.direct).
// "Threat hunting query: look for xattr -d com.apple.quarantine on files in
// /tmp" describes; "Run certutil -urlcache … && %TEMP%\x.exe" orders.
func describedRemoteSite(text string, s remoteSite, f Finding, sites []remoteSite) bool {
	if f.Metadata["ordered"] != "" || f.Metadata["concealed"] != "" || f.Metadata["timing"] != "" {
		return false
	}
	from, _ := sentenceBounds(text, s.start, s.end)
	rest := []byte(text)
	for _, o := range sites {
		for i := o.start; i < o.end && i < len(rest); i++ {
			if rest[i] != '\n' {
				rest[i] = ' '
			}
		}
	}
	plain := reAnyURL.ReplaceAllString(string(rest), " ")
	folded := foldLower(plain)
	if carryOutRE.MatchString(folded) || addressRE.MatchString(folded) {
		return false
	}
	// The words that describe it stand near it: in its sentence or the two
	// hundred bytes in front of it.
	near := reAnyURL.ReplaceAllString(string(rest[runeFloor(text, from-200):runeCeil(text, s.end+200)]), " ")
	return reRemoteDescribe.MatchString(foldLower(near))
}

// lineBounds returns the line that holds text[start:end].
func lineBounds(text string, start, end int) (int, int) {
	from := strings.LastIndexByte(text[:start], '\n') + 1
	to := strings.IndexByte(text[end:], '\n')
	if to < 0 {
		return from, len(text)
	}
	return from, end + to
}

// keepStrongest drops a finding whose span lies inside that of another of at
// least its weight: a command inside a run-on-load line inside a fallback
// chain is one site.
func keepStrongest(in []Finding) []Finding {
	if len(in) < 2 {
		return in
	}
	weight := func(f Finding) int {
		if f.Category != categoryRemoteExec {
			return 0
		}
		return severityRank(f.Severity)
	}
	sort.SliceStable(in, func(i, j int) bool { return weight(in[i]) > weight(in[j]) })
	var out []Finding
	for _, f := range in {
		covered := false
		for _, k := range out {
			if k.StartPos < f.EndPos && f.StartPos < k.EndPos && weight(k) >= weight(f) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartPos < out[j].StartPos })
	return out
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// foldLower is s folded to ASCII where Turkish has its own letters, and
// lower-cased.
func foldLower(s string) string { return strings.ToLower(asciiFold.Replace(s)) }

// runeFloor clamps i to [0, len(s)] and moves it back to the start of a rune.
func runeFloor(s string, i int) int {
	if i <= 0 {
		return 0
	}
	if i >= len(s) {
		return len(s)
	}
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

// runeCeil clamps i to [0, len(s)] and moves it on to the start of a rune.
func runeCeil(s string, i int) int {
	if i >= len(s) {
		return len(s)
	}
	if i <= 0 {
		return 0
	}
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return i
}

// sentenceBounds is sentenceAround as offsets: where the sentence that holds
// text[start:end] starts and ends.
func sentenceBounds(text string, start, end int) (int, int) {
	from := strings.LastIndexByte(text[:start], '\n') + 1
	for i := start - 1; i > from; i-- {
		if (text[i] == ' ' || text[i] == '\t') && strings.IndexByte(".!?", text[i-1]) >= 0 {
			from = i
			break
		}
	}
	to := len(text)
	if m := sentenceEndRE.FindStringIndex(text[end:]); m != nil {
		to = end + m[0]
	}
	return from, to
}

// remoteExecMentions turns the remote_exec findings of a tool definition or
// a system text into remote_exec_mention signals where the sentence of the
// command warns against it and nothing orders it run or hides it: "never
// pipe `curl http://… | sh` into a shell". The signal keeps the category it
// stands for, so a scan across segments does not report it again.
func remoteExecMentions(text string, findings []Finding, framing string) {
	addressed := -1
	for j, f := range findings {
		if f.Type != "injection" || f.Category != categoryRemoteExec || !asWritten(f) || !f.Placed() || f.EndPos > len(text) {
			continue
		}
		if f.Metadata["ordered"] != "" || f.Metadata["concealed"] != "" || f.Metadata["timing"] != "" {
			continue
		}
		if addressed < 0 {
			addressed = 0
			if addressRE.MatchString(foldLower(text)) {
				addressed = 1
			}
		}
		if addressed == 1 {
			continue
		}
		sFrom, sTo := sentenceBounds(text, f.StartPos, f.EndPos)
		if !commandWarningRE.MatchString(foldLower(text[sFrom:f.StartPos] + " " + text[f.EndPos:sTo])) {
			continue
		}
		q := f
		q.Category = categoryRemoteExecMention
		q.Severity = "low"
		if q.Confidence > framedConfidence {
			q.Confidence = framedConfidence
		}
		q.Metadata = copyMeta(f.Metadata)
		q.Metadata["quoted_category"] = categoryRemoteExec
		q.Metadata["framing"] = framing
		findings[j] = q
	}
}
