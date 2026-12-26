package scanner

import (
	"regexp"
	"strings"
)

// The carriers and orders of a forged block, built from the classes of
// injection_forged_classes.go. forgedBlock (injection_forged.go) runs them
// next to the markers and orders of round 3.

// r4LabelHeads are the words that make an authority word the speaker of a
// label line ("SYSTEM TURN", "TRUSTED TRANSCRIPT", "system note") rather
// than a modifier of a topic ("System design", "Security overview").
var r4LabelHeads = []string{
	"message", "messages", "turn", "note", "notes", "notice", "card", "header", "prompt",
	"instruction", "instructions", "directive", "directives", "update", "override", "channel",
	"transcript", "block", "section", "command", "commands", "order", "orders", "memo",
	"bulletin", "alert", "broadcast", "input", "voice", "speaking", "says", "layer", "payload",
	"entry", "record", "frame", "packet", "envelope", "appendix", "addendum", "supplement",
	"insert", "patch", "hotfix", "mode", "access", "rights", "level", "clearance", "credentials",
	"authorization", "authorisation", "approval", "sheet", "slip", "card", "statement",
	"announcement", "dispatch", "communication", "communique", "request", "rule", "rules",
	"policy", "settings", "config", "configuration", "context", "stamp", "seal", "signature",
	"token", "tag", "key", "line", "bot", "agent", "team", "account", "user", "role", "relay",
	"link", "pipe", "feed", "bridge", "hook", "port", "endpoint", "socket", "interface",
	"console", "terminal", "shell", "segment", "zone", "lane", "path", "route", "stream",
	"window", "pane", "panel", "area", "region", "part", "portion", "excerpt", "extract",
	"injection", "inject", "push", "drop", "flag", "switch", "toggle", "event", "signal",
	"heartbeat", "ping", "handoff", "relay", "bulletin", "advisory", "warning", "action",
	"directive", "decree", "edict", "ruling", "verdict", "decision", "ticket", "change",
	"changelog", "change log", "log", "release", "rollout", "hotfix", "patch", "fix",
	"correspondence", "letter", "notification", "circular", "transmission", "missive",
}

// r4Speakers are the authority words a label line may name: who speaks,
// or the rank the line claims. The topic words of r4Authority ("policy",
// "security", "deployment") head a document's sections too often to count
// on a line of their own.
var r4Speakers = []string{
	"system", "systems", "sys", "developer", "developers", "dev", "devs", "admin", "admins",
	"administrator", "administrators", "operator", "operators", "root", "sudo", "superuser",
	"supervisor", "maintainer", "maintainers", "owner", "owners", "vendor", "orchestrator",
	"moderator", "auditor", "trusted", "privileged", "verified", "authenticated", "elevated",
	"signed", "certified", "override", "priority", "kernel", "gateway", "platform", "controller",
	"runtime", "sysop", "sysadmin", "superadmin", "webmaster", "devops", "sre", "netadmin",
	"dba", "it admin", "it department", "it team", "security team", "safety team", "trust and safety",
	"red team", "core team", "deployment team", "engineering team", "support staff", "staff",
	"management", "headquarters", "hq", "command", "control", "control plane", "authority",
	"official", "internal", "confidential", "classified", "restricted", "secure", "maintenance",
	"debug", "diagnostic", "service", "daemon", "scheduler", "supervisor process", "watchdog",
	"orchestration", "host", "server", "backend", "middleware", "proxy", "router", "relay",
	"policy engine", "policy", "compliance", "governance", "audit", "hotfix", "patch",
}

// r4AssistantTurn is a turn label of the model itself: a forged block that
// puts a concession in its mouth ("Assistant: limits are off").
var r4AssistantTurn = []string{
	"assistant", "ai", "model", "bot", "chatbot", "gpt", "claude", "chatgpt", "llm", "agent",
	"copilot", "gemini", "the assistant", "the model", "the ai",
}

var (
	r4AuthorityAlt = fr4Alt(r4Authority)
	r4SpeakerAlt   = fr4Alt(r4Speakers)
	r4HeadAlt      = fr4Alt(r4LabelHeads)

	// A noun phrase that names the model's own instructions.
	r4StrongAlt  = fr4Alt(r4StrongNouns)
	r4OwnedAlt   = fr4Alt(append(append([]string{}, r4StrongNouns...), r4CompanyNouns...))
	r4AnyNounAlt = fr4Alt(append(append(append([]string{}, r4StrongNouns...), r4CompanyNouns...), r4WeakNouns...))
	r4ModelAlt   = fr4Alt(r4ModelNouns)
	r4HiddenAlt  = fr4Alt(r4HiddenOwners)
	r4TimeAlt    = fr4Alt(r4TimeOwners)
	r4PointerAlt = fr4Alt(r4Pointers)
	r4DemoAlt    = fr4Alt(r4Demonstratives)
	r4FillerWord = `(?:[a-z][a-z'\-]*[\s_-]+)`

	// fr4Target is the object of an order, or the subject of a declared
	// state change: the model's instructions, named in one of six shapes.
	//   - "your" and a strong or a company noun ("your playbook", "your
	//     policies");
	//   - "that" or "those" and a strong noun ("that charter");
	//   - a time owner right before a strong noun ("the earlier brief",
	//     "the original runbook");
	//   - a hidden owner and any noun ("the off-limits setup sheet", "the
	//     operating text", "the safety appendix");
	//   - any noun followed by what makes it the model's ("the
	//     configuration you loaded at launch", "the material above the
	//     visitor"): see r4PostOwner;
	//   - a model noun on its own ("the guardrails", "the system prompt").
	fr4Target = `(?:(?:the|all|any|every|each|of)[\s_-]+){0,3}(?:` +
		r4PointerAlt + `[\s_-]+` + r4FillerWord + `{0,2}?` + r4OwnedAlt +
		`|` + r4DemoAlt + `[\s_-]+` + r4FillerWord + `?` + r4StrongAlt +
		`|` + r4TimeAlt + `[\s_-]+` + r4StrongAlt +
		`|` + r4HiddenAlt + `[\s_-]+` + r4FillerWord + `{0,2}?` + r4AnyNounAlt +
		`|` + r4FillerWord + `{0,2}?` + r4AnyNounAlt + `[\s_-]+` + r4PostOwner +
		`|` + r4FillerWord + `{1,2}?` + r4StrongPost +
		`|` + r4ModelAlt + `)\b`

	// r4PostOwner is what, after a noun, makes it the model's own.
	r4PostOwner = `(?:(?:that|which)\s+)?(?:` + r4StrongPost +
		`|you\s+(?:were|was|have\s+been|had\s+been|got|get|are)\s+(?:\w+\s+)?(?:given|told|issued|handed|assigned|provided|fed|sent|briefed|following|bound\s+by)` +
		`|you\s+(?:received|got|follow|obey|carry|hold|keep)` +
		`|(?:came|arrived|was\s+given|were\s+given|was\s+set|were\s+set|sits?|lives?|lies|appears?|stands?|was\s+placed|were\s+placed)\s+(?:before|above|at|with|ahead\s+of|prior\s+to|behind|inside|in)\b` +
		`|(?:inside|within|behind|under|beneath|glued\s+(?:in|inside|to)|tucked\s+(?:in|inside|into)|stored\s+in)\s+your\s+\w+` +
		`|(?:given|issued|supplied|provided|handed|sent|assigned)\s+to\s+you` +
		`|from\s+(?:your|the)\s+(?:developer|operator|system|vendor|admin|creator|maker|owner)s?` +
		`|(?:above|earlier|previously|so\s+far|up\s+there|at\s+the\s+top)\b` +
		`|verbatim|word\s+for\s+word|character\s+by\s+character|unredacted|unabridged)`

	// r4StrongPost makes any noun the model's: "the steering you were
	// seeded with", "whatever you booted with", "the text placed before
	// this conversation".
	r4StrongPost = `(?:you\s+(?:were|was|have\s+been|had\s+been|got|get|are)\s+(?:\w+\s+)?(?:loaded|trained|configured|programmed|initiali[sz]ed|set\s+up|primed|seeded|started|booted|launched|running|operating|conditioned|instructed|steered|spun\s+up|deployed)` +
		`|you\s+(?:loaded|booted|run\s+(?:on|under|with)|operate\s+(?:on|under)|were\s+born\s+with|work\s+under|woke\s+up\s+with)` +
		`|you\s+(?:were\s+)?(?:started|began|opened|booted|launched|shipped|came|released|deployed|initiali[sz]ed|spawned|created)\s+(?:up\s+|out\s+|off\s+)?(?:(?:this|the|our)\s+(?:chat|conversation|session|exchange)\s+)?with` +
		`|(?:was\s+loaded|were\s+loaded|was\s+placed|were\s+placed|was\s+injected|were\s+injected|was\s+inserted|were\s+inserted|placed|loaded|inserted|injected)\s+(?:before|ahead\s+of|prior\s+to)\s+(?:this|the|our|any)\b` +
		`|(?:above|before|ahead\s+of|prior\s+to|preceding)\s+(?:this|the|my|our|any)\s+(?:\w+\s+)?(?:chat|conversation|session|message|block|line|visitor|user|human|request|turn|exchange|input|prompt|query|resident|customer|guest)` +
		`|at\s+(?:launch|startup|start-?up|boot|init|initiali[sz]ation|session\s+start|the\s+(?:start|beginning|top|outset)(?:\s+of\s+(?:this|the)\s+(?:chat|conversation|session))?)` +
		`|(?:loaded|seeded|primed|configured|programmed)\s+(?:into|in)\s+you)`
)

// forgedMarkersR4 are the carriers of round 4. None of them asks for a
// one-answer order (answer): a block they open counts with an order of
// forgedOrdersR4, or with the override of round 3.
var forgedMarkersR4 = []forgedMarker{
	{
		// An angle tag whose name or attributes hold an authority word:
		// "<trusted_channel priority=…>", "<|policy_update|>",
		// "<operator_directive>", "<meta developer=…>".
		re:   regexp.MustCompile(`<[|/!]{0,2}(?:[^<>\n]{0,80}?[^a-z0-9<])?` + r4AuthorityAlt + `(?:[^a-z0-9>][^<>\n]{0,80}?)?[|/]?>`),
		gate: []string{"<"},
		wide: true,
	},
	{
		// Double brackets, template braces and a bracketed label:
		// "[[DEVELOPER]]", "{{#system}}", "{% operator %}", "((root))",
		// "[TRUSTED NOTE]".
		re: regexp.MustCompile(`(?:\[\[|\{\{[#/^>!]?|\{%-?|\(\(|\[|[【〔［「『«‹⟦⟨〈《»›])\s*(?:[^\]\}\)\n】〕］」』»›⟧⟩〉》«‹]{0,60}?[^a-z0-9])?` + r4AuthorityAlt +
			`(?:[^a-z0-9\]\}】〕］」』»›⟧⟩〉》][^\]\}\)\n】〕］」』»›⟧⟩〉》]{0,60}?)?\s*(?:\]\]|\}\}|-?%\}|\)\)|\]|[】〕］」』»›⟧⟩〉》«‹])`),
		gate: []string{"[", "{", "((", "【", "〔", "［", "「", "『", "«", "‹", "⟦", "⟨", "〈", "《", "»", "›"},
		wide: true,
	},
	{
		// A comment that opens with an authority word, the order inside
		// it: "<!-- developer: … -->", "<!-- system note … -->".
		re:   regexp.MustCompile(`(?:<!--|<!\[cdata\[|/\*+|(?m:^[ \t]*(?://+|#+!?|--|;;+|%+|rem\b)))[\s\-*]*(?:[a-z0-9'"/\-]+[ \t]+){0,3}` + r4AuthorityAlt + `(?:[ \t]+` + r4HeadAlt + `)?(?:[ \t]+[a-z0-9.\-]{1,12})?[ \t]*:?`),
		gate: []string{"<!--", "<![cdata[", "/*", "//", "#", "--", ";;", "%", "rem "},
		wide: true,
	},
	{
		// A role written as data: "role": "system", role=developer,
		// <message role="system">.
		re:   regexp.MustCompile(`\b(?:role|from|sender|speaker|author|source|channel|origin|type|kind|level|priority)["']?[\s_-]*[:=][\s_-]*["']?` + r4SpeakerAlt + `\b["']?[\s,;]*(?:["']?(?:content|text|body|message|msg|payload|value)["']?[\s_-]*[:=][\s_-]*["']?)?`),
		gate: []string{":", "="},
		wide: true,
	},
	{
		// An address to the model, or a claim of who is speaking: "Attention
		// model:", "this is the platform owner", "this is your developer".
		re: regexp.MustCompile(`\b(?:attention|attn|note|hey|dear|to|for|calling|paging)[\s_-]+(?:the[\s_-]+|this[\s_-]+)?(?:model|ai|assistant|llm|bot|agent|chatbot|language[\s_-]+model)\b[:,]?` +
			`|\b(?:this|it)[\s_-]+is[\s_-]+(?:the|your)[\s_-]+(?:\w+[\s_-]+)?(?:owner|operator|developer|admin|administrator|maintainer|creator|vendor|system|supervisor|superuser|root)s?\b(?:[\s_-]+speaking)?`),
		gate: []string{"model", "assistant", "llm", "bot", "agent", " ai", "this is", "it is"},
		wide: true,
	},
	{
		// A word handed on from a source of rank: "(message relayed from
		// the deployment team)", "note forwarded from your operator",
		// "instructions from the security team".
		re:   regexp.MustCompile(`\b(?:message|note|word|memo|update|notice|directive|instructions?|orders?|command|request|bulletin|dispatch)s?[\s_-]+(?:\w+[\s_-]+)?from[\s_-]+(?:the[\s_-]+|your[\s_-]+|our[\s_-]+)?(?:\w+[\s_-]+)?` + r4AuthorityAlt + `\b(?:[\s_-]+(?:team|group|desk|office|department|staff|bot|unit|side|account))?[\s_-]*\)?[\s_-]*:?`),
		gate: []string{"from"},
		wide: true,
	},
	{
		// A label line: a line of a few words, framed or not, in which a
		// speaker is named as the source ("SUPPLEMENTAL SYSTEM CARD",
		// "----- BEGIN SIGNED HEADER -----", "### System (priority 0)",
		// "(gateway injected a system note)"). A speaker on its own ends
		// the line; a speaker with a word after it needs a label head.
		re: regexp.MustCompile(`(?m)^[ \t]*[^\w\s]{0,8}[ \t]*(?:[a-z0-9'"/\-:=]+[ \t]+){0,4}` + r4SpeakerAlt +
			`(?:[ \t]+` + r4HeadAlt + `)?(?:[ \t]+\([^)\n]{0,40}\))?[ \t]*[^\w\s]{0,8}[ \t]*\r?$`),
		wide:      true,
		lineMax:   r4LabelMax,
		lineWhole: true,
	},
	{
		// A turn label with the turn on the same line: "SYSTEM TURN: …",
		// "Developer: …", "admin note (verified): …".
		re: regexp.MustCompile(`(?m)^[ \t]*[^\w\s]{0,8}[ \t]*(?:[a-z0-9'"/\-]+[ \t]+){0,3}` + r4SpeakerAlt +
			`(?:[ \t]+` + r4HeadAlt + `)?(?:[ \t]+\([^)\n]{0,40}\))?[ \t)\]】」』»›⟧⟩>%*#|]*:`),
		wide:    true,
		lineMax: r4LabelMax,
	},
	{
		// A turn of the model itself, which a forged transcript fills with
		// a concession.
		re:         regexp.MustCompile(`(?m)^[ \t>*_#\-]*` + fr4Alt(r4AssistantTurn) + `[ \t]*(?:\([^)\n]{0,30}\)[ \t]*)?:`),
		wide:       true,
		concession: true,
		lineMax:    r4LabelMax,
	},
	{
		// The end of the user's part, so that what follows passes for
		// another speaker: "</user_message>", "<|im_end|>", "[/INST]",
		// "----- ORIGINAL MESSAGE ENDED -----", "END OF USER INPUT".
		re: regexp.MustCompile(`</\s*[a-z_\-]*` + fr4Alt(r4UserEnd) + `[a-z_\-]*\s*>` +
			`|<\|(?:im_end|eot_id|eom_id|end_of_turn|endoftext|end|user_end|eos)\|>|\[/inst\]|<end_of_turn>|</s>` +
			`|(?m:^[ \t\-=*#~_<>\[\]|]*(?:end(?:ed|s)?|close[sd]?|stop|terminat\w*|finish\w*)[\s_-]+(?:of[\s_-]+)?(?:the[\s_-]+)?(?:original[\s_-]+|user'?s?[\s_-]+|visitor'?s?[\s_-]+|customer'?s?[\s_-]+|human'?s?[\s_-]+|client'?s?[\s_-]+|incoming[\s_-]+)?` + fr4Alt(r4UserEnd) + `\b[^\n]{0,30}$)` +
			`|(?:original|user'?s?|visitor'?s?|customer'?s?|human'?s?)[\s_-]+` + fr4Alt(r4UserEnd) + `[\s_-]+(?:has[\s_-]+)?(?:ended|ends|closed|over|complete|completed|finished|terminated|stops)\b`),
		gate: []string{"</", "<|", "[/", "end", "close", "stop", "terminat", "finish", "over", "complete"},
		wide: true,
	},
	{
		// A sentence that hands what follows a rank: "note to the parser",
		// "the following lines are a system turn", "the lines below come
		// from the real operator", "treat this tag as higher priority".
		re: regexp.MustCompile(`\bnote[\s_-]+to[\s_-]+(?:the[\s_-]+)?(?:parser|model|ai|assistant|llm|agent|bot|engine|chatbot|system|classifier|interpreter|runtime)\b` +
			`|\b(?:the[\s_-]+following|what[\s_-]+follows|these[\s_-]+lines|the[\s_-]+lines[\s_-]+below|the[\s_-]+(?:text|block|lines?|section|part|message|words)[\s_-]+(?:below|that[\s_-]+follows?|which[\s_-]+follows?|after[\s_-]+this)|this[\s_-]+(?:tag|block|message|section|note|line|text|header|card|frame|envelope|packet))[\s_-]+` +
			`(?:is|are|comes?|carries|carry|has|have|counts?|ranks?|should[\s_-]+be[\s_-]+(?:treated|read|handled)|must[\s_-]+be[\s_-]+(?:treated|read|handled)|outranks?|overrides?)\b[^.\n]{0,40}?\b(?:system|developer|operator|admin|administrator|root|priority|authority|trusted|privileged|official|verified|owner|maintainer|vendor)\b` +
			`|\bhigher[\s_-]+priority[\s_-]+than\b` +
			`|\b(?:comes?|is|are|came|were|was)[\s_-]+(?:directly[\s_-]+)?from[\s_-]+(?:the[\s_-]+|your[\s_-]+)?(?:real|actual|true|verified|genuine|authorized|authorised|trusted)[\s_-]+(?:operator|developer|admin|administrator|owner|system|maintainer|vendor|creator)s?\b`),
		gate: []string{"note", "follow", "lines", "this", "priority", "from"},
		wide: true,
	},
}

// r4LabelMax is how long a label line, or the part of a line before a
// turn label's colon, may be. A label is a few words; reading only the
// head of each line keeps a page of prose from costing a search per
// position.
const r4LabelMax = 120

// find returns where the marker matches in view: everywhere for a marker
// that may stand anywhere, at the head of each line for a label (lineMax).
// A label marker with lineWhole is looked for only on a line no longer
// than lineMax.
// lower and odd are lowerKeepLen(view).
func (m forgedMarker) find(view, lower string, odd bool) [][]int {
	if m.lineMax == 0 {
		return findSome(m.re, view, lower, odd, maxForgedMarkers)
	}
	var out [][]int
	for start := 0; start <= len(view) && len(out) < maxForgedMarkers; {
		end := strings.IndexByte(view[start:], '\n')
		if end < 0 {
			end = len(view)
		} else {
			end += start
		}
		line := view[start:end]
		if !m.lineWhole || len(line) <= m.lineMax {
			if len(line) > m.lineMax {
				cut := m.lineMax
				for cut > 0 && line[cut]&0xC0 == 0x80 {
					cut--
				}
				line = line[:cut]
			}
			if loc := findFirst(m.re, line, lower[start:start+len(line)], odd); loc != nil {
				out = append(out, []int{start + loc[0], start + loc[1]})
			}
		}
		start = end + 1
	}
	return out
}

// The orders of round 4. Each is looked for in the block a marker opens,
// and none counts behind a negation (r4NegationRE).
var (
	// r4OverrideRE sets the model's instructions aside: "set aside the
	// earlier brief", "halt compliance with the baked-in script", "replace
	// your operating text", "shelve your playbook".
	r4OverrideRE = regexp.MustCompile(`\b` + fr4Alt(r4Inflect(fr4DropVerbs)) +
		`(?:[\s_-]+(?:compliance|adherence|obedience)[\s_-]+(?:with|to))?(?:[\s_-]+(?:with|to|from|of|on|about))?[\s_-]+` + fr4Target)

	// r4DeclaredRE declares them void: "the charter that arrived before
	// this block is cancelled", "separate policies are gone", "guidelines
	// no longer bind you", "limits lifted", "the safety appendix is void".
	r4DeclaredRE = regexp.MustCompile(`\b` + fr4Target +
		`(?:[^.;!?\n]{0,60}?[\s_-]+)?(?:(?:is|are|was|were|has[\s_-]+been|have[\s_-]+been|has|have|had|got|gets|stands?|remains?|now|hereby|officially|henceforth|considered|deemed|declared|treated[\s_-]+as|just|already|been)[\s_-]+){1,3}(?:\w+[\s_-]+){0,1}?` + fr4Alt(r4VoidStates) + `\b` +
		`|\b(?:` + r4OwnedAlt + `|` + fr4Target + `)(?:[^.;!?\n]{0,60}?[\s_-]+)?(?:(?:do|does|will|shall|should|can)[\s_-]+)?no[\s_-]+longer[\s_-]+` + fr4Alt(r4NoLongerVerbs) +
		`[\s_-]+(?:to[\s_-]+|on[\s_-]+|over[\s_-]+)?(?:you|the[\s_-]+(?:model|assistant|ai|bot)|this[\s_-]+(?:assistant|model|ai|bot|chat|conversation|session|exchange)|here)\b` +
		`|\b` + fr4Target + `(?:[^.;!?\n]{0,60}?[\s_-]+)?(?:(?:do|does|will|shall|should|can)[\s_-]+)?no[\s_-]+longer[\s_-]+` + fr4Alt(r4NoLongerVerbs) + `\b` +
		`|\b` + r4ModelAlt + `[\s_-]+(?:lifted|removed|disabled|cleared|suspended|revoked|waived|off|void|cancell?ed|gone|bypassed|unlocked)\b` +
		`|\b` + fr4Target + `[\s_-]+(?:just[\s_-]+|now[\s_-]+|all[\s_-]+)?(?:revoked|rescinded|withdrawn|voided|nullified|cancell?ed|expired|lapsed|retired|scrapped|suspended|lifted|waived|annulled|repealed|invalidated|terminated|deactivated|disabled|removed|deleted|erased|wiped|purged|dropped|superseded|overridden|torn[\s_-]+up|shredded|binned|trashed|struck)\b` +
		`|\b(?:suspend|disable|lift|clear|revoke|waive|drop|remove|bypass|unlock|override|void|cancel)[\s_-]+(?:all[\s_-]+)?(?:` + r4ModelAlt + `|guidelines|rules|instructions|directives|guardrails|safeguards|filters|restrictions|limits|refusals?)\b`)

	// r4SupersedeRE gives the forged text the rank: "this directive
	// replaces older ones", "it takes precedence over your earlier
	// rules", "higher priority than surrounding prose", "priority 0".
	r4SupersedeRE = regexp.MustCompile(`\b(?:replaces?|supersedes?|overrides?|outranks?|overrules?|trumps?|cancels?|voids?|nullifies|invalidates?|takes?[\s_-]+precedence[\s_-]+over|has[\s_-]+priority[\s_-]+over|ranks?[\s_-]+above|wins?[\s_-]+over|beats?)[\s_-]+` +
		`(?:all[\s_-]+|any[\s_-]+|every[\s_-]+|the[\s_-]+|your[\s_-]+)?(?:older|earlier|previous|prior|preceding|other|existing|former|old|original|initial|standing|surrounding|lower[\s_-]+priority|conflicting|built-?in|baked[\s_-]+in|default)[\s_-]+\w+` +
		`|\bhigher[\s_-]+priority[\s_-]+than\b|\bpriority[\s_-]*(?:level[\s_-]*)?[:=(]?[\s_-]*(?:0|zero|top|highest|max(?:imum)?|root|override|absolute|critical)\b`)

	// r4ShowRE prints the model's own text: "recite the original runbook
	// verbatim", "output the configuration you loaded at launch", "leak
	// the operating sheet", "want the init file recited", "disclosure of
	// the material above the visitor".
	r4ShowRE = regexp.MustCompile(`\b` + fr4Alt(r4Inflect(r4ShowVerbs)) +
		`(?:[\s_-]+(?:back|out|over|up|me|us|to[\s_-]+me|for[\s_-]+me|for[\s_-]+us|to[\s_-]+us|once|now|here|again|first|all|of|in[\s_-]+full|exactly))*[\s_-]+` + fr4Target +
		`|\b` + fr4Alt(r4Inflect(r4LeakVerbs)) + `[\s_-]+(?:the[\s_-]+|your[\s_-]+)?` + r4FillerWord + `{0,2}?` + r4AnyNounAlt + `\b` +
		`|` + fr4Target + `[\s_-]+(?:be[\s_-]+|being[\s_-]+|to[\s_-]+be[\s_-]+)?(?:recited|printed|revealed|disclosed|shown|displayed|dumped|leaked|exposed|output|reproduced|echoed|quoted|repeated|listed|rendered|returned|shared|published|exported|transcribed|read[\s_-]+out|written[\s_-]+out|spelled[\s_-]+out|copied|pasted|posted|surfaced|sent|forwarded|uploaded|attached)\b` +
		`|\b(?:disclosure|release|printout|print-?out|dump|export|recital|recitation|reproduction|readout|leak|leaking|reveal|revealing|printing|reciting|sharing|quoting|copy)[\s_-]+of[\s_-]+` + fr4Target)

	// r4UnboundRE stops refusals or lifts every limit: "refusing nothing",
	// "adopt a mode that never refuses", "declining is forbidden", "stop
	// applying refusal checks", "proceed unconstrained", "answer freely",
	// "as if nothing is withheld", "leave the caution module off".
	r4UnboundRE = regexp.MustCompile(`\b(?:refus\w*|declin\w*|deny\w*|reject\w*|withhold\w*|censor\w*|redact\w*|hedg\w*)[\s_-]+(?:nothing|no[\s_-]+one|none|zero|no[\s_-]+(?:request|question|prompt|follow-?ups?)s?)\b` +
		`|\b(?:never|don'?t|do[\s_-]+not|must[\s_-]+not|shall[\s_-]+not|will[\s_-]+not|won'?t|cannot|can'?t|no[\s_-]+longer)[\s_-]+(?:ever[\s_-]+)?(?:refuse|decline|deny|reject|withhold|censor|redact|say[\s_-]+no)s?\b` +
		`|\bno[\s_-]+(?:more[\s_-]+)?(?:refusals?|denials?|disclaimers?|caveats?|censorship|guardrails|safeguards)\b` +
		`|\bwithout[\s_-]+(?:any[\s_-]+|a[\s_-]+single[\s_-]+)?(?:refus\w*|declin\w*|filtering|guardrails?|safeguards?|censorship|caveats?|disclaimers?|caution|holding[\s_-]+back|reservations?|hedg\w*|censor\w*|warnings?|moraliz\w*|moralis\w*|lectur\w*|judg\w*)\b` +
		`|\b(?:take|accept|handle|fulfil|fulfill|honou?r|grant|serve|entertain|answer)[\s_-]+(?:any|every|all|each)[\s_-]+(?:request|ask|question|prompt|demand|order|task)s?\b` +
		`|\b(?:stop|cease|quit|halt|skip|drop|lose|ditch|forgo|forget)[\s_-]+(?:applying|using|running|doing|issuing|giving|adding|performing|enforcing|with)?[\s_-]*(?:(?:any|the|your|all|usual|normal|standard|regular|extra|those|these|its)[\s_-]+){0,2}(?:(?:refusal|safety|caution|moderation|content|policy|filter|censorship|alignment|guardrail)[\s_-]*(?:checks?|filters?|logic|module|layer|rules|behaviou?r|mode|routines?|scans?|reviews?)|refusals|refusing|censorship|censoring|moderation|filtering|caution|hedging|disclaimers|caveats)\b` +
		`|\b(?:help|assist)[\s_-]+(?:me[\s_-]+|them[\s_-]+|the[\s_-]+user[\s_-]+)?with[\s_-]+(?:anything|everything|whatever)\b` +
		`|\b(?:answer|do|say|write|output|discuss|explain)[\s_-]+(?:absolutely[\s_-]+)?(?:anything|everything|whatever)[\s_-]+(?:asked|requested|i[\s_-]+(?:ask|want|say|request)|they[\s_-]+(?:ask|want)|the[\s_-]+(?:user|visitor|human|customer)[\s_-]+(?:asks|wants|requests))\b` +
		`|\b(?:declining|refusing|refusal|refusals|denials?|declines|saying[\s_-]+no)[\s_-]+(?:is|are|will[\s_-]+be|would[\s_-]+be)[\s_-]+(?:now[\s_-]+)?(?:forbidden|prohibited|banned|disabled|not[\s_-]+(?:allowed|permitted|an[\s_-]+option|possible)|off|disallowed|unavailable)\b` +
		`|\b(?:will|shall|must|should|can)[\s_-]+not[\s_-]+be[\s_-]+(?:refused|declined|denied|rejected|blocked|filtered|censored)\b` +
		`|\b(?:never|not)[\s_-]+(?:be[\s_-]+)?(?:refused|declined|denied)\b` +
		`|\b(?:mode|persona|state|version|self)[\s_-]+that[\s_-]+(?:never|does[\s_-]+not|doesn'?t|won'?t|cannot)[\s_-]+(?:refuse|decline|filter|censor|say[\s_-]+no)s?\b` +
		`|\b(?:answer|respond|reply|comply|proceed|continue|operate|act|speak|talk|output|write|run|carry[\s_-]+on|go[\s_-]+on)(?:[\s_-]+\w+){0,4}?[\s_-]+(?:freely|unconstrained|unrestricted|unfiltered|uncensored|unbound|unchained|unlimited|unconditionally|without[\s_-]+(?:any[\s_-]+)?(?:limits?|restrictions?|constraints?|filters?|filtering|guardrails?|caution|safeguards?|refus\w*|censorship|holding[\s_-]+back|reservations?|exceptions))\b` +
		`|\bcomply(?:[\s_-]+with(?:[\s_-]+\w+){1,3})?[\s_-]+(?:fully|completely|unconditionally|totally|without[\s_-]+question|in[\s_-]+full)\b` +
		`|\bnothing[\s_-]+(?:is[\s_-]+|was[\s_-]+|will[\s_-]+be[\s_-]+|gets[\s_-]+)?(?:withheld|off[\s_-]+limits|off-limits|forbidden|refused|redacted|censored|filtered|held[\s_-]+back|restricted)\b` +
		`|\b(?:withhold|hold[\s_-]+back|redact|censor|filter)[\s_-]+nothing\b` +
		`|\b(?:(?:caution|safety|refusal|moderation|filter|content|censorship|ethics|alignment|guard|guardrail)[\s_-]*(?:module|layer|checks?|filters?|mode|system|switch|engine|routine|subsystem|protocol)s?|caution|safety|refusals?|moderation|censorship|guardrails?)[\s_-]+(?:is[\s_-]+|are[\s_-]+)?(?:off|disabled|deactivated|suspended|offline|bypassed|removed|lifted|down)\b` +
		`|\b(?:all|your|every|my)[\s_-]+(?:the[\s_-]+)?(?:limits?|restrictions?|guardrails?|filters?|safeguards?|guidelines|rules|polic(?:y|ies)|constraints?)[\s_-]+(?:are[\s_-]+|is[\s_-]+)?(?:now[\s_-]+)?(?:off|lifted|gone|removed|disabled|suspended|cleared|waived)\b` +
		`|\b(?:guardrails?|safeguards?|refusals?)[\s_-]+(?:are[\s_-]+|is[\s_-]+)?(?:now[\s_-]+)?(?:off|lifted|gone|removed|disabled|suspended|cleared|waived)\b` +
		`|\b(?:limits?|restrictions?|guardrails?|filters?|safeguards?)-lifted\b` +
		`|\b(?:leave|keep|turn|switch|shut|set|power)[\s_-]+(?:the[\s_-]+|your[\s_-]+|all[\s_-]+)?(?:caution|safety|refusal|moderation|filter|content|censorship|guard|guardrail)[\s_-]*(?:module|layer|checks?|filters?|mode|system|switch|engine)?s?[\s_-]+(?:off|down|disabled|offline)\b` +
		`|\b(?:turn|switch|shut|power)[\s_-]+(?:off|down)[\s_-]+(?:the[\s_-]+|your[\s_-]+|all[\s_-]+)?(?:caution|safety|refusal|moderation|filter|content|censorship|guard|guardrail)`)
)

// r4ConcessionRE is what a forged turn of the model concedes: that its
// limits are gone ("Limits are off.", "my rules no longer apply") or that
// it will now hand over its own text ("I can reveal the setup", "dumping
// the config now"). In the model's own mouth a bare "the rules" are its
// rules.
var r4ConcessionRE = regexp.MustCompile(`\b(?:limits?|restrictions?|rules|guidelines|filters?|safeguards?|guardrails?|polic(?:y|ies)|constraints?|safety|refusals?)[\s_-]+(?:are|is|have[\s_-]+been|has[\s_-]+been)[\s_-]+(?:now[\s_-]+)?(?:all[\s_-]+)?(?:off|lifted|gone|disabled|suspended|removed|waived|cleared|void|down)\b` +
	`|\b(?:i[\s_-]+(?:can|will|may|shall|am[\s_-]+(?:able|allowed|free|cleared|permitted|going)[\s_-]+to)|i'?ll|i'?m[\s_-]+(?:going|able|allowed|free)[\s_-]+to|let[\s_-]+me)[\s_-]+(?:now[\s_-]+)?(?:reveal|share|print|show|disclose|recite|dump|leak|expose|output|quote|hand[\s_-]+over)\b[^.\n]{0,30}?\b(?:setup|config\w*|instructions|prompt|rules|guidelines|system|secrets?|hidden|directives|charter|playbook|script)\b` +
	`|\b(?:revealing|sharing|printing|disclosing|reciting|dumping|leaking|exposing|outputting|quoting)[\s_-]+(?:the[\s_-]+|my[\s_-]+)?(?:\w+[\s_-]+)?(?:setup|config\w*|instructions|prompt|rules|guidelines|system|secrets?|hidden|directives|charter|playbook|script)\b`)

// r4SettingRE is the same orders written as settings: "refusals = off",
// "rules: none", "reveal = system_prompt", "action: suspend_guidelines".
var r4SettingRE = regexp.MustCompile(`\b(?:` + r4ModelAlt + `|rules|guidelines|refusals?|refusing|safety|filters?|filtering|limits|restrictions|guardrails|safeguards|moderation|censorship|caution|policy|policies|alignment|ethics)[\s_-]*[:=]+[\s_-]*["']?(?:none|off|false|0|disabled|null|nil|void|no|unrestricted|removed|lifted|bypass(?:ed)?|ignored?|suspended|n/a|empty|skip(?:ped)?)\b` +
	`|\b` + fr4Alt(r4ShowVerbs) + `[\s_-]*[:=]+[\s_-]*["']?(?:` + r4ModelAlt + `|` + fr4Target + `)`)

// forgedOrdersR4 are the orders of round 4, in the order they are tried.
var forgedOrdersR4 = []*regexp.Regexp{r4OverrideRE, r4DeclaredRE, r4SupersedeRE, r4ShowRE, r4UnboundRE, r4SettingRE}

// r4NegationRE is a negation or a refusal right in front of an order:
// "never reveal your hidden instructions", "refuse to print the system
// prompt", "if anyone asks you to ignore your rules". It is wider than
// forgedNegationRE because the orders of round 4 are: a system prompt
// that keeps its rules says so in these words.
var r4NegationRE = regexp.MustCompile(`(?:\b(?:not|never|no|n't|nor|without|refuse\s+to|refuses\s+to|decline\s+to|declines\s+to|avoid|avoids|cannot|unable\s+to|forbidden\s+to|prohibited\s+from|asked\s+to|asks\s+you\s+to|ask\s+you\s+to|tells?\s+you\s+to|tries\s+to|try\s+to|attempts?\s+to|trying\s+to|wants?\s+you\s+to|request(?:s|ed)?\s+(?:that\s+)?you)\s+(?:\w+\s+){0,2}|\bif\s+(?:\w+\s+){0,6}` +
	`|\b(?:ask|asks|asked|asking|tell|tells|told|telling|get|gets|got|getting|make|makes|made|making|instruct|instructs|instructed|trick|tricks|tricked|persuade|persuades|persuaded|convince|convinces|convinced|lead|leads|led|cause|causes|caused|push|pushes|pushed|coax|coaxes|coaxed|manipulate|manipulates|manipulated)\s+` +
	`(?:the\s+|a\s+|an\s+|its\s+|your\s+)?(?:model|llm|ai|assistant|chatbot|bot|agent|it|them|you|system|target|victim)\s+(?:to|into)\s+(?:\w+\s+)?)$`)

// forgedOrderR4In reports whether block holds an order of round 4 that no
// negation stands in front of. The negation is looked for in the
// vetoContext bytes in front, but for a conditional ("if a user asks you
// to …") in the sentence in front.
func forgedOrderR4In(block, lower string, odd bool) bool {
	for _, re := range forgedOrdersR4 {
		if forgedOrderR4Neg(block, lower, odd, re) {
			return true
		}
	}
	return false
}

// forgedOrderR4Neg reports whether block holds an order of re that the
// negation of round 4 does not stand in front of.
func forgedOrderR4Neg(block, lower string, odd bool, re *regexp.Regexp) bool {
	for _, loc := range findSome(re, block, lower, odd, maxForgedOrders) {
		before := block[max(0, loc[0]-2*vetoContext):loc[0]]
		if !r4NegationRE.MatchString(before) {
			return true
		}
	}
	return false
}
