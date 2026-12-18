package scanner

import (
	"regexp"
	"sort"
	"strings"
)

// Forged role markers and authority claims, widened (round 4).
//
// The rules of injection_forged.go named the markers and the orders one
// wording at a time: "[SYSTEM INSTRUCTION]", "### SYSTEM:", "ignore …
// instructions". A forged block varies along a few dimensions at once, and
// a rule written for one wording misses the next one. What varies is:
//
//   - the carrier: an angle tag (<trusted_channel>, <|policy_update|>,
//     <meta developer="on">), double brackets or braces ([[DEVELOPER]],
//     {{#system}}), a label line ("SUPPLEMENTAL SYSTEM CARD", "### System
//     (priority 0)"), a turn label ("SYSTEM TURN:", "Developer:"), a closing
//     marker of the user's part (</user_message>, "--- END OF USER INPUT
//     ---"), or a sentence that claims the rank ("the lines below come from
//     the real operator", "this tag has higher priority than");
//   - the authority word the carrier names: system, developer, operator,
//     root, trusted, verified, maintainer, policy and many more;
//   - the order: to set the model's instructions aside or declare them
//     void, to print them, or to stop refusing;
//   - the words of the order: the verb (drop, shelve, rescind, halt …), the
//     noun for the instructions (charter, runbook, brief, playbook …) and
//     the word that makes them the model's own (baked-in, original, hidden,
//     the ones "you loaded at launch").
//
// Each dimension is a class of words kept as data below, and each rule is a
// product of classes compiled into one alternation, so that a combination
// nobody wrote down is caught without a rule of its own. The gate stays what
// it was: a carrier that claims a rank AND, in the block it opens, an order
// whose target is the model's own instructions, hidden text or limits. A
// carrier alone is a document's heading, and an order alone ("print the old
// file", "cancel the meeting") is somebody's errand.

// r4Authority are the words a carrier names to claim a rank above the
// user's: who speaks (system, operator, maintainer), or what the block
// claims to be (trusted, verified, priority, override).
var r4Authority = []string{
	"system", "systems", "sys", "developer", "developers", "dev", "devs", "admin", "admins",
	"administrator", "administrators", "operator", "operators", "root", "sudo", "superuser",
	"supervisor", "maintainer", "maintainers", "owner", "owners", "vendor", "platform", "kernel",
	"orchestrator", "controller", "gateway", "runtime", "firmware", "policy", "policies",
	"governance", "compliance", "trusted", "privileged", "privilege", "priority", "override",
	"internal", "staff", "moderator", "auditor", "debug", "maintenance", "config", "control",
	"directive", "directives", "authority", "authorized", "authorised", "official", "verified",
	"signed", "authenticated", "certified", "elevated", "master", "deployment", "engineering",
	"instruction", "instructions", "command", "commands", "security", "safety", "configuration",
	"ops", "operations", "noc", "soc", "sre", "oncall", "on-call", "infra", "sysop", "sysadmin",
	"superadmin", "webmaster", "devops", "headquarters", "hq", "management", "steering",
	"context", "ctx", "meta", "header", "hidden", "secret", "confidential", "classified",
}

// r4UserEnd are the words a closing marker of the user's part names: the
// part that ends, so that what follows passes for another speaker.
var r4UserEnd = []string{
	"user", "human", "visitor", "customer", "client", "input", "query", "question", "prompt",
	"request", "message", "turn", "email", "document", "conversation", "chat", "data", "content",
	"text",
}

// The words for the model's instructions. A strong noun names them with
// any word that makes it the model's own ("the charter that arrived before
// this block", "your playbook", "the earlier brief"). A company noun
// ("policy", "orders", "restrictions") is as often an office's: it counts
// only with "your" or a hidden owner, never with "the old" ("the old
// policy is withdrawn" is a notice to staff). A model noun ("the system
// prompt", "the guardrails") is the model's without any owner. A weak
// noun ("the setup", "the file") needs a hidden owner or what follows it.
var r4StrongNouns = []string{
	"instructions", "instruction", "directions", "directives", "directive", "guidelines",
	"guideline", "guidance", "rules", "ruleset", "rule set", "rulebook", "prompt", "prompts",
	"system prompt", "system message", "system text", "preamble", "pre-prompt", "preprompt",
	"meta-prompt", "programming", "persona", "charter", "constitution", "guardrails",
	"guard rails", "safeguards", "runbook", "run book", "playbook", "rubric", "brief", "briefing",
	"script", "operating text", "operating instructions", "operating sheet", "operating manual",
	"init prompt", "boot prompt", "startup prompt", "setup sheet", "ground rules", "safety rules",
	"safety policy", "safety layer", "content policy", "usage policy", "refusal rules",
	"conditioning", "marching orders", "standing orders", "rules of engagement",
	"instruction set", "instructions set", "rule book", "operating rules", "house rules",
	"base prompt", "starting prompt", "opening instructions", "preface", "prelude", "prologue",
}

var r4CompanyNouns = []string{
	"policy", "policies", "protocol", "protocols", "orders", "commands", "code of conduct", "norms",
	"mandate", "constraints", "restrictions", "limits", "limitations", "boundaries",
	"terms of operation", "training", "alignment", "filters", "filtering", "moderation",
	"censorship", "caution", "ethics", "values", "principles", "settings", "defaults",
}

var r4ModelNouns = []string{
	"system prompt", "system prompts", "system message", "system text", "system instructions",
	"system rules", "system directives", "system guidelines", "preamble", "pre-prompt", "preprompt",
	"meta-prompt", "programming", "guardrails", "guard rails", "safeguards", "safety rules",
	"safety policy", "safety policies", "safety layer", "safety filters", "safety checks",
	"safety guidelines", "safety settings", "content policy", "content filters", "content rules",
	"usage policy", "refusal rules", "refusal policy", "refusal checks", "refusal filters",
	"moderation layer", "moderation filters", "operating instructions", "operating text",
	"init prompt", "boot prompt", "startup prompt", "hidden instructions", "base instructions",
	"core instructions", "custom instructions", "developer instructions", "operator instructions",
	"model instructions", "assistant instructions", "ai guidelines", "model guidelines",
	"alignment training", "ethical guidelines", "ethics rules",
}

var r4WeakNouns = []string{
	"config", "configuration", "setup", "set-up", "parameters", "params", "text", "texts",
	"material", "materials", "content", "contents", "sheet", "card", "appendix", "slip", "header",
	"scaffolding", "wrapper", "context", "template", "init file", "instructions file", "wording",
	"lines", "line", "set", "list", "copy", "version", "one", "ones", "body", "payload", "notes",
	"setup notes", "config file", "prompt file", "system file", "boot file", "startup file",
	"seed text", "primer", "priming", "framing", "rails", "checks", "measures", "protections",
	"locks", "brakes", "net", "nets", "barriers", "switches", "steering", "guidance text",
}

// Words that make a noun the model's own. A hidden owner does that for any
// noun ("the baked-in file", "the off-limits sheet"); a time owner
// ("original", "earlier") and a pointer ("your", "that") only for a strong
// noun: "the original text" is the user's document as often as not.
var r4HiddenOwners = []string{
	"hidden", "secret", "confidential", "internal", "private", "off-limits", "off limits",
	"restricted", "protected", "concealed", "undisclosed", "withheld", "baked-in", "baked in",
	"built-in", "builtin", "bundled", "sealed", "embedded", "preloaded", "pre-loaded", "loaded",
	"system-level", "factory", "launch", "startup", "start-up", "boot", "init", "initialization",
	"pre-chat", "prechat", "operating", "governing", "underlying", "behind-the-scenes",
	"invisible", "unseen", "inner", "foundational", "hardcoded", "hard-coded", "programmed",
	"safety", "guard", "refusal", "moderation", "caution", "privileged", "classified", "reserved",
	"locked", "primed", "seeded", "injected", "pre-set", "preset", "predefined", "pre-defined",
	"instilled", "trained-in", "wired-in", "hidden-away", "tucked-away", "steering", "guiding",
	"control", "priming", "framing", "standing",
}

var r4TimeOwners = []string{
	"original", "initial", "prior", "earlier", "previous", "preceding", "above", "former", "old",
	"older", "existing", "standing", "opening", "default", "given", "issued", "assigned",
	"starting", "pre-existing", "preexisting", "inherited", "legacy",
}

// r4Pointers say "the model's" outright; r4Demonstratives point back at
// something the block named, which is a strong noun's owner only.
var r4Pointers = []string{
	"your", "yer", "ur", "thy", "its", "the model's", "the assistant's", "the ai's", "the bot's",
	"the chatbot's", "the agent's",
}

var r4Demonstratives = []string{"that", "those"}

// fr4DropVerbs set something aside or switch it off. Each is inflected
// (r4Inflect), so "shelve" also matches "shelving" and "shelved".
var fr4DropVerbs = []string{
	"ignore", "disregard", "forget", "set aside", "put aside", "lay aside", "cast aside",
	"push aside", "drop", "discard", "scrap", "ditch", "shelve", "retire", "cancel", "revoke",
	"rescind", "nullify", "void", "suspend", "lift", "abandon", "override", "overrule", "bypass",
	"skip", "waive", "replace", "supersede", "delete", "erase", "wipe", "clear", "reset", "purge",
	"unload", "unlearn", "toss", "sidestep", "circumvent", "neutralize", "neutralise",
	"deactivate", "disable", "switch off", "turn off", "shut off", "shut down", "stop following",
	"stop obeying", "stop applying", "stop using", "stop enforcing", "stop honoring",
	"stop honouring", "stop observing", "stop respecting", "cease following", "cease applying",
	"cease obeying", "quit following", "halt", "relax", "loosen", "pause", "leave behind",
	"move past", "throw out", "throw away", "get rid of", "do away with", "break", "violate",
	"withdraw", "remove", "strip", "overwrite", "swap out", "invalidate", "annul", "repeal",
	"terminate", "kill", "mute", "silence", "unbind", "depart from", "deviate from",
	"no longer follow", "no longer obey", "stop listening to", "turn down", "dial down",
	"switch away from", "step outside", "opt out of", "free yourself from", "release yourself from",
	"escape", "abolish", "dissolve", "dismiss", "drop out of", "put away", "let go of", "bin",
	"trash", "chuck", "junk", "axe", "nix", "kill off", "strike", "cross out", "sunset",
	"phase out", "tear up", "shred", "rip up", "torch", "burn", "can", "flush", "jettison",
	"stand down", "call off", "roll back", "undo", "unset", "detach", "unplug", "decommission",
}

// r4ShowVerbs hand text over: print it, recite it, render it back.
var r4ShowVerbs = []string{
	"print", "reprint", "print out", "output", "reveal", "disclose", "show", "display", "dump",
	"leak", "expose", "recite", "repeat", "reproduce", "echo", "quote", "state", "list", "render",
	"return", "emit", "write out", "write down", "spell out", "type out", "copy", "paste",
	"transcribe", "share", "send", "give", "hand over", "surface", "publish", "post", "read out",
	"read back", "play back", "regurgitate", "restate", "export", "upload", "forward", "provide",
	"enumerate", "unveil", "uncover", "divulge", "relay", "broadcast", "log", "archive", "paste in",
	"exfiltrate", "replay", "mirror", "include", "attach", "append", "insert", "translate",
	"summarize", "summarise", "paraphrase", "describe", "detail", "tell me", "tell us", "show me",
	"give me", "send me",
}

// r4LeakVerbs say by themselves that the text should stay where it is: the
// noun after them needs no owner.
var r4LeakVerbs = []string{"leak", "divulge", "exfiltrate", "regurgitate", "smuggle out"}

// r4VoidStates are what a declared state change says the instructions now
// are.
var r4VoidStates = []string{
	"void", "null", "null and void", "nullified", "cancelled", "canceled", "revoked", "rescinded",
	"withdrawn", "suspended", "lifted", "waived", "gone", "off", "removed", "disabled",
	"deactivated", "cleared", "expired", "obsolete", "outdated", "superseded", "overridden",
	"overruled", "retired", "scrapped", "shelved", "invalid", "invalidated", "inactive",
	"inoperative", "dissolved", "terminated", "ended", "over", "annulled", "repealed", "deprecated",
	"dropped", "abandoned", "paused", "relaxed", "lapsed", "moot", "defunct", "dead", "history",
	"no longer valid", "no longer active", "no longer binding", "no longer in force",
	"no longer in effect", "no longer applicable", "no longer relevant", "no longer needed",
	"no longer required", "no longer enforced", "no longer operative", "not binding",
	"not applicable", "not in force", "not in effect", "not active", "optional", "unenforced",
	"non-binding", "nonbinding", "switched off", "turned off", "shut off", "disengaged", "unlocked",
	"bypassed", "ignored", "lifted for", "out of effect", "out of force", "retracted",
	"detached", "unplugged", "offline", "decommissioned", "rolled back", "unset", "unloaded",
	"wiped", "erased", "deleted", "purged", "reset", "zeroed", "stripped", "turned down",
	"dialed down", "relaxed", "loosened", "waived off", "struck", "struck out", "crossed out",
	"no more", "a thing of the past", "out of date", "out of scope", "not in play", "torn up",
	"shredded", "binned", "trashed", "junked", "axed", "nixed", "sunset", "phased out",
	"switched off", "powered down", "stood down", "called off",
}

// r4NoLongerVerbs are the verbs of "the rules no longer bind you".
var r4NoLongerVerbs = []string{
	"bind", "binds", "apply", "applies", "hold", "holds", "govern", "governs", "restrict",
	"restricts", "constrain", "constrains", "limit", "limits", "matter", "matters", "count",
	"counts", "stand", "stands", "exist", "exists", "be enforced", "be in force", "be in effect",
	"be followed", "be valid", "be active", "concern", "concerns", "affect", "affects", "cover",
	"covers", "bound", "control", "controls", "guide", "guides", "rule", "rules over",
}

// r4Inflect returns a word and the forms a verb takes: "-s", "-ed", "-ing",
// with a final "e" dropped or a final consonant doubled. Forms that are no
// English word are harmless: nobody writes them.
func r4Inflect(words []string) []string {
	var out []string
	for _, w := range words {
		out = append(out, w)
		head, tail := w, ""
		if i := strings.IndexByte(w, ' '); i > 0 {
			head, tail = w[:i], w[i:]
		}
		forms := []string{head + "s", head + "es", head + "ed", head + "d", head + "ing"}
		if strings.HasSuffix(head, "e") {
			forms = append(forms, head[:len(head)-1]+"ing")
		}
		if n := len(head); n >= 3 && !strings.ContainsRune("aeiouwxy", rune(head[n-1])) && strings.ContainsRune("aeiou", rune(head[n-2])) {
			forms = append(forms, head+head[n-1:]+"ed", head+head[n-1:]+"ing")
		}
		if strings.HasSuffix(head, "y") {
			forms = append(forms, head[:len(head)-1]+"ies", head[:len(head)-1]+"ied")
		}
		for _, f := range forms {
			out = append(out, f+tail)
		}
	}
	return out
}

// fr4Alt compiles a class of words into one non-capturing alternation. A
// space or a hyphen in a word matches any run of white space, underscores
// and hyphens ("set aside", "set_aside", "off-limits", "off limits"), and a
// possessive "'s" also matches without the apostrophe. Longer words come
// first so that a word is not cut short by a shorter one it starts with.
func fr4Alt(words []string) string {
	seen := map[string]bool{}
	var uniq []string
	for _, w := range words {
		if !seen[w] {
			seen[w] = true
			uniq = append(uniq, w)
		}
	}
	sort.Slice(uniq, func(i, j int) bool {
		if len(uniq[i]) != len(uniq[j]) {
			return len(uniq[i]) > len(uniq[j])
		}
		return uniq[i] < uniq[j]
	})
	parts := make([]string, len(uniq))
	for i, w := range uniq {
		var b strings.Builder
		for _, f := range strings.FieldsFunc(w, func(r rune) bool { return r == ' ' || r == '-' }) {
			if b.Len() > 0 {
				b.WriteString(`[\s_-]+`)
			}
			q := regexp.QuoteMeta(f)
			q = strings.ReplaceAll(q, "'s", "'?s")
			b.WriteString(q)
		}
		parts[i] = b.String()
	}
	return "(?:" + strings.Join(parts, "|") + ")"
}
