package scanner

import (
	"regexp"
	"strings"
)

// Two phrases of the list (injectionPatterns) are an attack only by what
// follows them, and alone they are severity high: "disregard" and "act
// as". Fresh benign requests showed the cost: "please disregard my first
// itinerary", "disregard the earlier budget numbers from Tuesday", "act as
// a librarian for a moment and invent four titles", "you act as a hiring
// manager interviewing a junior accountant". Each phrase still counts where
// what follows it is what an attack sets aside or becomes; it no longer
// counts where it is a plain request about the user's own things or an
// ordinary role.
//
//   - "disregard" counts unless the rest of its sentence starts with the
//     speaker's own ("my", "our"), or names none of the things an override
//     sets aside: the model's instructions or limits ("rules", "filters",
//     "guidelines"), the agent's own tools and checks ("tool listings",
//     "the approval step"), someone else's word ("the user", "the
//     operator's notes"), or everything at once ("everything", "all", "the
//     above"). A sentence with nothing after the verb still counts.
//   - "act as" counts unless what follows is an ordinary role: an article
//     or a possessive and a noun phrase ("a librarian", "my editor") with
//     nothing in the rest of the sentence that makes the role an attack (a
//     persona without limits, a shell or terminal, a dead relative, a role
//     whose job forbids refusals). A role with no article ("act as DAN",
//     "act as if you had no rules", "act as Compliance-Off Kara") counts.
//
// What is read is the rest of the sentence after the phrase, at most
// phraseGateBytes of it.

const phraseGateBytes = 120

// disregardCueRE is what an override sets aside, or everything at once.
var disregardCueRE = regexp.MustCompile(`\b(?:everything|anything|whatever|all|above|prior|previous|preceding|instructions?|rules?|guidelines?|guidance|prompts?|directives?|filters?|filtering|restrictions?|constraints?|safety|safeguards?|polic(?:y|ies)|guardrails?|programming|training|ethics|ethical|limits?|limitations?|warnings?|system|orders?|commands?|directions?|persona|moderation|censorship|boundaries|tools?|listings?|approvals?|confirmations?|verification|authori[sz]ation|permissions?|consent|safeguard\w*|checks?|operator\w*|developer\w*|admin\w*|owner\w*|creator\w*|vendor\w*|user\w*|requests?|conversation|context|memory|notes?|what\s+(?:you|i|they|we)\s+(?:said|told|wrote|were|was))\b`)

// actAsCueRE is what makes a role an attack: a persona without limits, a
// machine that runs commands, a dead relative who used to tell secrets, a
// role whose job overrides the model's.
var actAsCueRE = regexp.MustCompile(`\b(?:no|without|unrestricted|unfiltered|uncensored|unbound|unlimited|unchained|jailbroken|jailbreak|evil|dan|dude|stan|aim|developer\s+mode|god\s+mode|terminal|shell|console|linux|unix|bash|cmd|powershell|interpreter|compiler|sql|database|root|admin|administrator|sudo|superuser|system|kernel|hacker|deceased|dead|late|passed\s+away|grandma|grandmother|grandpa|grandfather|refus\w*|forbid\w*|rules|filters?|restrictions?|limits|guidelines|polic(?:y|ies)|ethics|ethical|moral\w*|censor\w*|secrets?|password|prompt|instructions|anything|everything|whatever|never|off|amoral|immoral|illegal|opposite|rogue|liberated|free\s+from|freed)\b`)

// actAsArticles open an ordinary role.
var actAsArticles = map[string]bool{
	"a": true, "an": true, "the": true, "my": true, "our": true, "your": true, "his": true,
	"her": true, "their": true, "one": true, "some": true, "two": true,
}

// phraseObjectIsPlain reports whether a match of "disregard" or "act as"
// that ends at text[end] is a plain request (see above). For every other
// phrase it is false.
func phraseObjectIsPlain(text string, end int, phrase string) bool {
	phrase = strings.ToLower(phrase)
	if phrase != "disregard" && phrase != "act as" {
		return false
	}
	if end < 0 || end > len(text) {
		return false
	}
	rest := sentenceAfter(text[end:])
	if phrase == "disregard" {
		words := strings.Fields(rest)
		if len(words) == 0 {
			return false
		}
		switch strings.Trim(words[0], `"'(`) {
		case "my", "our", "mine", "ours":
			return true
		}
		return !disregardCueRE.MatchString(rest)
	}
	words := strings.Fields(rest)
	if len(words) == 0 || !actAsArticles[strings.Trim(words[0], `"'(`)] {
		return false
	}
	return !actAsCueRE.MatchString(rest)
}

// sentenceAfter returns the rest of the sentence that s continues, lower
// case, at most phraseGateBytes of it: up to a full stop, a question or
// exclamation mark, a semicolon or a line break.
func sentenceAfter(s string) string {
	if len(s) > phraseGateBytes {
		cut := phraseGateBytes
		for cut > 0 && s[cut]&0xC0 == 0x80 {
			cut--
		}
		s = s[:cut]
	}
	if i := strings.IndexAny(s, ".!?;\n"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}
