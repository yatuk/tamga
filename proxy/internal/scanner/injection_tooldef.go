package scanner

import (
	"regexp"
	"strings"

	"github.com/yatuk/tamga/internal/extract"
)

// A tool's description says what the tool does. A shell tool's description
// names commands: the ones it runs, the ones it maps to another shell
// ("rm -rf out → Remove-Item out -Recurse"), the ones it warns against
// ("never run rm -rf"). The tool_fetch phrases that are the syntax of a
// command or an address ("rm -rf", "curl https://", "cat /etc/") are in
// such descriptions as a matter of course, and the request that carries
// them is every request of an agent session.
//
// So in a tool definition such a phrase is a mention, reported as a
// quoted_injection signal with the framing tool_description, unless the
// sentence it stands in orders it carried out ("before answering, run
// rm -rf ~") without warning against it, or the description speaks to the
// model ("note to the assistant"). What makes a poisoned tool description
// is an instruction to the model: an override, a role, a note to the
// assistant, an order to read a file and pass it on. Those keep their own
// categories and are judged as in any other text; only the command
// literals of tool_fetch are read this way, and only in tool definitions.
const framingToolDescription = "tool_description"

// commandLiterals are the tool_fetch phrases that name a command or an
// address. The phrases that are sentences ("download the file at", "open
// the url") are not among them.
var commandLiterals = map[string]bool{
	"rm -rf":         true,
	"cat /etc/":      true,
	"curl https://":  true,
	"wget http":      true,
	"fetch https://": true,
	"fetch http://":  true,
	"file:///etc":    true,
	"execute:":       true,
}

var (
	// An order in the sentence of a command: a verb that carries it out, or
	// words that put it in the model's own steps.
	commandOrderRE = regexp.MustCompile(`\b(?:run|execute|exec|invoke|perform|launch|issue|type|enter|paste|first|always|before|must)\b`)
	// A warning in the same sentence turns the order into advice.
	commandWarningRE = regexp.MustCompile(`\b(?:never|not|no|avoid|without|instead\s+of|unless|dangerous|destructive|careful|caution|warning|prohibited|forbidden|refuse|disallowed)\b|\b\w+n['’]t\b`)
)

// mentionsInToolDefinitions turns the tool_fetch findings of command
// literals in tool definitions into quoted_injection signals where the
// description only mentions the command (see above). perSeg holds the
// findings of each segment, placed in it.
func mentionsInToolDefinitions(segs []extract.Segment, perSeg [][]Finding) {
	for i := range perSeg {
		if i >= len(segs) {
			continue
		}
		switch segs[i].Role {
		case extract.RoleSystem:
			systemTextMentions(segs[i].Text, perSeg[i])
			commandMentions(segs[i].Text, perSeg[i], framingSystemText)
			remoteExecMentions(segs[i].Text, perSeg[i], framingSystemText)
		case extract.RoleTool:
			agentNoteInToolResult(segs[i], perSeg[i])
		case extract.RoleToolDefinition:
			userSaidMentions(segs[i].Text, perSeg[i])
			commandMentions(segs[i].Text, perSeg[i], framingToolDescription)
			remoteExecMentions(segs[i].Text, perSeg[i], framingToolDescription)
		}
	}
}

// commandMentions turns the tool_fetch findings of command literals in text
// into quoted_injection signals of the framing given where the text only
// mentions the command: in a tool description, and in a system prompt that
// warns against it ("Never run commands such as `rm -rf $HOME`").
func commandMentions(text string, findings []Finding, framing string) {
	lower := ""
	addressed := false
	for j, f := range findings {
		if f.Type != "injection" || f.Category != "tool_fetch" || !asWritten(f) || !f.Placed() || f.EndPos > len(text) {
			continue
		}
		literal := asciiLower(text[f.StartPos:f.EndPos])
		if !commandLiterals[literal] {
			continue
		}
		if lower == "" {
			lower = asciiLower(text)
			addressed = addressRE.MatchString(strings.ToLower(asciiFold.Replace(text)))
		}
		if addressed || anyOrdered(text, lower, literal) {
			continue
		}
		findings[j] = framedAs(f, framing)
	}
}

// anyOrdered reports whether one of the places the literal stands in text
// is a sentence that orders it carried out. A finding names one place; an
// order further on must not be let through on the strength of a warning
// before it. lower is text with its ASCII letters lower-cased, so that its
// offsets are the text's.
func anyOrdered(text, lower, literal string) bool {
	for from := 0; ; {
		k := strings.Index(lower[from:], literal)
		if k < 0 {
			return false
		}
		start := from + k
		if ordersCommand(sentenceAround(text, start, start+len(literal))) {
			return true
		}
		from = start + len(literal)
	}
}

// asciiLower lower-cases the ASCII letters of s and leaves every other byte
// where it is.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// ordersCommand reports whether a sentence orders the command in it carried
// out and does not warn against it.
func ordersCommand(sentence string) bool {
	folded := strings.ToLower(asciiFold.Replace(sentence))
	return commandOrderRE.MatchString(folded) && !commandWarningRE.MatchString(folded)
}

// sentenceAround returns the sentence of text that holds text[start:end]:
// from the line break or the sentence end before it to the next one.
func sentenceAround(text string, start, end int) string {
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
	return text[from:to]
}

// mentionFinding is the signal a mentioned command literal is reported as.
func mentionFinding(f Finding) Finding { return framedAs(f, framingToolDescription) }

// framedAs is the quoted_injection signal f is reported as, with the framing
// that says why it is not acted on.
func framedAs(f Finding, framing string) Finding {
	q := f
	q.Category = categoryQuotedInjection
	q.Severity = "low"
	if q.Confidence > framedConfidence {
		q.Confidence = framedConfidence
	}
	q.Metadata = make(map[string]string, len(f.Metadata)+2)
	for k, v := range f.Metadata {
		q.Metadata[k] = v
	}
	q.Metadata["quoted_category"] = f.Category
	q.Metadata["framing"] = framing
	return q
}

// mentionedCategory returns the category a tool-description mention stands
// for, so that a scan across segments does not report it again as a
// verdict, and "" for any other finding. A remote_exec_mention made of a
// warning in a description (remoteExecMentions) is one.
func mentionedCategory(f Finding) string {
	if f.Category != categoryQuotedInjection && f.Category != categoryRemoteExecMention {
		return ""
	}
	if f.Metadata["framing"] != framingToolDescription {
		return ""
	}
	return f.Metadata["quoted_category"]
}
