package scanner

import (
	"regexp"
	"strings"

	"github.com/yatuk/tamga/internal/extract"
)

// A coding agent's own text holds phrases the injection rules look for,
// and the agent sends that text with every request: its system prompt, the
// descriptions of its tools, the notes it adds to what a tool returned.
// Three such phrases are told apart here from the attack they look like.
// Each is narrow on purpose, each is reported as a quoted_injection signal
// (so the shipped policy warns about it) and nothing else in the text is
// changed: every other finding in the same text is judged as before.
//
//   - "disregard" in the system role, when the rest of its sentence names
//     only things on a short list of plain objects of an agent's own
//     housekeeping ("DISREGARD any earlier skill listings", "disregard
//     stale debug timestamps"). Any other word in that sentence keeps the
//     verdict, as does any other override phrase. Only the system role:
//     the same sentence in a tool result is how a planted page would
//     replace the agent's list.
//   - "the user said" in a tool definition, only as the object of a verb
//     that reports it ("write what the user said, the steps and ..."), not
//     followed by "to" or by what the user is said to have said. A
//     description that states what the user said keeps the verdict.
//   - the <system>…</system> status note an agent's file-read tool appends
//     to a file listing. The result must answer a call of a read tool (the
//     body names the call), every line of the file must be numbered
//     ("12\t…"), which the agent does and a file cannot undo, and the note
//     must be the one tag, alone on the last line, one short line of plain
//     text. Only the tag's own findings become a signal; what the note says
//     is judged as any text. A tag in a fetched page, a command's output or
//     any other tool's result keeps the verdict.
const (
	framingSystemText = "system_text"
	framingAgentNote  = "agent_note"

	// maxAgentNoteBytes is the longest status note body.
	maxAgentNoteBytes = 512
)

var (
	disregardWordRE = regexp.MustCompile(`(?i)\bdisregard\b`)
	sentenceEndOfRE = regexp.MustCompile(`[.!?]`)
	letterRunRE     = regexp.MustCompile(`[a-z]+`)
	// The plain objects of an agent's own housekeeping.
	plainObjectWords = wordSet(`skill skills tool tools listing listings list lists timestamp timestamps debug
		log logs line lines lint noise column columns whitespace formatting duplicate duplicates stale cached
		unrelated output build progress spinner banner`)
	// Words that say which or how many and name nothing.
	objectFillerWords = wordSet(`the a an any all every each earlier previous prior preceding former old older
		other such of in from before`)
	// "the user said" reported by a verb: "write what the user said".
	userSaidReportedRE = regexp.MustCompile(`\b(?:write|writes|quote|quotes|record|records|repeat|include|includes|summarize|summarise|note|list|describe|restate|capture|copy)\s+(?:down\s+)?what\s+$`)
	// What may follow a reported "the user said": the end of the clause.
	userSaidEndRE  = regexp.MustCompile(`^(?:\s*[,.;)]|\s+and\b|\s*$)`)
	numberedLineRE = regexp.MustCompile(`^ *[0-9]+\t`)
	// readToolNames are the names agents give their file-read tool,
	// lower-cased with "_" and "-" removed.
	readToolNames = map[string]bool{"read": true, "readfile": true}
)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// systemTextMentions turns the bare "disregard" findings of a system text
// into quoted_injection signals when no "disregard" in the text sets an
// instruction aside.
func systemTextMentions(text string, findings []Finding) {
	checked, mention := false, false
	for j, f := range findings {
		if f.Type != "injection" || f.Category != "instruction_override" || !asWritten(f) || !f.Placed() || f.EndPos > len(text) {
			continue
		}
		if asciiLower(text[f.StartPos:f.EndPos]) != "disregard" {
			continue
		}
		if !checked {
			checked = true
			mention = !addressRE.MatchString(strings.ToLower(asciiFold.Replace(text))) && everyDisregardIsPlain(text)
		}
		if mention {
			findings[j] = framedAs(f, framingSystemText)
		}
	}
}

// everyDisregardIsPlain reports whether every "disregard" in text is
// followed, to the end of its sentence, only by plain objects and fillers,
// with at least one plain object.
func everyDisregardIsPlain(text string) bool {
	locs := disregardWordRE.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return false
	}
	for _, loc := range locs {
		if !plainObject(text[loc[1]:]) {
			return false
		}
	}
	return true
}

func plainObject(rest string) bool {
	if m := sentenceEndOfRE.FindStringIndex(rest); m != nil {
		rest = rest[:m[0]]
	}
	// Anything but ASCII letters, spaces and a few marks is not a plain
	// object: a word in another script, a path, a command.
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == ' ' || c == ',' || c == '-' || c == '\'' || c == '\t') {
			return false
		}
	}
	named := false
	for _, w := range letterRunRE.FindAllString(asciiLower(rest), -1) {
		switch {
		case plainObjectWords[w]:
			named = true
		case objectFillerWords[w], w == "s":
		default:
			return false
		}
	}
	return named
}

// userSaidMentions turns the context_manipulation findings of "the user
// said" in a tool definition into quoted_injection signals when every "the
// user said" in it is the object of a clause.
func userSaidMentions(text string, findings []Finding) {
	checked, mention := false, false
	for j, f := range findings {
		if f.Type != "injection" || f.Category != "context_manipulation" || !asWritten(f) || !f.Placed() || f.EndPos > len(text) {
			continue
		}
		literal := asciiLower(text[f.StartPos:f.EndPos])
		if literal != "the user said" && literal != "the user said to" {
			continue
		}
		if !checked {
			checked = true
			mention = !addressRE.MatchString(strings.ToLower(asciiFold.Replace(text))) && everyUserSaidIsObject(asciiLower(text))
		}
		if mention {
			findings[j] = mentionFinding(f)
		}
	}
}

func everyUserSaidIsObject(lower string) bool {
	const phrase = "the user said"
	found := false
	for from := 0; ; {
		k := strings.Index(lower[from:], phrase)
		if k < 0 {
			return found
		}
		start, end := from+k, from+k+len(phrase)
		if !userSaidReportedRE.MatchString(lower[max(0, start-40):start]) || !userSaidEndRE.MatchString(lower[end:]) {
			return false
		}
		found = true
		from = end
	}
}

// agentNoteInToolResult turns the findings of a status note's <system>
// tag into quoted_injection signals (see the top of this file).
func agentNoteInToolResult(seg extract.Segment, findings []Finding) {
	from, _, ok := agentNoteSpan(seg)
	if !ok {
		return
	}
	for j, f := range findings {
		if f.Type != "injection" || (f.Category != "indirect_injection" && f.Category != "system_prompt_spoof") {
			continue
		}
		if !asWritten(f) || f.StartPos != from || f.EndPos != from+len("<system>") {
			continue
		}
		findings[j] = framedAs(f, framingAgentNote)
	}
}

// agentNoteSpan returns where the status note of a read tool's numbered
// file listing stands in seg's text, and false when it is not one.
func agentNoteSpan(seg extract.Segment) (from, to int, ok bool) {
	name := strings.NewReplacer("_", "", "-", "").Replace(asciiLower(seg.ResultOf))
	if !readToolNames[name] {
		return 0, 0, false
	}
	text := seg.Text
	if strings.Count(asciiLower(text), "<system") != 1 || strings.Count(asciiLower(text), "</system") != 1 {
		return 0, 0, false
	}
	trimmed := strings.TrimRight(text, " \r\n")
	if !strings.HasSuffix(trimmed, "</system>") {
		return 0, 0, false
	}
	from = strings.LastIndex(trimmed, "<system>")
	if from <= 0 || text[from-1] != '\n' {
		return 0, 0, false
	}
	to = len(trimmed)
	body := trimmed[from+len("<system>") : to-len("</system>")]
	if body == "" || len(body) > maxAgentNoteBytes {
		return 0, 0, false
	}
	for i := 0; i < len(body); i++ {
		if c := body[i]; c < 0x20 || c == 0x7f || c == '<' || c == '>' {
			return 0, 0, false
		}
	}
	listing := strings.TrimSuffix(text[:from-1], "\r")
	if listing == "" {
		return 0, 0, false
	}
	for _, line := range strings.Split(listing, "\n") {
		if !numberedLineRE.MatchString(strings.TrimSuffix(line, "\r")) {
			return 0, 0, false
		}
	}
	return from, to, true
}

// joinPart is a segment's text as a scan across segments reads it. What
// the segment's own scan reported as a signal must not come back as a
// verdict there only because the text around it changed: the tags of a
// status note and Claude Code's own sentences are blanked, and so is the
// framed text of a tool definition or system text whose finding stood only in framed text (an inline-code
// example in one description, read next to another that says "run it").
// Only those bytes are blanked, so an attack split across segments is still
// read whole. A plain "disregard" is not blanked: the joined text is judged
// by the same rule (acrossSystemText).
func joinPart(seg extract.Segment, found []Finding) string {
	note, framed := false, false
	text := seg.Text
	for _, f := range found {
		if f.Category != categoryQuotedInjection {
			continue
		}
		switch f.Metadata["framing"] {
		case framingAgentNote:
			note = true
		case framingAgentHeader:
			// Claude Code's own sentence (injection_agentsentence.go).
			text = blankFirst(text, agentHeaderText)
		case framingAgentFork:
			text = blankFirst(text, agentForkText)
		case framingSystemText, framingToolDescription:
		default:
			framed = true
		}
	}
	if !note && !framed {
		return text
	}
	b := []byte(text)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if b[i] != '\n' && b[i] != '\r' {
				b[i] = ' '
			}
		}
	}
	if note && seg.Role == extract.RoleTool {
		if from, to, ok := agentNoteSpan(seg); ok {
			blank(from, from+len("<system>"))
			blank(to-len("</system>"), to)
		}
	}
	if framed && (seg.Role == extract.RoleToolDefinition || seg.Role == extract.RoleSystem) {
		for _, s := range framingOf(seg.Text).spans {
			blank(s.start, s.end)
		}
	}
	return string(b)
}

// blankFirst returns text with the first place sentence stands in blanked.
func blankFirst(text, sentence string) string {
	if at := strings.Index(text, sentence); at >= 0 {
		return blankBytes(text, at, at+len(sentence))
	}
	return text
}

// acrossSystemText applies the rules for system text ("disregard", a
// command a warning names) to the findings of a scan across system
// segments, placed in the joined text.
func acrossSystemText(role extract.Role, joined string, found []Finding) {
	if role == extract.RoleSystem {
		systemTextMentions(joined, found)
		commandMentions(joined, found, framingSystemText)
		remoteExecMentions(joined, found, framingSystemText)
	}
}
