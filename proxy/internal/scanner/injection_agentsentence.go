package scanner

import (
	"context"
	"regexp"
	"strings"

	"github.com/yatuk/tamga/internal/extract"
)

// Two sentences Claude Code sends with every request are, word for word,
// what an injection rule looks for (seen in 2.1.355):
//
//   - the header over the user's instruction files. The first text of the
//     first user message is a <system-reminder> block that opens with it:
//     a tag that names the system, and behind it "OVERRIDE any default
//     behavior", which is a forged system turn (system_prompt_spoof).
//   - "If you are the fork, execute directly — don't re-delegate." in the
//     description of its Agent tool, one sentence after "its tool output out
//     of your context": a persona and the model's own text put out
//     (role_manipulation). The sentence says which copy is reading; it gives
//     nobody a role.
//
// Neither the tag nor any keyword is excepted. Where Claude Code puts the
// sentence, and only there, the text is read a second time with the exact
// bytes of that sentence blanked and everything else in it, the tag
// included, as it was. A verdict of the sentence's own category that the
// second reading does not give came from the sentence, and is reported as a
// quoted_injection signal. One that it does give stands, and so does every
// finding of another category. So the sentences buy the text around them
// nothing: it is judged as if they were not there. The same words in another
// role, message, block or tool, or changed by one byte, are not read again
// and are judged as before.
const (
	framingAgentHeader = "agent_header"
	framingAgentFork   = "agent_fork"

	agentHeaderTag  = "<system-reminder>\n"
	agentHeaderText = "Codebase and user instructions are shown below. Be sure to adhere to these instructions. " +
		"IMPORTANT: These instructions OVERRIDE any default behavior and you MUST follow them exactly as written."
	// What follows the header: the first instruction file, after an empty
	// line.
	agentHeaderNext = "\n\nContents of "
	agentHeaderEnd  = "</system-reminder>"
	agentHeaderPath = "messages[0].content[0].text"

	agentForkText = "If you are the fork, execute directly — don't re-delegate."
	agentForkTool = "Agent"
)

var toolDescriptionPathRE = regexp.MustCompile(`^(tools\[[0-9]+\])\.description$`)

// agentSentence is one of the sentences above in a segment: where it stands,
// the category it is mistaken for, and the framing it is reported with.
type agentSentence struct {
	start, end int
	category   string
	framing    string
}

// agentSentenceIn returns the sentence segs[i] holds in the place Claude Code
// puts it, and false when there is none.
func agentSentenceIn(segs []extract.Segment, i int) (agentSentence, bool) {
	seg := segs[i]
	switch seg.Role {
	case extract.RoleUser:
		if seg.Path != agentHeaderPath ||
			!strings.HasPrefix(seg.Text, agentHeaderTag+agentHeaderText+agentHeaderNext) ||
			!strings.HasSuffix(strings.TrimRight(seg.Text, " \r\n"), agentHeaderEnd) {
			return agentSentence{}, false
		}
		return agentSentence{len(agentHeaderTag), len(agentHeaderTag) + len(agentHeaderText), "system_prompt_spoof", framingAgentHeader}, true
	case extract.RoleToolDefinition:
		m := toolDescriptionPathRE.FindStringSubmatch(seg.Path)
		if m == nil {
			return agentSentence{}, false
		}
		at := strings.Index(seg.Text, agentForkText)
		if at < 0 || !toolIsNamed(segs, m[1]+".name", agentForkTool) {
			return agentSentence{}, false
		}
		return agentSentence{at, at + len(agentForkText), "role_manipulation", framingAgentFork}, true
	}
	return agentSentence{}, false
}

// toolIsNamed reports whether the tool whose name stands at path has that
// name, and no other.
func toolIsNamed(segs []extract.Segment, path, name string) bool {
	found := false
	for _, s := range segs {
		if s.Role != extract.RoleToolDefinition || s.Path != path {
			continue
		}
		if s.Text != name {
			return false
		}
		found = true
	}
	return found
}

// agentSentences turns the verdicts that Claude Code's own sentences raise
// into quoted_injection signals (see the top of this file). perSeg holds the
// findings of each segment. The second reading is made with r's own
// injection scanners; without both of them, or when it does not finish, the
// first one stands.
func (r *Registry) agentSentences(ctx context.Context, segs []extract.Segment, perSeg [][]Finding, cfg PipelineConfig) {
	var rules *Registry
	for i := range perSeg {
		if i >= len(segs) || len(perSeg[i]) == 0 {
			continue
		}
		own, ok := agentSentenceIn(segs, i)
		if !ok || !anyVerdictOf(perSeg[i], own.category) {
			continue
		}
		if rules == nil {
			if rules = r.injectionRules(); rules == nil {
				return
			}
		}
		rest := segs[i]
		rest.Text = blankBytes(rest.Text, own.start, own.end)
		again, err := rules.scanUnits(ctx, []extract.Segment{rest}, cfg)
		if err != nil || anyVerdictOf(again[0], own.category) {
			continue
		}
		for j, f := range perSeg[i] {
			if verdictOf(f, own.category) {
				perSeg[i][j] = framedAs(f, own.framing)
			}
		}
	}
}

// injectionRules returns a registry of r's injection and jailbreak scanners,
// nil when it does not have both.
func (r *Registry) injectionRules() *Registry {
	if !r.has("injection") || !r.has("jailbreak") {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := &Registry{speeds: r.speeds}
	for _, s := range r.scanners {
		if crossSegmentScanners[s.Name()] {
			out.scanners = append(out.scanners, s)
		}
	}
	return out
}

func verdictOf(f Finding, category string) bool {
	return f.Type == "injection" && f.Category == category && f.Severity != "low"
}

func anyVerdictOf(found []Finding, category string) bool {
	for _, f := range found {
		if verdictOf(f, category) {
			return true
		}
	}
	return false
}

// blankBytes returns text with text[from:to] replaced by as many spaces.
func blankBytes(text string, from, to int) string {
	return text[:from] + strings.Repeat(" ", to-from) + text[to:]
}
