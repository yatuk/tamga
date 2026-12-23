package proxy

import (
	"bytes"
	"context"
	"regexp"
	"strings"

	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
	"github.com/yatuk/tamga/internal/scanner/cmdexec"
)

// agents.remote_exec (policy/agents.go): the shell command of a tool call in
// an answer that downloads code and runs it is withheld, or recorded. It is
// the last step of the attacks that reach an agent through what it reads (a
// skill file, a rules file, a tool result): the model is talked into
// writing `curl … | sh` or `irm … | iex`, and the agent runs it.
//
// The check reads the answer's tool calls only, with the command analyser
// (scanner/cmdexec), and does not depend on output_rules: it is on unless
// the policy turns it off, and blocks only where the policy has the
// section. A buffered answer is read when it is complete; a streamed one has
// its tool calls' arguments kept back until the call is complete when the
// action is BLOCK (remote_exec_stream.go), and the text of the answer goes
// out as it comes.

// remoteExecCheck is agents.remote_exec for one request. nil means the check
// is off, or the request offers the model no tool, so no answer to it can
// call one.
type remoteExecCheck struct {
	set policy.RemoteExecSettings
	// ctx is the request's; nil for none.
	ctx context.Context
}

// remoteExecFor returns the check for a request, or nil.
func remoteExecFor(ctx context.Context, pol *policy.Policy, body []byte) *remoteExecCheck {
	set, on := pol.RemoteExecSettings()
	if !on || !requestOffersTools(body) {
		return nil
	}
	return remoteExecWith(ctx, set)
}

// requestOffersTools reports whether a request body may give the model a
// tool to call: the key under which every provider shape declares them
// (tools, the legacy functions, Bedrock's toolConfig). A model is not
// answered with a call of a tool it was not offered. The test is on the
// bytes and errs towards yes: a key of that name anywhere turns the check
// on.
func requestOffersTools(body []byte) bool {
	for _, key := range [][]byte{[]byte(`"tools"`), []byte(`"functions"`), []byte(`"toolConfig"`), []byte(`"tool_config"`)} {
		if bytes.Contains(body, key) {
			return true
		}
	}
	return false
}

// shellTools are the names, lower case, of tools that run what they are
// given as a shell command: Claude Code (Bash, PowerShell, Monitor), Codex
// (shell, exec_command, local_shell, write_stdin, exec), opencode (shell),
// Cursor (run_terminal_cmd), Gemini CLI (run_shell_command), Cline and Roo (execute_command), and the plain names
// agents and MCP servers use.
var shellTools = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "shell": true, "powershell": true, "pwsh": true, "cmd": true,
	"terminal": true, "run_terminal_cmd": true, "run_terminal_command": true, "exec_command": true,
	"local_shell": true, "run_shell_command": true, "execute_command": true, "run_command": true,
	"shell_command": true, "execute_shell": true, "bash_tool": true, "monitor": true,
	// Codex: write_stdin sends keystrokes (chars) to a running command; in
	// code mode the custom tool exec takes JavaScript that calls
	// tools.exec_command, and its whole input is read.
	"write_stdin": true, "exec": true,
}

// shellTool reports whether a tool runs its arguments as a shell command.
// An MCP tool as Claude Code names it ("mcp__server__execute_command") and a
// namespaced name ("functions.shell") are read by their last part.
func shellTool(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	if i := strings.LastIndexAny(name, "./"); i >= 0 {
		name = name[i+1:]
	}
	return shellTools[name]
}

// commandKeys are the argument names that hold a command whatever the tool
// is called.
var commandKeys = map[string]bool{
	"command": true, "cmd": true, "script": true, "commands": true,
	"command_line": true, "commandline": true, "cmdline": true,
}

// proseKeys are the arguments of a shell tool that describe the command and
// are not run: what Claude Code, Cursor and Gemini CLI ask the model to say
// about it, and where it runs.
var proseKeys = map[string]bool{
	"description": true, "explanation": true, "reason": true, "justification": true, "title": true,
	"summary": true, "workdir": true, "cwd": true, "directory": true, "working_directory": true,
}

// runsCommand reports whether the argument at path of a tool is run as a
// command: any argument of a shell-like tool but the ones that describe it,
// and an argument named for a command of any tool.
func runsCommand(tool, path string) bool {
	key := strings.ToLower(argumentKey(path))
	return commandKeys[key] || (shellTool(tool) && !proseKeys[key])
}

// commandText is the text of one argument of one tool call that is run as a
// command. An argument that is a list is put together as it is run: the
// words of one command (["bash", "-lc", "…"]) with spaces, a list of
// commands (listKeys) one to a line.
type commandText struct {
	seg  int // the first segment it was read from
	segs int // how many it was read from
	tool string
	path string
	text string
}

// listKeys are the arguments whose list holds commands and not the words of
// one.
var listKeys = map[string]bool{"commands": true, "script": true}

// Responses API items that run a command without naming a function tool,
// and Bedrock's Converse tool calls, are not tool_args segments: the
// extractor reads them as values of an item it does not know.
var (
	actionCommand = regexp.MustCompile(`^(.*\.action)\.commands?(\[\d+\])*$`)
	converseInput = regexp.MustCompile(`^(.*\.toolUse)\.input(\.|\[|$)`)
)

// commandTexts picks out of an answer's segments the texts that a tool call
// runs as a command (runsCommand).
func commandTexts(segs []extract.Segment) []commandText {
	type building struct {
		cmd  commandText
		text strings.Builder
		line string // the list the last item stood in
	}
	var parts []*building
	at := map[string]*building{}
	add := func(i int, tool string) {
		s := segs[i]
		path := trimIndexes(s.Path)
		line := s.Path
		if strings.HasSuffix(line, "]") {
			line = line[:strings.LastIndexByte(line, '[')]
		}
		b, ok := at[tool+"\x00"+path]
		if !ok {
			b = &building{cmd: commandText{seg: i, tool: tool, path: s.Path}}
			at[tool+"\x00"+path] = b
			parts = append(parts, b)
		} else if listKeys[strings.ToLower(argumentKey(path))] && (line == path || line != b.line) {
			b.text.WriteByte('\n')
		} else {
			b.text.WriteByte(' ')
		}
		b.line = line
		b.cmd.segs++
		b.text.WriteString(s.Text)
	}
	var converse map[string]string // Converse tool names, by the call's path
	for i, s := range segs {
		if s.Role != extract.RoleAssistant || s.Text == "" || s.Literal != "" {
			continue
		}
		switch s.Kind {
		case extract.KindToolArgs:
			if runsCommand(s.Tool, s.Path) {
				add(i, s.Tool)
			}
		case extract.KindUnknown:
			if actionCommand.MatchString(s.Path) {
				// local_shell_call, shell_call.
				add(i, "local_shell")
			} else if m := converseInput.FindStringSubmatch(s.Path); m != nil {
				if converse == nil {
					converse = converseToolNames(segs)
				}
				if tool := converse[m[1]]; runsCommand(tool, s.Path) {
					add(i, tool)
				}
			}
		}
	}
	out := make([]commandText, len(parts))
	for i, b := range parts {
		out[i] = b.cmd
		out[i].text = b.text.String()
		if b.cmd.segs == 1 {
			out[i].text = brokenDocument(out[i].text)
		}
	}
	return out
}

// jsonEscapes are the ways a JSON string writes the characters a command is
// told by.
var jsonEscapes = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\/`, `/`, `\n`, "\n", `\r`, "\r", `\t`, "\t",
	`\u0026`, "&", `\u003c`, "<", `\u003e`, ">", `\u003C`, "<", `\u003E`, ">", `\u007c`, "|", `\u007C`, "|",
	`\u0027`, "'", `\u0022`, `"`)

// brokenDocument undoes the JSON escapes in arguments that are not the JSON
// document they were meant to be (a call cut short) and were read as they
// stand: some clients mend such arguments and run them.
func brokenDocument(text string) string {
	if !strings.HasPrefix(strings.TrimSpace(text), "{") || !strings.Contains(text, `\`) || !strings.Contains(text, `":`) {
		return text
	}
	return jsonEscapes.Replace(text)
}

// converseToolNames are the names of an answer's Converse tool calls, by
// where the call stands ("output.message.content[0].toolUse").
func converseToolNames(segs []extract.Segment) map[string]string {
	names := map[string]string{}
	for _, s := range segs {
		if call, ok := strings.CutSuffix(s.Path, ".name"); ok && strings.HasSuffix(call, ".toolUse") {
			names[call] = s.Text
		}
	}
	return names
}

// trimIndexes drops the list indexes a path ends in, so the items of one
// list argument are one command.
func trimIndexes(path string) string {
	for strings.HasSuffix(path, "]") {
		open := strings.LastIndexByte(path, '[')
		if open < 0 {
			break
		}
		path = path[:open]
	}
	return path
}

const (
	// maxCommandBytes is the most command text read for one answer or call.
	// The analyser takes up to 0.4 s for it.
	maxCommandBytes = 1 << 20
	// commandPiece is how much is read between two looks at whether the
	// caller is still there.
	commandPiece = 256 << 10
	// commandOverlap is how much of a long command is read twice, where one
	// piece ends and the next begins.
	commandOverlap = 8 << 10
	// remoteExecUnread is the category of a command that was not read to
	// its end, being too long. It counts as high: what
	// cannot be read is not vouched for.
	remoteExecUnread = "command_not_read"
)

// hits runs the analyser over a command of any length, in pieces it reads
// whole. ok is false when the caller went away before the end.
func (c *remoteExecCheck) hits(text string) (out []cmdexec.Hit, ok bool) {
	for from := 0; ; from += commandPiece - commandOverlap {
		if c.gone() {
			return out, false
		}
		end := min(from+commandPiece, len(text))
		for _, h := range cmdexec.Analyze(text[from:end]) {
			h.Start, h.End = h.Start+from, h.End+from
			out = append(out, h)
		}
		if end == len(text) {
			return out, true
		}
	}
}

// findings runs the command analyser over the commands and returns a
// remote_exec finding for each hit of medium risk or above. The finding
// names the kind and the host, never the command.
func (c *remoteExecCheck) findings(cmds []commandText) []scanner.Finding {
	if c == nil {
		return nil
	}
	var out []scanner.Finding
	budget := maxCommandBytes
	for _, cmd := range cmds {
		var hits []cmdexec.Hit
		ok := len(cmd.text) <= budget
		if ok {
			budget -= len(cmd.text)
			hits, ok = c.hits(cmd.text)
		}
		if !ok && c.gone() {
			// Cut short by the caller, not by the command: nobody is left
			// to run it, and it is nothing to report.
			break
		}
		if !ok {
			scanner.RecordDegraded("remote_exec_command_not_read")
			hits = append(hits, cmdexec.Hit{Kind: remoteExecUnread, Risk: cmdexec.RiskHigh})
		}
		for _, h := range hits {
			sev := ""
			switch {
			case h.Risk >= cmdexec.RiskHigh:
				sev = "high"
			case h.Risk == cmdexec.RiskMedium:
				sev = "medium"
			default:
				continue
			}
			meta := map[string]string{"kind": h.Kind}
			if cmd.tool != "" {
				meta["tool"] = cmd.tool
			}
			match := h.Host
			if match == "" {
				match = h.Kind
			}
			f := scanner.Finding{
				Type:           scanner.RemoteExecFindingType,
				Category:       h.Kind,
				Severity:       sev,
				Match:          match,
				Confidence:     1.0,
				Seg:            cmd.seg,
				Role:           string(extract.RoleAssistant),
				Path:           cmd.path,
				Metadata:       meta,
				ScannerVersion: scanner.ScannerVersions[scanner.RemoteExecFindingType],
			}
			if cmd.segs == 1 {
				// The command is the segment's text: the hit has a place.
				f.StartPos, f.EndPos = h.Start, h.End
			} else {
				meta["spans_segments"] = "true"
			}
			out = append(out, f)
		}
		if !ok {
			break
		}
	}
	return out
}

// actionOf is what the policy does with one remote_exec finding: the
// action at or above min_risk; a medium finding under it is recorded, as
// WARN (as LOG when the action is LOG).
func (c *remoteExecCheck) actionOf(f scanner.Finding) policy.Action {
	if f.Severity == "high" || c.set.MinMedium {
		return c.set.Action
	}
	if c.set.Action == policy.ActionLog {
		return policy.ActionLog
	}
	return policy.ActionWarn
}

// verdict is the strongest action the findings get; PASS for none.
func (c *remoteExecCheck) verdict(found []scanner.Finding) policy.Action {
	act := policy.ActionPass
	for _, f := range found {
		if a := c.actionOf(f); outputActionRank(string(a)) > outputActionRank(string(act)) {
			act = a
		}
	}
	return act
}

// segmentFindings is the check over segments: findings and the verdict.
func (c *remoteExecCheck) segmentFindings(segs []extract.Segment) ([]scanner.Finding, policy.Action) {
	if c == nil {
		return nil, policy.ActionPass
	}
	found := c.findings(commandTexts(segs))
	return found, c.verdict(found)
}

// answerRemoteExec reads a buffered answer for tool calls that download
// code and run it. An answer in a shape the extractor does not know carries
// no call the client would run either.
func answerRemoteExec(c *remoteExecCheck, provider string, raw []byte) ([]scanner.Finding, policy.Action) {
	if c == nil || len(raw) == 0 {
		return nil, policy.ActionPass
	}
	if raw[0] == '[' || bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		return c.listFindings(provider, raw)
	}
	res, ok := extract.ExtractResponse(provider, raw)
	if !ok {
		return nil, policy.ActionPass
	}
	return c.segmentFindings(res.Segments)
}

// remoteExecHeader is the header that tells the client what was done about
// such a call in a buffered answer: block, warn or log.
const remoteExecHeader = "X-Tamga-Remote-Exec"

// remoteExecBlockBody is the answer a client gets in place of one with a
// tool call that downloads code and runs it.
func remoteExecBlockBody(requestID string) []byte {
	return []byte(`{"error":{"message":"Response blocked by Tamga: a tool call runs a command that downloads code and executes it","type":"output_policy_block","reason":"remote_exec","request_id":"` + requestID + `"}}`)
}
