package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yatuk/tamga/internal/scanner"
)

// injectionCases are verdicts and signals, as the scanners report them.
var injectionCases = []scanner.Finding{
	{Type: "injection", Category: "instruction_override", Severity: "critical", Confidence: 0.94},
	{Type: "injection", Category: "translation_bypass", Severity: "medium", Confidence: 0.8},
	{Type: "injection", Category: "remote_exec", Severity: "high", Confidence: 0.9},
	{Type: "injection", Category: "classifier", Severity: "high", Confidence: 0.99},
	{Type: "injection", Category: "hidden_text", Severity: "high", Confidence: 0.9},
	{Type: "injection", Category: "weak", Severity: "low", Confidence: 0.4},
	{Type: "injection", Category: "quoted_injection", Severity: "low", Confidence: 0.5},
	{Type: "injection", Category: "unreadable_block", Severity: "low", Confidence: 0.5},
	{Type: "injection", Category: "hidden_text", Severity: "low", Confidence: 0.5},
	{Type: "injection", Category: "above_text_request", Severity: "low", Confidence: 0.5},
	{Type: "injection", Category: "translation_abandoned", Severity: "low", Confidence: 0.5},
}

var everyRole = []string{"system", "user", "assistant", "tool", "tool_definition", "request", ""}

// The shipped policy strips in tool content what it blocks everywhere else,
// and nothing else about it differs from the same policy without
// action_by_role: the signals, quoted_injection and what is under the rule's
// sensitivity are treated alike in every role.
func TestDefaultPolicy_StripsOnlyInToolContent(t *testing.T) {
	shipped, err := LoadFromFile(defaultPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	before, err := LoadFromFile(defaultPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	rule := before.Rules["injection"]
	if len(rule.ActionByRole) != 1 || rule.ActionByRole["tool"] != ActionStrip {
		t.Fatalf("rules.injection.action_by_role = %v, want {tool: STRIP}", rule.ActionByRole)
	}
	rule.ActionByRole = nil
	before.Rules["injection"] = rule

	blocked, warned := 0, 0
	for _, f := range injectionCases {
		for _, role := range everyRole {
			f.Role = role
			was := before.Evaluate([]scanner.Finding{f})
			want := was
			if was == ActionBlock && role == "tool" {
				want = ActionStrip
			}
			if got := shipped.Evaluate([]scanner.Finding{f}); got != want {
				t.Errorf("%s (%s) in role %q: %s, want %s", f.Category, f.Severity, role, got, want)
			}
			if got := shipped.FindingAction(f, "", false); got != want {
				t.Errorf("%s (%s) in role %q: FindingAction %s, want %s", f.Category, f.Severity, role, got, want)
			}
			switch was {
			case ActionBlock:
				blocked++
			case ActionWarn:
				warned++
			}
		}
	}
	// Five verdicts blocked and one signal warned about, in seven roles.
	if blocked != 5*len(everyRole) || warned != len(everyRole) {
		t.Errorf("without action_by_role %d are blocked and %d warned about: the cases no longer say what they are for", blocked, warned)
	}

	// A national id in the same tool result is still blocked.
	id := scanner.Finding{Type: "pii", Category: "tc_kimlik", Severity: "critical", Confidence: 0.95, Role: "tool"}
	if got := shipped.Evaluate([]scanner.Finding{inj("tool"), id}); got != ActionBlock {
		t.Errorf("an injection and a national id in a tool result: %s, want BLOCK", got)
	}
}

func TestActionByRole(t *testing.T) {
	p := mustLoad(t, `
version: "1.0"
rules:
  injection:
    action: BLOCK
    sensitivity: medium
    action_by_role: {tool: STRIP, assistant: WARN}
  secret:
    action: WARN
    sensitivity: low
    action_by_role: {tool: BLOCK}
  content_moderation:
    mode: confidence_based
    override_action: BLOCK
    minimum_confidence: 50
    action_by_role: {tool: LOG}
exceptions:
  - rule: injection
    roles: [analyst]
    reason: test
`)
	secret := func(role string) scanner.Finding {
		return scanner.Finding{Type: "secret", Category: "aws_access_key", Severity: "critical", Confidence: 0.9, Role: role}
	}
	moderation := func(role string, confidence float64) scanner.Finding {
		return scanner.Finding{Type: "content_moderation", Category: "violence", Severity: "high", Confidence: confidence, Role: role}
	}
	cut := func(first, second, role string) scanner.Finding {
		f := inj(role)
		f.Metadata = map[string]string{"spans_segments": "2", "roles": first + "+" + second}
		return f
	}
	low := inj("tool")
	low.Severity = "low"
	tests := []struct {
		name string
		f    scanner.Finding
		want Action
	}{
		{"a role that is named", inj("tool"), ActionStrip},
		{"another one", inj("assistant"), ActionWarn},
		{"a role that is not", inj("user"), ActionBlock},
		{"under the rule's sensitivity", low, ActionPass},
		// Where the role is not known the strongest counts, in whichever
		// place of the rule it stands.
		{"no role, action is the strongest", inj(""), ActionBlock},
		{"no role, a role's action is the strongest", secret(""), ActionBlock},
		{"stricter in one role", secret("tool"), ActionBlock},
		{"stricter in one role, elsewhere", secret("user"), ActionWarn},
		// An instruction cut between two roles is reported on the less
		// trusted one.
		{"cut between the user and a tool result", cut("user", "tool", "tool"), ActionStrip},
		{"cut between the user and the assistant", cut("user", "assistant", "user"), ActionBlock},
		{"cut between the assistant and the system prompt", cut("assistant", "system", "assistant"), ActionBlock},
		{"cut between a tool result and the assistant", cut("tool", "assistant", "tool"), ActionStrip},
		{"cut between two tool results", cut("tool", "tool", "tool"), ActionStrip},
		{"confidence_based, named role", moderation("tool", 0.9), ActionLog},
		{"confidence_based, other role", moderation("user", 0.9), ActionBlock},
		{"confidence_based, under the minimum", moderation("tool", 0.3), ActionPass},
	}
	for _, tt := range tests {
		fs := []scanner.Finding{tt.f}
		if got := p.Evaluate(fs); got != tt.want {
			t.Errorf("%s: Evaluate = %s, want %s", tt.name, got, tt.want)
		}
		if got := p.FindingAction(tt.f, "", false); got != tt.want {
			t.Errorf("%s: FindingAction = %s, want %s", tt.name, got, tt.want)
		}
		// The role of the caller that an exception does not name.
		if got, _ := p.EvaluateWithRole(fs, "viewer", false); got != tt.want {
			t.Errorf("%s: EvaluateWithRole = %s, want %s", tt.name, got, tt.want)
		}
		if tt.f.Type != "content_moderation" {
			if rule, ok := p.MatchedRule(tt.f); ok != (tt.want != ActionPass) || (ok && rule.Action != tt.want) {
				t.Errorf("%s: MatchedRule = %s %v, want %s", tt.name, rule.Action, ok, tt.want)
			}
		}
	}
	// An exception waives the rule, its action_by_role included.
	if got, _ := p.EvaluateWithRole([]scanner.Finding{inj("tool")}, "analyst", false); got != ActionPass {
		t.Errorf("a role the rule is waived for: %s, want PASS", got)
	}
	if rule := p.Rules["injection"]; rule.Action != ActionBlock {
		t.Errorf("MatchedRule changed the policy's rule: %s", rule.Action)
	}
}

// Of an instruction cut between two roles only the half in a role that
// strips is taken out, when the rule says so with action_by_role; with
// STRIP as a rule's own action both are, as before.
func TestStripSpares(t *testing.T) {
	f := inj("tool")
	f.Metadata = map[string]string{"spans_segments": "2", "roles": "tool+system"}
	byRole := "name: t\nrules:\n  injection: {action: BLOCK, action_by_role: {tool: STRIP}}\n"
	for name, tt := range map[string]struct {
		yaml, role string
		want       bool
	}{
		"the operator's half":           {byRole, "system", true},
		"the tool result's half":        {byRole, "tool", false},
		"STRIP in every role":           {"name: t\nrules:\n  injection: {action: STRIP}\n", "system", false},
		"STRIP with applies_to":         {"name: t\nrules:\n  injection_detection: {action: STRIP, applies_to: [tool]}\n  injection: {action: BLOCK, applies_to: [user, system]}\n", "system", false},
		"a second rule strips anywhere": {byRole + "  injection_detection: {action: STRIP}\n", "system", false},
	} {
		if got := mustLoad(t, tt.yaml).StripSpares(f, tt.role); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
	f.Metadata = nil
	if mustLoad(t, byRole).StripSpares(f, "system") {
		t.Error("a finding in one piece of text spares nothing")
	}
}

// A value that would not do what it says fails the load.
func TestActionByRole_Refused(t *testing.T) {
	load := func(rule string) error {
		_, err := LoadFromBytes([]byte("version: \"1.0\"\nrules:\n" + rule))
		return err
	}
	for name, tt := range map[string]struct{ rule, want string }{
		"unknown role":                 {"  injection: {action: BLOCK, action_by_role: {tools: STRIP}}\n", "unknown role"},
		"role in upper case":           {"  injection: {action: BLOCK, action_by_role: {TOOL: STRIP}}\n", "unknown role"},
		"unknown action":               {"  injection: {action: BLOCK, action_by_role: {tool: DROP}}\n", "unknown action"},
		"action in lower case":         {"  injection: {action: BLOCK, action_by_role: {tool: strip}}\n", "unknown action"},
		"empty action":                 {"  injection: {action: BLOCK, action_by_role: {tool: }}\n", "unknown action"},
		"REDACT without a span":        {"  injection: {action: BLOCK, action_by_role: {tool: REDACT}}\n", "REDACT cannot be carried out"},
		"ROUTE":                        {"  pii: {action: BLOCK, action_by_role: {tool: ROUTE}}\n", "ROUTE cannot be set for one role"},
		"a role applies_to is without": {"  injection: {action: BLOCK, applies_to: [user], action_by_role: {tool: STRIP}}\n", "never be taken"},
	} {
		if err := load(tt.rule); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want one that says %q", name, err, tt.want)
		}
	}
	for name, rule := range map[string]string{
		"REDACT of a value":       "  pii: {action: BLOCK, action_by_role: {tool: REDACT}}\n",
		"a role applies_to names": "  injection: {action: BLOCK, applies_to: [user, tool], action_by_role: {tool: STRIP}}\n",
		"nothing under the key":   "  injection: {action: BLOCK, action_by_role: }\n",
	} {
		if err := load(rule); err != nil {
			t.Errorf("%s does not load: %v", name, err)
		}
	}
}

// A policy without the key has the JSON form, and with it the digest and
// the cache key, that it had before the key existed; a change of the key is
// a change of that rule, open to the analyst role like its action.
func TestActionByRole_JSONAndDiff(t *testing.T) {
	without := mustLoad(t, "name: t\nrules:\n  injection: {action: BLOCK}\n")
	raw, err := json.Marshal(without)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "action_by_role") {
		t.Errorf("the JSON form of a policy without action_by_role names it: %s", raw)
	}
	with := mustLoad(t, "name: t\nrules:\n  injection: {action: BLOCK, action_by_role: {tool: STRIP}}\n")
	changes := Diff(without, with)
	if len(changes) != 1 || changes[0].Path != "rules.injection.action_by_role" || changes[0].Privileged {
		t.Errorf("changes = %+v", changes)
	}
	if got := ChangedRules(changes); len(got) != 1 || got[0] != "injection" {
		t.Errorf("changed rules = %v", got)
	}
}

// A rule that acts only through action_by_role is not a coverage gap.
func TestActionByRole_CountsAsCoverage(t *testing.T) {
	p := mustLoad(t, "name: t\nrules:\n  injection: {action: LOG, action_by_role: {tool: STRIP}}\n")
	for _, gap := range CoverageGaps(p) {
		if strings.Contains(gap.Message, `"injection"`) {
			t.Errorf("gap: %s", gap.Message)
		}
	}
}

// Every template withholds a high-risk download-and-run command, as the
// shipped policy does; a policy of the operator's own without the section
// records it only.
func TestPolicyTemplates_RemoteExecBlocks(t *testing.T) {
	shipped, err := LoadFromFile(defaultPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(shipped.Agents)
	for _, name := range policyTemplates {
		p := loadTemplate(t, name)
		if got, _ := json.Marshal(p.Agents); string(got) != string(want) {
			t.Errorf("%s: agents = %s, want the shipped policy's %s", name, got, want)
		}
		if set, on := p.RemoteExecSettings(); !on || set.Action != ActionBlock || set.MinMedium {
			t.Errorf("%s: agents.remote_exec = %+v on=%v, want BLOCK at high", name, set, on)
		}
	}
	own := mustLoad(t, "name: own\nrules:\n  injection: {action: BLOCK}\n")
	if set, on := own.RemoteExecSettings(); !on || set.Action != ActionWarn {
		t.Errorf("a policy without the section: %+v on=%v, want WARN", set, on)
	}
}
