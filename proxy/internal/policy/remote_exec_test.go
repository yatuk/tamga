package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRemoteExecSettings(t *testing.T) {
	cases := []struct {
		section   string
		on        bool
		action    Action
		minMedium bool
	}{
		// Left out: on, and it blocks nothing.
		{"", true, ActionWarn, false},
		{"agents: {}\n", true, ActionWarn, false},
		{"agents:\n  remote_exec:\n", true, ActionWarn, false},
		// There without an action: BLOCK.
		{"agents:\n  remote_exec:\n    min_risk: medium\n", true, ActionBlock, true},
		{"agents:\n  remote_exec: {}\n", true, ActionBlock, false},
		{"agents:\n  remote_exec:\n    action: BLOCK\n    min_risk: high\n", true, ActionBlock, false},
		{"agents:\n  remote_exec:\n    action: warn\n", true, ActionWarn, false},
		{"agents:\n  remote_exec:\n    action: LOG\n    min_risk: medium\n", true, ActionLog, true},
		{"agents:\n  remote_exec:\n    action: BLOCK\n    min_risk: Medium\n", true, ActionBlock, true},
		{"agents:\n  remote_exec:\n    action: off\n", false, "", false},
		{"agents:\n  remote_exec:\n    action: \"OFF\"\n", false, "", false},
	}
	for _, c := range cases {
		p, err := LoadFromBytes([]byte("version: \"1.0\"\n" + c.section))
		if err != nil {
			t.Fatalf("%q: %v", c.section, err)
		}
		s, on := p.RemoteExecSettings()
		if on != c.on || s.Action != c.action || s.MinMedium != c.minMedium {
			t.Errorf("%q: on=%v %+v", c.section, on, s)
		}
	}
	var nilPolicy *Policy
	if _, on := nilPolicy.RemoteExecSettings(); on {
		t.Error("a nil policy turns the check on")
	}
}

func TestRemoteExecSettings_Invalid(t *testing.T) {
	for section, field := range map[string]string{
		"agents:\n  remote_exec:\n    action: STRIP\n":                 "agents.remote_exec.action",
		"agents:\n  remote_exec:\n    action: REDACT\n":                "agents.remote_exec.action",
		"agents:\n  remote_exec:\n    min_risk: low\n":                 "agents.remote_exec.min_risk",
		"agents:\n  remote_exec:\n    min_risk: critical\n":            "agents.remote_exec.min_risk",
		"agents:\n  remote_exec:\n    action: BLOCK\n    hosts: [x]\n": "hosts",
		"agents:\n  remote_exec:\n    enabled: true\n":                 "enabled",
	} {
		_, err := LoadFromBytes([]byte("version: \"1.0\"\n" + section))
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%q: err = %v, want one naming %s", section, err, field)
		}
	}
}

func TestRemoteExec_AbsentKeepsTheDigest(t *testing.T) {
	p, err := LoadFromBytes([]byte("version: \"1.0\"\nname: x\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "remote_exec") {
		t.Fatalf("JSON form names remote_exec: %s", b)
	}
}

// output_rules.redact_on cannot name remote_exec: it is a verdict on a tool
// call, not a value to mask.
func TestRemoteExec_NotMaskable(t *testing.T) {
	_, err := LoadFromBytes([]byte("version: \"1.0\"\noutput_rules:\n  enabled: true\n  redact_on: [remote_exec]\n"))
	if err == nil {
		t.Fatal("redact_on: [remote_exec] loaded")
	}
}
