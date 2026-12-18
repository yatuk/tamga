package policy

import (
	"testing"

	"github.com/yatuk/tamga/internal/scanner"
)

func TestUnreadableRequestSetting(t *testing.T) {
	load := func(scan string) (*Policy, error) {
		return LoadFromBytes([]byte("version: \"1.0\"\nname: t\nscan:\n" + scan))
	}
	if p, err := load("  on_error: block\n"); err != nil {
		t.Fatal(err)
	} else if _, set := p.RequestUnreadableAction(); set {
		t.Error("an unset setting must make no finding")
	}
	for in, want := range map[string]Action{"PASS": ActionPass, "warn": ActionWarn, " BLOCK ": ActionBlock} {
		p, err := load("  unreadable_request: \"" + in + "\"\n")
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		a, set := p.RequestUnreadableAction()
		if !set || a != want {
			t.Errorf("%q: got %v, %v", in, a, set)
		}
		// The setting decides the finding, and scan.default_action does not.
		f := scanner.Finding{Type: scanner.RequestUnreadableType, Category: scanner.RequestBinary}
		if got := p.FindingAction(f, "", false); got != want {
			t.Errorf("%q: FindingAction %v, want %v", in, got, want)
		}
	}
	for _, bad := range []string{"REDACT", "STRIP", "maybe", "true"} {
		if _, err := load("  unreadable_request: " + bad + "\n"); err == nil {
			t.Errorf("%q must not load", bad)
		}
	}
}
