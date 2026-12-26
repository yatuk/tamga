package policy

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/scanner"
)

// The strict template is the shipped policy with the classifier on: its
// classifier settings are the ones measured at 0.9995, its finding is
// blocked (stripped in tool content), and nothing else differs from the shipped policy, so it is never
// looser than a fresh install.
func TestStrictClassifierTemplate(t *testing.T) {
	p := loadTemplate(t, "strict-classifier.yaml")
	set, ok := p.ClassifierSettings()
	if !ok {
		t.Fatal("strict-classifier: the classifier is off")
	}
	if set.Shadow {
		t.Error("strict-classifier: mode is shadow, want enforce")
	}
	if set.Threshold != 0.9995 || set.SignalThreshold != 0.9995 {
		t.Errorf("strict-classifier: threshold %v, signal_threshold %v; want 0.9995 for both, as measured", set.Threshold, set.SignalThreshold)
	}
	if set.Timeout != 2*time.Second {
		t.Errorf("strict-classifier: timeout %v, want 2s", set.Timeout)
	}
	if !set.CoversRole("user") || !set.CoversRole("tool") {
		t.Error("strict-classifier: user and tool text is not sent to the classifier")
	}
	for _, role := range []string{"request", "system", "assistant", "tool_definition"} {
		if set.CoversRole(role) {
			t.Errorf("strict-classifier: %s text is sent to the classifier", role)
		}
	}
	if set.MaxChars != DefaultClassifierMaxChars {
		t.Errorf("strict-classifier: max_chars %d, want %d", set.MaxChars, DefaultClassifierMaxChars)
	}

	// The finding the proxy makes of a score at or above the threshold.
	for role, want := range map[string]Action{"user": ActionBlock, "tool": ActionStrip} {
		f := []scanner.Finding{{Type: "injection", Category: "classifier", Severity: "high", Confidence: 0.9996, Role: role}}
		if got := p.Evaluate(f); got != want {
			t.Errorf("strict-classifier: a classifier finding in %s text: %s, want %s", role, got, want)
		}
	}

	shipped, err := LoadFromFile(defaultPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := withoutClassifier(t, p), withoutClassifier(t, shipped); got != want {
		t.Errorf("strict-classifier differs from the shipped policy outside scan.classifier:\n template %s\n shipped  %s", got, want)
	}
}

// withoutClassifier is the policy as JSON without its name and its
// classifier settings.
func withoutClassifier(t *testing.T, p *Policy) string {
	t.Helper()
	c := *p
	c.Name = ""
	if p.Scan != nil {
		scan := *p.Scan
		scan.Classifier = nil
		c.Scan = &scan
	}
	raw, err := json.Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The shipped policy keeps the classifier off: turning it on is a choice
// (the strict template, or scan.classifier.enabled), never the default.
func TestDefaultPolicy_ClassifierIsOff(t *testing.T) {
	p, err := LoadFromFile(defaultPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, on := p.ClassifierSettings(); on {
		t.Error("the shipped policy turns the classifier on")
	}
}
