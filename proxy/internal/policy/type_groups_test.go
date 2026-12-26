package policy

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/yatuk/tamga/internal/scanner"
)

func piiFinding(category string) []scanner.Finding {
	return []scanner.Finding{{Type: "pii", Category: category, Severity: "critical", Confidence: 0.8}}
}

func loadRules(t *testing.T, rules string) *Policy {
	t.Helper()
	p, err := LoadFromBytes([]byte("name: t\nrules:\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Every group holds categories the PII scanner reports, each in one group.
func TestTypeGroups_HoldRealCategories(t *testing.T) {
	known := map[string]bool{}
	for _, c := range scanner.PIICategories() {
		known[c] = true
	}
	in := map[string]string{}
	for group, members := range typeGroups {
		if known[group] {
			t.Errorf("%s is a group and a category", group)
		}
		for _, c := range members {
			if !known[c] {
				t.Errorf("%s holds %q, which no scanner reports", group, c)
			}
			if in[c] != "" {
				t.Errorf("%q is in %s and %s", c, in[c], group)
			}
			in[c] = group
		}
	}
	// A European or British identifier the scanner learns belongs in one.
	for c := range known {
		switch prefix, _, _ := strings.Cut(c, "_"); prefix {
		case "uk", "de", "fr", "es", "it", "nl", "pl", "pt", "be", "se", "eu":
			if in[c] == "" {
				t.Errorf("%q is in no group", c)
			}
		}
	}
}

func TestTypeGroups_InARule(t *testing.T) {
	p := loadRules(t, "  pii:\n    action: BLOCK\n    types: [uk_ids, EU_IDS, tc_kimlik]\n")
	for category, want := range map[string]Action{
		"uk_nino": ActionBlock, "uk_nhs": ActionBlock, "nl_bsn": ActionBlock, "eu_vat": ActionBlock,
		"tc_kimlik": ActionBlock, "vkn": ActionPass, "ssn": ActionPass, "email": ActionPass,
	} {
		if got := p.Evaluate(piiFinding(category)); got != want {
			t.Errorf("%s: %s, want %s", category, got, want)
		}
		if _, ok := p.MatchedRule(piiFinding(category)[0]); ok != (want == ActionBlock) {
			t.Errorf("%s: MatchedRule = %v", category, ok)
		}
	}
	for _, is := range ValidateSemantics(p) {
		t.Errorf("%s: %s", is.Field, is.Message)
	}

	// The stronger of two rules wins over a member the other one names.
	p = loadRules(t, "  pii_detection:\n    action: REDACT\n    types: [eu_vat]\n  pii:\n    action: BLOCK\n    types: [eu_ids]\n")
	if got := p.Evaluate(piiFinding("eu_vat")); got != ActionBlock {
		t.Errorf("eu_vat under REDACT by name and BLOCK by group: %s", got)
	}

	// A group means PII: a custom entity of a member's name is not in it,
	// one of the group's own name is named.
	custom := func(name string) []scanner.Finding {
		return []scanner.Finding{{Type: "custom", Category: name, Severity: "high", Confidence: 0.9}}
	}
	p = loadRules(t, "  custom:\n    action: BLOCK\n    types: [uk_ids]\n")
	if got := p.Evaluate(custom("uk_nino")); got != ActionPass {
		t.Errorf("a custom entity uk_nino under uk_ids: %s", got)
	}
	if got := p.Evaluate(custom("uk_ids")); got != ActionBlock {
		t.Errorf("a custom entity uk_ids under its own name: %s", got)
	}
}

// What a policy written before the new categories does with them: a rule
// that lists categories leaves them alone, a rule without types covers them,
// and a name nobody knows still loads and matches nothing.
func TestNewCategoriesUnderAnOlderPolicy(t *testing.T) {
	listed := loadRules(t, "  pii:\n    action: BLOCK\n    types: [tc_kimlik, credit_card, ssn]\nscan:\n  default_action: WARN\n")
	whole := loadRules(t, "  pii:\n    action: BLOCK\n")
	unknown := loadRules(t, "  pii:\n    action: BLOCK\n    types: [mars_ids]\n")
	for _, c := range typeGroups["eu_ids"] {
		if got := listed.Evaluate(piiFinding(c)); got != ActionPass {
			t.Errorf("%s under a rule that lists others: %s, want PASS", c, got)
		}
		if got := whole.Evaluate(piiFinding(c)); got != ActionBlock {
			t.Errorf("%s under a rule without types: %s, want BLOCK", c, got)
		}
		if got := unknown.Evaluate(piiFinding(c)); got != ActionPass {
			t.Errorf("%s under an unknown name: %s, want PASS", c, got)
		}
	}
}

// A policy written back to YAML, as the console does when it adds a custom
// entity, keeps the group's name.
func TestTypeGroups_SurviveARoundTrip(t *testing.T) {
	p := loadRules(t, "  pii:\n    action: BLOCK\n    types: [eu_ids, tc_kimlik]\n")
	raw, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(back.Rules["pii"].Types, " "); got != "eu_ids tc_kimlik" {
		t.Errorf("types after a round trip: %q", got)
	}
	if got := back.Evaluate(piiFinding("pl_pesel")); got != ActionBlock {
		t.Errorf("pl_pesel after a round trip: %s", got)
	}
}

func TestTypeGroups_WarnedAboutInOutputRules(t *testing.T) {
	warned := func(yamlText string) (fields []string) {
		p, err := LoadFromBytes([]byte(yamlText))
		if err != nil {
			t.Fatal(err)
		}
		for _, is := range ValidateSemantics(p) {
			if strings.Contains(is.Message, "is a group") {
				if is.Severity != "warning" {
					t.Errorf("%s: severity %s", is.Field, is.Severity)
				}
				fields = append(fields, is.Field)
			}
		}
		return fields
	}
	got := warned("name: t\noutput_rules:\n  enabled: true\n  block_on: [ssn, eu_ids]\n  redact_on: [uk_ids]\n")
	if strings.Join(got, " ") != "output_rules.block_on[1] output_rules.redact_on[0]" {
		t.Errorf("warned about %v", got)
	}
	if got := warned("name: t\ncustom_entities:\n  - {name: eu_ids, pattern: \"EU-[0-9]{6}\", action: WARN}\noutput_rules:\n  enabled: true\n  block_on: [eu_ids]\n"); len(got) != 0 {
		t.Errorf("a custom entity of that name: warned about %v", got)
	}
}
