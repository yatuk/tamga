package policy

import (
	"fmt"
	"strings"

	"github.com/yatuk/tamga/internal/scanner"
)

// typeGroups are names a rule's types may hold in place of a list of
// categories: the identifiers one country, or the EU, issues to a person or
// a business. A group may stand beside categories and other groups.
//
// A group is looked up when a finding is matched, not written out when the
// policy loads: the console adds a custom entity by loading the file and
// writing it back whole, and would leave eleven names where the operator
// wrote one. Such a file would also stay behind when a group grows.
//
// Not in a group: formats used in many countries (credit_card, iban, email,
// phone, imei), phone_tr, which is contact data, and license_plate_tr, which
// is ordinary text in most traffic and which the shipped policy leaves out
// for that reason.
var typeGroups = map[string][]string{
	"tr_ids": {"tc_kimlik", "vkn", "mersis_no", "passport_tr"},
	"eu_ids": {
		"de_steuer_id", "fr_nir", "es_dni", "it_codice_fiscale", "nl_bsn",
		"pl_pesel", "pt_nif", "be_national_number", "se_personnummer", "eu_vat",
	},
	"uk_ids": {"uk_nino", "uk_nhs"},
	"us_ids": {"ssn", "npi_number", "dea_number"},
}

// groupHolds reports whether name is a group and the finding's category is
// in it. Groups hold categories of the PII scanner only: a custom entity
// that happens to have the name of one is matched by its own name.
func groupHolds(name string, f scanner.Finding) bool {
	if f.Type != "pii" {
		return false
	}
	for _, category := range typeGroups[strings.ToLower(name)] {
		if strings.EqualFold(category, f.Category) {
			return true
		}
	}
	return false
}

// groupIssues warns about a group named where only a rule's types take one.
// Any other name that matches nothing passes there without a word, but this
// one works a few lines further up in the same file.
func groupIssues(p *Policy) []ValidationIssue {
	if p.OutputRules == nil {
		return nil
	}
	var issues []ValidationIssue
	for _, list := range []struct {
		key   string
		names []string
	}{{"block_on", p.OutputRules.BlockOn}, {"redact_on", p.OutputRules.RedactOn}} {
		for i, name := range list.names {
			members, ok := typeGroups[strings.ToLower(name)]
			if !ok || p.CustomEntityByName(name) != nil {
				continue
			}
			issues = append(issues, boundWarning(fmt.Sprintf("output_rules.%s[%d]", list.key, i), "no_effect",
				"%s is a group, which only the types of a rule can name: here it matches nothing. Name its categories (%s)", name, strings.Join(members, ", ")))
		}
	}
	return issues
}
