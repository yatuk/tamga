package policy

import (
	"sort"
	"strings"

	"github.com/yatuk/tamga/internal/scanner"
)

// A rule may name another action for text of some roles:
//
//	injection:
//	  action: BLOCK
//	  sensitivity: medium
//	  action_by_role: {tool: STRIP}
//
// An injection in a tool result is stripped and one anywhere else is
// blocked. The two rule keys of a type can say the same with applies_to,
// and then neither is left for a third treatment of the same type, such as
// a WARN for the quoted_injection signal.
//
// It changes the action of a finding the rule acts on, and nothing about
// which findings those are: types, sensitivity, applies_to and
// minimum_confidence decide that first. In confidence_based mode the role's
// action stands in place of the one the confidence or override_action gives.
//
// A finding without a role (a body scanned raw) takes the strongest of the
// rule's action and all of action_by_role, so that no request gets a weaker
// one because it could not be read by message.
//
// An instruction cut where the role changes (Metadata["roles"], as
// "user+tool") is in the text of two roles. It is stripped when the text it
// is reported on, that of the less trusted role, is: without that half
// there is no instruction left, and the other half stays (StripSpares).
// Otherwise it takes the stronger of the two roles' actions.
func (r Rule) actionInRole(base Action, f scanner.Finding) Action {
	if len(r.ActionByRole) == 0 {
		return base
	}
	if f.Role == "" {
		strongest := base
		for _, a := range r.ActionByRole {
			if actionSeverity(a) > actionSeverity(strongest) {
				strongest = a
			}
		}
		return strongest
	}
	action := r.actionOfRole(base, f.Role)
	if action == ActionStrip {
		return action
	}
	if spans := f.Metadata["roles"]; spans != "" {
		for _, role := range strings.Split(spans, "+") {
			if a := r.actionOfRole(base, role); actionSeverity(a) > actionSeverity(action) {
				action = a
			}
		}
	}
	return action
}

func (r Rule) actionOfRole(base Action, role string) Action {
	if a, ok := r.ActionByRole[strings.ToLower(strings.TrimSpace(role))]; ok {
		return a
	}
	return base
}

// StripSpares reports whether STRIP leaves the half of a cut instruction
// that is in text of the given role where it is, and takes out the other:
// the rules that strip the finding do so with action_by_role, and not in
// that role. The system prompt or the user's message next to a poisoned
// tool result then reaches the model. A rule whose own action is STRIP
// takes out both halves, as it always did.
func (p *Policy) StripSpares(f scanner.Finding, role string) bool {
	if p == nil || f.Metadata["roles"] == "" {
		return false
	}
	if a, ok := p.entryAction(f); ok && a == ActionStrip {
		return false
	}
	if a, ok := p.unruledAction(f); ok && a == ActionStrip {
		return false
	}
	spares := false
	for _, key := range []string{f.Type + "_detection", f.Type} {
		rule, ok := p.Rules[key]
		if !ok {
			continue
		}
		base, ok := ruleBaseAction(rule, f)
		if !ok || rule.actionInRole(base, f) != ActionStrip {
			continue
		}
		if len(rule.ActionByRole) == 0 || rule.actionOfRole(base, role) == ActionStrip {
			return false
		}
		spares = true
	}
	return spares
}

// actionByRoleIssues refuses an entry of action_by_role that would not do
// what it says. Each fails the load.
func actionByRoleIssues(p *Policy) []ValidationIssue {
	var issues []ValidationIssue
	for _, name := range sortedRuleNames(p.Rules) {
		rule := p.Rules[name]
		roles := make([]string, 0, len(rule.ActionByRole))
		for role := range rule.ActionByRole {
			roles = append(roles, role)
		}
		sort.Strings(roles)
		for _, role := range roles {
			field := "rules." + name + ".action_by_role." + printableValue(role)
			if _, ok := MessageRoles[role]; !ok {
				issues = append(issues, boundError(field, "enum",
					"unknown role %q (use system, user, assistant, tool, tool_definition or request, in lower case)", printableValue(role)))
				continue
			}
			if !rule.appliesToRole(role) {
				issues = append(issues, boundError(field, "never_applies",
					"the rule's applies_to leaves out the role %s, so this action would never be taken. Add the role to applies_to or remove the entry", role))
			}
			switch a := rule.ActionByRole[role]; a {
			case ActionBlock, ActionStrip, ActionWarn, ActionLog, ActionPass:
			case ActionRedact:
				if why, bad := unmaskableKinds[ruleBaseType(name)]; bad {
					issues = append(issues, boundError(field, "cannot_redact",
						"REDACT cannot be carried out for this rule: %s. Use BLOCK, STRIP, WARN, LOG or PASS", why))
				}
			case ActionRoute:
				issues = append(issues, boundError(field, "no_route",
					"ROUTE cannot be set for one role: write a rule with action: ROUTE, route_to and applies_to"))
			default:
				issues = append(issues, boundError(field, "enum",
					"unknown action %q (use BLOCK, STRIP, REDACT, WARN, LOG or PASS, in upper case)", printableValue(string(a))))
			}
		}
	}
	return issues
}
