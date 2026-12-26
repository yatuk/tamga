package events

import (
	"strings"

	"github.com/yatuk/tamga/internal/scanner"
)

// A request is judged twice: on the way in (Action, Findings) and, when its
// answer is read, on the way back (OutputAction, OutputFindings). What is
// said of the request as a whole, in a count, a filter or a list, is its
// outcome: the stronger of the two.

// actionOrder is every action that is more than a PASS, the strongest first.
// It is the order the policy engine picks the verdict of a request by.
var actionOrder = []string{"BLOCK", "ROUTE", "STRIP", "REDACT", "WARN", "LOG"}

// ActionOrder returns the actions that are more than a PASS, strongest first.
func ActionOrder() []string {
	return append([]string(nil), actionOrder...)
}

func normalAction(action string) string {
	return strings.ToUpper(strings.TrimSpace(action))
}

// Outcome is what was done about a request over both directions: the
// stronger of the action taken on it and the one taken on its answer, in
// upper case. PASS means that neither direction did more than pass it; an
// empty action (an answer nothing was decided about) is no more than that.
func Outcome(action, outputAction string) string {
	in, out := normalAction(action), normalAction(outputAction)
	for _, a := range actionOrder {
		if in == a || out == a {
			return a
		}
	}
	return "PASS"
}

// Outcome is the outcome of the request e is the event of.
func (e Event) Outcome() string {
	if e.EventType == "request_blocked" {
		return "BLOCK"
	}
	return Outcome(e.Action, e.OutputAction)
}

// Values of the direction filter of an event search. Empty means either.
const (
	DirectionInput  = "input"
	DirectionOutput = "output"
)

// Side is e with only what was decided in one direction, as if the other had
// not been judged; for DirectionOutput the answer's action and findings
// stand in the place of the request's. An empty direction is e unchanged. ok
// is false when nothing was judged in that direction: an answer nothing was
// decided about, or the request of an event that is an answer's alone
// (Event.Direction).
func (e Event) Side(direction string) (side Event, ok bool) {
	switch direction {
	case DirectionInput:
		if e.Direction == DirectionOutput {
			return e, false
		}
		e.OutputAction, e.OutputFindings = "", nil
	case DirectionOutput:
		if normalAction(e.OutputAction) == "" {
			return e, false
		}
		e.Action, e.Findings = e.OutputAction, e.OutputFindings
		e.OutputAction, e.OutputFindings = "", nil
	}
	return e, true
}

// AllFindings is what was found in the request and in its answer. An event
// that is an answer's alone carries its findings in both places, and they
// are returned once.
func (e Event) AllFindings() []scanner.Finding {
	if len(e.OutputFindings) == 0 || e.Direction == DirectionOutput {
		return e.Findings
	}
	return append(append([]scanner.Finding(nil), e.Findings...), e.OutputFindings...)
}
