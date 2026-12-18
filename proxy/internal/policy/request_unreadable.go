package policy

import (
	"fmt"
	"strings"
)

// scan.unreadable_request is what is done with a request body that has
// content and that no scanner could read any text in:
//
//	scan:
//	  unreadable_request: BLOCK   # PASS, WARN or BLOCK
//
//   - proto_unparsed: the body is sent as protobuf (application/proto,
//     Connect, gRPC) and does not parse, or a compressed message in it is not
//     valid gzip.
//   - binary: the body is not JSON, not protobuf and not a multipart upload,
//     and less than 70% of its first 64 KiB is printable UTF-8 text.
//
// Either gets a finding of type request_unreadable, and the action applies
// to it as an attachment's does (attachments.go): a rule keyed
// request_unreadable applies as well and the stronger wins, scan.default_action
// does not, and an exception does not waive it. Left out, no such finding is
// made and the body is scanned as bytes, as it always was. An empty body, a
// multipart upload and a JSON body (which scan.on_malformed judges) are never
// unreadable in this sense.
//
// A request that is read but could not be masked is not this: it is blocked
// as any REDACT that cannot be carried out is.

// parseRequestUnreadable reads the setting. ok is false for a value that is
// not PASS, WARN or BLOCK; set is false when the setting is empty.
func parseRequestUnreadable(s string) (a Action, set, ok bool) {
	switch a := Action(strings.ToUpper(strings.TrimSpace(s))); a {
	case "":
		return ActionPass, false, true
	case ActionPass, ActionWarn, ActionBlock:
		return a, true, true
	}
	return ActionPass, false, false
}

// RequestUnreadableAction returns scan.unreadable_request, and false when it
// is not set: then no finding is made.
func (p *Policy) RequestUnreadableAction() (Action, bool) {
	if p == nil || p.Scan == nil {
		return ActionPass, false
	}
	a, set, _ := parseRequestUnreadable(p.Scan.UnreadableRequest)
	return a, set
}

// requestUnreadableAction is entryAction for a request_unreadable finding.
func (p *Policy) requestUnreadableAction() (Action, bool) {
	return p.RequestUnreadableAction()
}

func (c *ScanConfig) validateUnreadableRequest() error {
	if _, _, ok := parseRequestUnreadable(c.UnreadableRequest); !ok {
		return fmt.Errorf("scan.unreadable_request: unknown value %q (PASS, WARN or BLOCK: a body that cannot be read has nothing in it to mask, strip or route on)", printableValue(c.UnreadableRequest))
	}
	return nil
}
