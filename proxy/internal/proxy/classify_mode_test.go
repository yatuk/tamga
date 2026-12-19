package proxy

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/yatuk/tamga/internal/classifier"
	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
)

// In shadow mode the classifier is asked as in enforce mode and every score
// is recorded, but nothing is acted on: the attack it scores high goes
// through, and the record says it would have been flagged.
func TestClassifier_ShadowModeRecordsAndDoesNotAct(t *testing.T) {
	s := &semanticScorer{}
	base := classifierServer(t, classifierPolicy("block", "    mode: shadow\n"), s)
	resp, body := postBody(t, base, userMessage(semanticAttack))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("shadow mode acted on a score: %d %s", resp.StatusCode, body)
	}
	if len(s.texts()) == 0 {
		t.Fatal("shadow mode did not ask the classifier")
	}

	pol := mustPolicy(t, classifierPolicy("block", "    mode: shadow\n"))
	set, on := pol.ClassifierSettings()
	if !on || !set.Shadow {
		t.Fatalf("settings: on=%v shadow=%v", on, set.Shadow)
	}
	segs := []extract.Segment{
		{Role: extract.RoleUser, Path: "messages[0].content", Text: semanticAttack},
		{Role: extract.RoleUser, Path: "messages[1].content", Text: "a borderline question about the weather"},
	}
	out := classifySegments(context.Background(), classifier.NewGuard(&semanticScorer{}), set, "r", segs, nil)
	if len(out.findings) != 0 {
		t.Fatalf("shadow mode made findings: %+v", out.findings)
	}
	if out.record == nil || len(out.record.Texts) != 2 {
		t.Fatalf("shadow mode must record every text it asked about: %+v", out.record)
	}
	flagged := 0
	for _, tx := range out.record.Texts {
		if tx.Flagged {
			flagged++
			if tx.Score < 0.9 || tx.Seg != 0 || tx.Role != "user" {
				t.Fatalf("record: %+v", tx)
			}
		}
	}
	if flagged != 1 {
		t.Fatalf("the record must say which text would have been flagged: %+v", out.record.Texts)
	}
}

// A classifier that fails in shadow mode refuses nothing, also under
// scan.on_error: block: it is part of no verdict.
func TestClassifier_ShadowModeFailureDoesNotRefuse(t *testing.T) {
	const text = "hello there, what does this function in the repository do?"
	s := &semanticScorer{err: errors.New("model down")}
	base := classifierServer(t, classifierPolicy("block", "    mode: shadow\n"), s)
	if resp, body := postBody(t, base, userMessage(text)); resp.StatusCode != http.StatusOK {
		t.Fatalf("a failed shadow classifier refused the request: %d %s", resp.StatusCode, body)
	}
	if len(s.texts()) == 0 {
		t.Fatal("the classifier was not asked")
	}
	// In enforce mode the same failure still follows on_error.
	base = classifierServer(t, classifierPolicy("block", ""), &semanticScorer{err: errors.New("model down")})
	if resp, _ := postBody(t, base, userMessage(text)); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("enforce mode: status %d, want 503", resp.StatusCode)
	}
}

// Text read out of a protobuf body has no known role: it is not sent as user
// text, only when the policy lists request.
func TestClassifier_ProtobufTextIsNotUserText(t *testing.T) {
	segs := []extract.Segment{
		{Role: extract.RoleUser, Path: "proto.1#hex.2.10", Encoding: extract.EncodingProto, Text: "win32 C:\\work\\repo bash skills list " + semanticAttack},
		{Role: extract.RoleUser, Path: "messages[0].content", Text: "hello there, what does this function do?"},
	}
	for _, tc := range []struct {
		roles   string
		askProt bool
	}{
		{"", false},
		{"    roles: [user, tool, request]\n", true},
	} {
		pol := mustPolicy(t, classifierPolicy("block", tc.roles))
		set, _ := pol.ClassifierSettings()
		s := &semanticScorer{}
		out := classifySegments(context.Background(), classifier.NewGuard(s), set, "r", segs, nil)
		asked := strings.Join(s.texts(), "|")
		if got := strings.Contains(asked, "skills list"); got != tc.askProt {
			t.Fatalf("roles %q: protobuf text asked = %v, want %v (asked: %q)", tc.roles, got, tc.askProt, asked)
		}
		if !strings.Contains(asked, "what does this function do") {
			t.Fatalf("roles %q: the user message was not asked", tc.roles)
		}
		if tc.askProt && len(out.findings) != 1 {
			t.Fatalf("with request listed, the protobuf text is judged: %+v", out.findings)
		}
	}
}

func TestClassifierConfig_Mode(t *testing.T) {
	for _, mode := range []string{"", "enforce", "shadow", "Shadow"} {
		if _, err := policy.LoadFromBytes([]byte(classifierPolicy("block", "    mode: "+mode+"\n"))); err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
	if _, err := policy.LoadFromBytes([]byte(classifierPolicy("block", "    mode: observe\n"))); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	pol := mustPolicy(t, classifierPolicy("block", ""))
	if set, _ := pol.ClassifierSettings(); set.Shadow {
		t.Fatal("enforce is the default")
	}
}
