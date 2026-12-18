package classifier

import (
	"context"
	"testing"
	"time"
	"unicode/utf8"
)

// A text with a byte that is not UTF-8 (a body cut inside a character) is
// still scored: the call used to fail before it was sent, because a
// protobuf string must be UTF-8, and with scan.on_error at block the request
// was refused.
func TestClient_ScoresTextThatIsNotUTF8(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	texts := []string{"fine", "cut \xe2\x80 in two", "\xff"}
	res, err := startShadow(t, &shadowService{}).Score(ctx, "r", texts)
	if err != nil {
		t.Fatalf("score: %v", err)
	}
	if len(res) != len(texts) {
		t.Fatalf("%d results for %d texts", len(res), len(texts))
	}
	if texts[1] != "cut \xe2\x80 in two" {
		t.Fatal("the caller's slice was changed")
	}
}

func TestValidUTF8(t *testing.T) {
	in := []string{"a", "b\xffc", "d"}
	out := validUTF8(in)
	for i, s := range out {
		if !utf8.ValidString(s) {
			t.Fatalf("%d: %q", i, s)
		}
	}
	if out[1] != "b\uFFFDc" || out[0] != "a" || out[2] != "d" {
		t.Fatalf("%q", out)
	}
	if in[1] != "b\xffc" {
		t.Fatal("input changed")
	}
	ok := []string{"x", "y"}
	if got := validUTF8(ok); &got[0] != &ok[0] {
		t.Fatal("valid texts are passed on as they are")
	}
}
