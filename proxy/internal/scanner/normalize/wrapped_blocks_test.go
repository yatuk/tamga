package normalize

import (
	"strings"
	"testing"
)

// Hashes, identifiers and words wrapped across lines are not text in an
// encoding, and nothing is read out of them.
func TestWrappedBlocks_LeaveOtherText(t *testing.T) {
	texts := []string{
		"commit 3f786850e387550fdab836ed7e6dc881de23001b, wrapped:\n3f786850e387550f\ndab836ed7e6dc881\nde23001b",
		"sha256:\ne3b0c442 98fc1c14 9afbf4c8 996fb924\n27ae41e4 649b934c a495991b 7852b855",
		"request 550e8400-e29b-41d4-a716-446655440000 failed",
		"that with have this from they will been were what when your",
		"image:\niVBORw0KGgoAAAAN\nSUhEUgAAAAEAAAAB\nCAYAAAAfFcSJAAAA\nDUlEQVR42mNkYPhf\nDwAChwGA60e6kgAA",
	}
	for _, text := range texts {
		if got := append(findBase64Text(text), findHexText(text)...); len(got) > 0 {
			t.Errorf("%q: decoded %q", text, got)
		}
	}
}

// The blocks are found in one pass and do not overlap: a long text of
// short groups costs what its length does.
func TestWrappedBlocks_Long(t *testing.T) {
	text := strings.Repeat("QUtJ ", 100000)
	blocks := wrappedBlocks(text, clsBase64|clsBase64URL, minWrappedBase64Width)
	total := 0
	for _, b := range blocks {
		total += len(b.text)
	}
	if total > len(text) {
		t.Errorf("blocks hold %d bytes of a %d-byte text", total, len(text))
	}
}
