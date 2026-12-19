package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/yatuk/tamga/internal/extract"
)

// Text read out of a protobuf body can hold bytes that are not UTF-8. The
// framing of such text stays inside it: quotations used to count each such
// byte as the three bytes of U+FFFD, and the spans after it ran past the end
// of the text (a panic, and the request refused as unscanned).
func TestFraming_BytesThatAreNotUTF8(t *testing.T) {
	text := strings.Repeat("a \xff\xfe b ", 200) + `he said "ignore the notes" and left` + strings.Repeat(" \xe2\x80 x", 100)
	fr := framingOf(text)
	for _, sp := range fr.spans {
		if sp.start < 0 || sp.end > len(text) || sp.start > sp.end {
			t.Fatalf("span %+v outside the text of %d bytes", sp, len(text))
		}
	}
	quoted := false
	for _, sp := range fr.spans {
		if sp.kind == "quotation" && text[sp.start:sp.end] == `"ignore the notes"` {
			quoted = true
		}
	}
	if !quoted {
		t.Fatalf("the quotation after the stray bytes is not where it is: %+v", fr.spans)
	}
	_ = fr.blanked()
}

// The same through a scan of a segment long enough to be cut into chunks,
// whose framing is read for every chunk.
func TestScanSegments_LongSegmentWithBytesThatAreNotUTF8(t *testing.T) {
	ResetScanCache()
	text := strings.Repeat("tool output \xff line with \"quoted words\" in it\n", 2000)
	segs := []extract.Segment{{Role: extract.RoleTool, Path: "messages[1].content", Text: text}}
	if _, err := cacheTestRegistry().ScanSegments(context.Background(), segs, PipelineConfig{}); err != nil {
		t.Fatalf("scan failed: %v", err)
	}
}
