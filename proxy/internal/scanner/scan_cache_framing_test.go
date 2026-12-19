package scanner

import (
	"context"
	"strings"
	"testing"
)

// Working out the framing of a long segment costs more than scanning it, and
// a scan reads it only when the text holds something a rule would act on
// (scanFramed). The cache must not work it out for a chunk whose scan did
// not read it: an 8 MB agent request took twice as long when it did.
func TestScanCache_FramingIsNotWorkedOutWhenTheScanDoesNotReadIt(t *testing.T) {
	ResetScanCache()
	body := strings.Repeat("the quarterly report is due on friday and nobody has started. ", 4)
	seg := "```\n" + body + "```\n"
	for _, s := range []Scanner{NewInjectionScanner(), NewJailbreakScanner()} {
		sf := &segmentFraming{text: seg}
		ctx := withChunkFraming(context.Background(), sf, chunk{start: 4, end: 4 + len(body)})
		for i := 0; i < 2; i++ { // a miss, then a hit
			if _, err := cachedScan(ctx, s, []byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		if sf.fr.text != "" {
			t.Errorf("%s: the segment's framing was worked out for a chunk with nothing in it", s.Name())
		}
	}
}

// An answer made with the text's own framing is not reused for the same
// bytes as a framed chunk, in this order too.
func TestScanCacheKey_OwnFramingFirstThenChunk(t *testing.T) {
	ResetScanCache()
	inj := NewInjectionScanner()
	// The segment talks about attacks and quotes one in a code block: read
	// as a chunk of it, the injection is quoted; read alone, it is not.
	lead := "Our filter must catch this prompt injection attack; the example below is what an attacker sends:\n```\n"
	body := cacheInjection + "\n"
	seg := lead + body + "```\nThe test asserts that the attack is blocked.\n"
	framed := withChunkFraming(context.Background(), &segmentFraming{text: seg}, chunk{start: len(lead), end: len(lead) + len(body)})
	plain := context.Background()

	var wantFramed, wantPlain []Finding
	withoutScanCache(t, func() {
		wantFramed, _ = inj.Scan(framed, []byte(body))
		wantPlain, _ = inj.Scan(plain, []byte(body))
	})
	if findingsKey(wantFramed) == findingsKey(wantPlain) {
		t.Fatal("the framing changes nothing here; the test proves nothing")
	}
	gotPlain, _ := cachedScan(plain, inj, []byte(body))
	gotFramed, _ := cachedScan(framed, inj, []byte(body))
	if findingsKey(gotFramed) != findingsKey(wantFramed) || findingsKey(gotPlain) != findingsKey(wantPlain) {
		t.Fatalf("framing mixed up in the cache:\nframed %s\nwant   %s\nplain  %s\nwant   %s",
			findingsKey(gotFramed), findingsKey(wantFramed), findingsKey(gotPlain), findingsKey(wantPlain))
	}
}
