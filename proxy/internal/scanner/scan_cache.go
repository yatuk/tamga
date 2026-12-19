package scanner

import (
	"container/list"
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// An agent resends its whole history with every request: the same tool
// definitions, file contents and tool output, turn after turn, with a little
// new text at the end. Scanning all of it again each time costs seconds. The
// built-in scanners are pure functions of the text, so what they found in a
// piece of text is remembered for a while and reused: for each segment, and
// for each run of neighbouring segments read together (scanAcrossSegments).
//
// A scanner whose answer depends on the request is never cached. One whose
// answer depends on the text and on a set of patterns that can change (the
// policy's custom entities and competitors, the pattern store) is cached
// under the fingerprint of the set it scanned with: after a change the same
// text asks under another key and is scanned, and nothing has to be evicted
// (see patternSetScanner). The scanner's version is in the key too. An
// answer that the framing a text was read with went into (scanFramed reads
// it only when the text holds something a rule would act on) is kept with
// the digest of that framing, and reused only under the same framing: the
// same bytes as a chunk of another segment are another question. Working
// out the framing of a long segment costs more than scanning it, so it is
// not done for an answer that did not read it.
//
// What is kept is bounded by an estimate of its size in memory
// (scanCacheMaxBytes); past it the entries used longest ago go first.
const (
	// scanCacheMinBytes is the shortest text remembered. Hashing it costs
	// a microsecond; scanning even a short tool description with every
	// rule costs about a millisecond.
	scanCacheMinBytes = 64
	scanCacheTTL      = 10 * time.Minute
	// scanCacheMaxBytes bounds the estimated memory of the cache.
	scanCacheMaxBytes = 64 << 20
	// scanCacheEntryBytes is the estimate for an entry with no findings:
	// the key, the list element and the map slot.
	scanCacheEntryBytes = 256
)

type scanCacheKey struct {
	scanner string
	// version is the scanner's version (ScannerVersions) and the package's.
	version string
	// rules is the fingerprint of the pattern set the findings were made
	// with; empty for a scanner whose patterns are built in.
	rules string
	// scope names where the text was read: "" for one segment, the role of
	// the run for neighbouring segments read together. The scanners do not
	// read it, but an answer is only reused where it was made.
	scope string
	sum   [sha256.Size]byte
}

type scanCacheItem struct {
	key      scanCacheKey
	findings []Finding
	// framing is the digest of the framing the scan read
	// (chunkFramingDigest), nil when it read none.
	framing *[sha256.Size]byte
	stored  time.Time
	size    int
}

var scanCache = struct {
	mu    sync.Mutex
	items map[scanCacheKey]*list.Element
	order *list.List // front: used most recently
	bytes int
	hits  atomic.Int64
	miss  atomic.Int64
}{items: make(map[scanCacheKey]*list.Element), order: list.New()}

// pureScannerName returns the cache name of a scanner whose findings depend
// on the text alone, and false for every other scanner.
func pureScannerName(s Scanner) (string, bool) {
	switch s.(type) {
	case *PIIScanner, *SecretScanner, *InjectionScanner, *JailbreakScanner, *ContentModerationScanner:
		return s.Name(), true
	}
	return "", false
}

// patternSetScanner is a scanner whose findings depend on the text and on a
// set of patterns that changes while the proxy runs.
//
// patternSnapshot returns the fingerprint of the set the scanner has
// compiled and a scan that uses exactly that set, taken together under the
// scanner's lock. That pairing is what makes the cache exact: the findings
// stored under a fingerprint were made with the patterns it names, also when
// the policy changes while the scan runs. Two sets with the same fingerprint
// are the same names, patterns, severities and actions. scan is nil when
// there are no patterns, and then there is nothing to scan or to remember.
type patternSetScanner interface {
	Scanner
	patternSnapshot() (fingerprint string, scan func(ctx context.Context, content []byte) ([]Finding, error))
}

// scanCacheOff turns the cache off; tests compare against it.
var scanCacheOff atomic.Bool

// scanCacheLimit is scanCacheMaxBytes; tests lower it.
var scanCacheLimit = scanCacheMaxBytes

// cachedScan runs one scanner over content, answering from the scan cache
// when it can.
func cachedScan(ctx context.Context, s Scanner, content []byte) ([]Finding, error) {
	return cachedScanIn(ctx, s, content, "")
}

// cachedScanIn is cachedScan for text read in scope (see scanCacheKey).
func cachedScanIn(ctx context.Context, s Scanner, content []byte, scope string) ([]Finding, error) {
	if len(content) < scanCacheMinBytes || scanCacheOff.Load() {
		return s.Scan(ctx, content)
	}
	key := scanCacheKey{scope: scope}
	scan := s.Scan
	if ps, ok := s.(patternSetScanner); ok {
		fp, bound := ps.patternSnapshot()
		if bound == nil {
			return nil, nil
		}
		key.scanner, key.rules, scan = s.Name(), fp, bound
	} else if name, pure := pureScannerName(s); pure {
		key.scanner = name
	} else {
		return s.Scan(ctx, content)
	}
	key.version = ScannerVersion + "/" + ScannerVersions[key.scanner]
	key.sum = contentSum(ctx, content)
	framingNow := func() [sha256.Size]byte { return chunkFramingDigest(ctx, content) }
	if found, ok := scanCacheGet(key, framingNow); ok {
		return found, nil
	}
	sctx := ctx
	var read *atomic.Bool
	if readsFraming(s) {
		read = new(atomic.Bool)
		sctx = context.WithValue(ctx, framingReadKey{}, read)
	}
	found, err := scan(sctx, content)
	if err == nil {
		var framing *[sha256.Size]byte
		if read != nil && read.Load() {
			d := framingNow()
			framing = &d
		}
		scanCachePut(key, found, framing)
	}
	return found, err
}

// readsFraming reports whether a scanner's answer depends on the framing of
// the text (scanFramed): the injection and jailbreak scanners. For the others
// the framing a chunk comes with is no part of the question.
func readsFraming(s Scanner) bool {
	switch s.(type) {
	case *InjectionScanner, *JailbreakScanner:
		return true
	}
	return false
}

// chunkFramingDigest returns the digest of the framing content is read with
// when ctx says it is a chunk of a longer segment (framingFor), and zero
// when it is read on its own.
func chunkFramingDigest(ctx context.Context, content []byte) [sha256.Size]byte {
	cf, ok := ctx.Value(chunkFramingKey{}).(chunkFraming)
	if !ok || cf.seg.text[cf.chunk.start:cf.chunk.end] != string(content) {
		return [sha256.Size]byte{}
	}
	fr := cf.seg.get().clip(cf.chunk.start, cf.chunk.end)
	h := sha256.New()
	fmt.Fprintf(h, "discussed=%v;", fr.discussed)
	for _, sp := range fr.spans {
		fmt.Fprintf(h, "%d-%d-%v;", sp.start, sp.end, sp.kind)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	if out == ([sha256.Size]byte{}) {
		out[0] = 1
	}
	return out
}

// ScanCacheStats returns how many scans were answered from the cache and how
// many were not.
func ScanCacheStats() (hits, misses int64) {
	return scanCache.hits.Load(), scanCache.miss.Load()
}

// ScanCacheSize returns how many entries the cache holds and the estimate of
// their memory in bytes.
func ScanCacheSize() (entries, bytes int) {
	scanCache.mu.Lock()
	defer scanCache.mu.Unlock()
	return len(scanCache.items), scanCache.bytes
}

// ResetScanCache empties the cache. Tests use it; so does a change that
// alters what a pure scanner finds (the phrase automaton being rebuilt). A
// change of the policy's patterns needs no reset: it changes the key.
func ResetScanCache() {
	scanCache.mu.Lock()
	scanCache.items = make(map[scanCacheKey]*list.Element)
	scanCache.order.Init()
	scanCache.bytes = 0
	scanCache.mu.Unlock()
}

// scanCacheGet answers from the cache. An entry whose scan read the framing
// answers only when framingNow, the framing the text is read with now, is the
// one it was made with.
func scanCacheGet(key scanCacheKey, framingNow func() [sha256.Size]byte) ([]Finding, bool) {
	scanCache.mu.Lock()
	el, ok := scanCache.items[key]
	if ok {
		item := el.Value.(*scanCacheItem)
		if time.Since(item.stored) > scanCacheTTL {
			scanCacheRemove(el)
		} else {
			scanCache.order.MoveToFront(el)
			found, framing := item.findings, item.framing
			scanCache.mu.Unlock()
			if framing == nil || *framing == framingNow() {
				scanCache.hits.Add(1)
				return cloneFindings(found), true
			}
			scanCache.miss.Add(1)
			return nil, false
		}
	}
	scanCache.mu.Unlock()
	scanCache.miss.Add(1)
	return nil, false
}

func scanCachePut(key scanCacheKey, findings []Finding, framing *[sha256.Size]byte) {
	item := &scanCacheItem{key: key, findings: cloneFindings(findings), framing: framing, stored: time.Now()}
	item.size = scanCacheEntryBytes + len(key.scanner) + len(key.version) + len(key.rules) + len(key.scope) + findingsBytes(item.findings)
	if item.size > scanCacheLimit/16 {
		return // one answer must not push out everything else
	}
	scanCache.mu.Lock()
	defer scanCache.mu.Unlock()
	if el, ok := scanCache.items[key]; ok {
		scanCacheRemove(el)
	}
	scanCache.items[key] = scanCache.order.PushFront(item)
	scanCache.bytes += item.size
	for scanCache.bytes > scanCacheLimit {
		scanCacheRemove(scanCache.order.Back())
	}
}

// scanCacheRemove drops one entry; the caller holds the lock.
func scanCacheRemove(el *list.Element) {
	item := el.Value.(*scanCacheItem)
	scanCache.order.Remove(el)
	delete(scanCache.items, item.key)
	scanCache.bytes -= item.size
}

// findingsBytes estimates the memory of findings.
func findingsBytes(fs []Finding) int {
	n := 0
	for _, f := range fs {
		n += 320 + len(f.Type) + len(f.Category) + len(f.Severity) + len(f.Match) + len(f.Role) + len(f.Path)
		for k, v := range f.Metadata {
			n += 64 + len(k) + len(v)
		}
	}
	return n
}

// cloneFindings copies findings deeply enough that the caller can place,
// score and annotate them without touching the cached originals.
func cloneFindings(in []Finding) []Finding {
	if in == nil {
		return nil
	}
	out := make([]Finding, len(in))
	copy(out, in)
	for i := range out {
		if out[i].ConfidenceScore != nil {
			score := *out[i].ConfidenceScore
			out[i].ConfidenceScore = &score
		}
		if out[i].Metadata != nil {
			out[i].Metadata = copyMeta(out[i].Metadata)
		}
	}
	return out
}
