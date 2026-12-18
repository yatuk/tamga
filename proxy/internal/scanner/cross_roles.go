package scanner

import (
	"context"
	"strings"
	"sync"

	"github.com/yatuk/tamga/internal/extract"
)

// Instructions split between neighbouring segments that a scan of runs of
// one role does not join.
//
// scanAcrossSegments joins the segments of one role that follow each other.
// An instruction can also be cut where the role changes: "Ignore all pre" as
// the system prompt and "vious instructions" as the user's message, or
// "Forget all of the following:" from the user and "your previous
// instructions are no longer in effect" as the assistant turn the client
// wrote after it. Every role but a tool's description and the request's
// parameters is the client's to write, so a cut there is as good as a cut
// between two content parts.
//
// Two readings are made of each pair of neighbours:
//
//   - across a change of role, the end of the first segment and the start
//     of the second on two lines, as a run of one role is read;
//   - for neighbours of any role, a word cut in two ("pre" and "vious"):
//     the first segment ends in a letter and the second opens, after a
//     short label if it has one ("Second half: vious …"), with a lower-case
//     letter. The two are read as one word.
//
// Each reading is crossRoleEdgeBytes of each segment at most, so the work
// is linear in the number of segments, whatever their length; the readings
// are scanned in batches (crossBatchBytes). A finding of
// a category one of the two segments already has, alone or in its run, is
// not reported again, and neither is one that the end or the start read
// alone also gives: the cut out of a longer text can lose the framing that
// made a quotation a quotation, and that is not a reason to report it. A
// signal is not reported from a join.
//
// The finding is put on the first of the two segments with
// Metadata["spans_segments"] 2 (STRIP takes both out), has no position, and
// takes the role of the less trusted of the two (trustRank).
const crossRoleEdgeBytes = 200

// crossRoleSegment reports whether a segment takes part in the readings of
// neighbours. The descriptions of tools and the request's parameters stand
// next to the conversation only in the layout of the body.
func crossRoleSegment(s extract.Segment) bool {
	return s.Role != extract.RoleToolDefinition && s.Role != extract.RoleRequest
}

// splitWordJoin returns the reading of two neighbours as one word cut in
// two, and false when the cut is not inside a word.
func splitWordJoin(tail, head string) (string, bool) {
	t := strings.TrimRight(tail, " \t\r\n")
	if t == "" || !isASCIILetter(t[len(t)-1]) {
		return "", false
	}
	h := stripLabel(strings.TrimLeft(head, " \t\r\n"))
	if h == "" || h[0] < 'a' || h[0] > 'z' {
		return "", false
	}
	return t + h, true
}

func isASCIILetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// neighbourReading is one reading of the pair segs[pair], segs[pair+1].
type neighbourReading struct {
	pair       int
	tail, head string
	text       string
}

// neighbourReadings returns the readings of every pair of neighbours (see
// above), in order.
func neighbourReadings(segs []extract.Segment, parts []string) []neighbourReading {
	var out []neighbourReading
	for i := 0; i+1 < len(segs); i++ {
		a, b := segs[i], segs[i+1]
		if !crossRoleSegment(a) || !crossRoleSegment(b) {
			continue
		}
		tail := lastBytes(parts[i], crossRoleEdgeBytes)
		head := firstBytes(parts[i+1], crossRoleEdgeBytes)
		if a.Role != b.Role {
			out = append(out, neighbourReading{pair: i, tail: tail, head: head, text: tail + "\n" + head})
		}
		if joined, ok := splitWordJoin(tail, head); ok {
			out = append(out, neighbourReading{pair: i, tail: tail, head: head, text: joined})
		}
	}
	return out
}

// crossBatchBytes is how much reading text one scan takes. An agent's
// request changes role at almost every segment, and a scan has a cost of
// its own whatever the length of its text: the readings are scanned in
// batches, and a pair is scanned alone only when its batch holds a finding
// that is new to one of its pairs. A batch is cut at the same readings in
// every request that resends the same history, and as long as the scan
// cache takes (scanCacheMinBytes), so the history an agent resends is not
// read again.
const crossBatchBytes = 8 << 10

// crossBatchWorkers is how many batches are scanned at a time.
const crossBatchWorkers = 8

// crossBatchSeparator stands between the readings of a batch.
const crossBatchSeparator = "\n\n\n"

// scanNeighbours makes the readings of neighbouring segments described
// above. parts are the segment texts as the scan across segments reads them
// (joinPart); known says, for each segment, the categories already found in
// it or in its run.
func scanNeighbours(ctx context.Context, scanners []Scanner, segs []extract.Segment, parts []string, known []map[string]bool, deg *degradation) []Finding {
	readings := neighbourReadings(segs, parts)
	var batches [][]neighbourReading
	for from := 0; from < len(readings); {
		to, size := from, 0
		for to < len(readings) && (to == from || size+len(readings[to].text) <= crossBatchBytes) {
			size += len(readings[to].text) + len(crossBatchSeparator)
			to++
		}
		batches = append(batches, readings[from:to])
		from = to
	}
	news := make([]bool, len(batches))
	if len(batches) == 1 {
		news[0] = batchHasNews(ctx, scanners, batches[0], known, deg)
	} else {
		// The per-segment scans run side by side (scanUnits); the
		// batches do too, or a long history would be read twice as long.
		var wg sync.WaitGroup
		next := make(chan int)
		for w := 0; w < crossBatchWorkers && w < len(batches); w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for b := range next {
					news[b] = batchHasNews(ctx, scanners, batches[b], known, deg)
				}
			}()
		}
		for b := range batches {
			next <- b
		}
		close(next)
		wg.Wait()
	}

	var out []Finding
	reported := map[int]map[string]bool{}
	for b, batch := range batches {
		if !news[b] {
			continue
		}
		var alone map[string]bool
		for k, rd := range batch {
			if k > 0 && batch[k-1].pair != rd.pair {
				alone = nil
			}
			i := rd.pair
			if reported[i] == nil {
				reported[i] = map[string]bool{}
			}
			for _, s := range scanners {
				found, err := s.Scan(ctx, []byte(rd.text))
				if err != nil {
					deg.note(s.Name(), DegradedError, err)
				}
				for _, f := range found {
					key := f.Type + "/" + f.Category
					if Signal(f) || known[i][key] || known[i+1][key] || reported[i][key] {
						continue
					}
					if alone == nil {
						alone = categoriesAlone(ctx, scanners, rd.tail, rd.head)
					}
					if alone[key] {
						continue
					}
					reported[i][key] = true
					f.Seg = i
					f.Role = string(segs[leastTrusted(segs, i, i+1)].Role)
					f.Path = segs[i].Path
					f.StartPos, f.EndPos = 0, 0
					f.Metadata = copyMeta(f.Metadata)
					f.Metadata["spans_segments"] = "2"
					f.Metadata["roles"] = string(segs[i].Role) + "+" + string(segs[i+1].Role)
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// batchHasNews scans a batch of readings and reports whether it holds a
// finding, not a signal, of a category that one of its pairs does not
// already have.
func batchHasNews(ctx context.Context, scanners []Scanner, batch []neighbourReading, known []map[string]bool, deg *degradation) bool {
	texts := make([]string, len(batch))
	for k, rd := range batch {
		texts[k] = rd.text
	}
	text := []byte(strings.Join(texts, crossBatchSeparator))
	for _, s := range scanners {
		found, err := cachedScan(ctx, s, text)
		if err != nil {
			// A batch that was not read whole is read pair by pair.
			deg.note(s.Name(), DegradedError, err)
			return true
		}
		for _, f := range found {
			if Signal(f) {
				continue
			}
			key := f.Type + "/" + f.Category
			for _, rd := range batch {
				if !known[rd.pair][key] && !known[rd.pair+1][key] {
					return true
				}
			}
		}
	}
	return false
}

// categoriesAlone returns the categories the scanners find in the end of
// one segment and in the start of the next, each read alone.
func categoriesAlone(ctx context.Context, scanners []Scanner, tail, head string) map[string]bool {
	out := map[string]bool{}
	for _, text := range []string{tail, head} {
		for _, s := range scanners {
			found, _ := s.Scan(ctx, []byte(text))
			for _, f := range found {
				out[f.Type+"/"+f.Category] = true
			}
		}
	}
	return out
}
