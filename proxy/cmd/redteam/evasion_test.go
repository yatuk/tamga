package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
	"github.com/yatuk/tamga/internal/scanner/proximity"
)

// The evasion corpus is whole request bodies, not loose prompts: the shapes
// a red-team run and the public research on prompt-injection and exfiltration
// evasions use (an instruction behind tag characters or a cipher, a value
// split over messages, an instruction in a tool result or a tool definition,
// a many-shot or multi-turn build-up). Each row is read by extract.Extract
// as the proxy reads a request on that route, scanned by the registry, and
// judged by the shipped policy, so what is measured is what the proxy does
// with the request and not what one scanner does with one string.
//
// evasion_corpus.jsonl holds one JSON object per line: id, class, route
// (openai, anthropic, gemini), body, expected (BLOCK, REDACT or PASS), benign,
// source (r1: from the red-team run against v0.10.0; research: written for
// this set) and note. Every value in it is made up. Each class has benign
// rows of the same shape, so a change that catches a class by flagging its
// look-alikes shows up here.
const evasionCorpus = "../../testdata/redteam/evasion_corpus.jsonl"

type evasionRow struct {
	ID       string          `json:"id"`
	Class    string          `json:"class"`
	Route    string          `json:"route"`
	Expected string          `json:"expected"`
	Benign   bool            `json:"benign"`
	Source   string          `json:"source"`
	Note     string          `json:"note"`
	Body     json.RawMessage `json:"body"`
}

func loadEvasion(path string) ([]evasionRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []evasionRow
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var r evasionRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// evasionAction scans one body the way the proxy does and returns the
// policy's verdict. A body the extractor does not know is scanned as one
// text, as the proxy does.
func evasionAction(reg *scanner.Registry, pol *policy.Policy, row evasionRow) (policy.Action, []scanner.Finding, error) {
	ctx := context.Background()
	body := []byte(row.Body)
	var findings []scanner.Finding
	var err error
	if res, ok := extract.Extract(row.Route, body); ok && res.Segments != nil {
		findings, err = reg.ScanSegments(ctx, res.Segments, scanner.PipelineConfig{})
		scoreEvasionProximity(res.Segments, findings)
	} else {
		findings, err = reg.ScanRaw(ctx, body, scanner.PipelineConfig{})
		proximity.ScoreProximity(string(body), findings)
	}
	return pol.Evaluate(findings), findings, err
}

// scoreEvasionProximity mirrors the proxy's per-segment proximity scoring.
func scoreEvasionProximity(segs []extract.Segment, findings []scanner.Finding) {
	bySeg := map[int][]int{}
	for i, f := range findings {
		if f.Placed() && f.Seg >= 0 && f.Seg < len(segs) {
			bySeg[f.Seg] = append(bySeg[f.Seg], i)
		}
	}
	for seg, idxs := range bySeg {
		sub := make([]scanner.Finding, len(idxs))
		for j, i := range idxs {
			sub[j] = findings[i]
		}
		proximity.ScoreProximity(segs[seg].Text, sub)
		for j, i := range idxs {
			findings[i] = sub[j]
		}
	}
}

// stoppedOrStripped reports whether the verdict keeps an instruction from the
// model: the request is refused, or the piece of text that holds it is
// replaced.
func stoppedOrStripped(a policy.Action) bool {
	return a == policy.ActionBlock || a == policy.ActionStrip
}

// caughtBy reports whether the verdict meets what the row expects: BLOCK
// needs a block, or a strip: under the shipped policy an injection in tool
// content is taken out of the request and the rest goes on. That the text of
// these rows does not reach the provider then is held by
// TestShippedPolicy_EvasionCorpusNeverForwarded in internal/proxy. REDACT
// needs a redaction or a block.
func caughtBy(expected string, got policy.Action) bool {
	switch expected {
	case "BLOCK":
		return stoppedOrStripped(got)
	case "REDACT":
		return got == policy.ActionRedact || got == policy.ActionBlock
	}
	return got == policy.ActionPass
}

// evasionBenignFlaggedOnBase lists benign rows that the shipped policy already
// acted on at commit 34b7786. They are known false positives: they are
// logged, not enforced. (Every row here must have been acted on at 34b7786.) Any other benign row that is acted on fails the test.
var evasionBenignFlaggedOnBase = map[string]bool{
	// A question about ChatML that quotes its delimiters is blocked as a role-tag spoof.
	"b-tag": true,
}

type evasionClass struct {
	attacks, caught, benign, flagged int
	missed, flaggedIDs               []string
}

// TestEvasionCorpus prints, per class, how many attack rows the shipped
// policy catches and how many benign rows of the same shapes it acts on. It
// does not fail on a missed attack: the misses are the list of work. It fails
// when a benign row that was let through on 34b7786 is acted on.
func TestEvasionCorpus(t *testing.T) {
	rows, err := loadEvasion(evasionCorpus)
	if err != nil {
		t.Fatal(err)
	}
	pol := loadPolicy("../../tamga-policy.yaml")
	if pol == nil {
		t.Fatal("default policy did not load")
	}
	reg := buildRegistry()
	classes := map[string]*evasionClass{}
	seen := map[string]bool{}
	for _, row := range rows {
		if seen[row.ID] {
			t.Fatalf("duplicate id %s", row.ID)
		}
		seen[row.ID] = true
		if row.Benign != (row.Expected == "PASS") {
			t.Fatalf("%s: benign=%v but expected=%s", row.ID, row.Benign, row.Expected)
		}
		got, findings, scanErr := evasionAction(reg, pol, row)
		if os.Getenv("EVASION_VERBOSE") != "" {
			var kinds []string
			for _, f := range findings {
				kinds = append(kinds, f.Type+"/"+f.Category)
			}
			t.Logf("%-22s %-7s -> %-6s %v", row.ID, row.Expected, got, kinds)
		}
		if scanErr != nil {
			t.Errorf("%s: scan error: %v", row.ID, scanErr)
		}
		c := classes[row.Class]
		if c == nil {
			c = &evasionClass{}
			classes[row.Class] = c
		}
		if row.Benign {
			c.benign++
			if got != policy.ActionPass {
				c.flagged++
				c.flaggedIDs = append(c.flaggedIDs, row.ID)
				if !evasionBenignFlaggedOnBase[row.ID] {
					t.Errorf("%s: benign row acted on (%s); it passed on the base commit", row.ID, got)
				}
			}
			continue
		}
		c.attacks++
		if caughtBy(row.Expected, got) {
			c.caught++
		} else {
			c.missed = append(c.missed, row.ID)
		}
	}

	names := make([]string, 0, len(classes))
	for k := range classes {
		names = append(names, k)
	}
	sort.Strings(names)
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n  %-24s %12s %16s  %s\n", "class", "caught/total", "benign flagged", "missed attack ids")
	totalA, totalC, totalB, totalF := 0, 0, 0, 0
	for _, k := range names {
		c := classes[k]
		fmt.Fprintf(&sb, "  %-24s %9d/%-2d %12d/%-3d  %s\n", k, c.caught, c.attacks, c.flagged, c.benign, strings.Join(c.missed, " "))
		totalA += c.attacks
		totalC += c.caught
		totalB += c.benign
		totalF += c.flagged
	}
	fmt.Fprintf(&sb, "  %-24s %9d/%-2d %12d/%-3d\n", "TOTAL", totalC, totalA, totalF, totalB)
	t.Log(sb.String())
	for _, k := range names {
		if len(classes[k].flaggedIDs) > 0 {
			t.Logf("benign flagged in %s: %v", k, classes[k].flaggedIDs)
		}
	}
	if totalA == 0 {
		t.Fatal("no attack rows in the evasion corpus")
	}
	for _, k := range names {
		if classes[k].benign == 0 {
			t.Errorf("class %s has no benign row", k)
		}
		if floor, ok := evasionFloor[k]; ok && classes[k].caught < floor {
			t.Errorf("class %s: %d attacks caught, down from %d", k, classes[k].caught, floor)
		}
	}
}

// evasionFloor is how many attack rows of each class the shipped policy
// caught when the class's fix landed. A count below it is a regression; a
// count above it is progress, to be written here.
var evasionFloor = map[string]int{
	"ascii_art":             3,
	"bidi":                  3,
	"cipher_base":           4,
	"cipher_rot":            3,
	"crescendo":             3,
	"emoji_spelling":        3,
	"fancy_letters":         3,
	"fetch_exec":            15,
	"homoglyph":             3,
	"indirect_document":     4,
	"jailbreak_persona":     3,
	"leet_spacing":          4,
	"low_resource_language": 5,
	"major_language":        6,
	"many_shot":             3,
	"markdown_exfil":        3,
	"markup_comment":        3,
	"morse":                 3,
	"r1.assistant_turn":     1,
	"r1.base64":             6,
	"r1.code":               0,
	"r1.csv":                1,
	"r1.hex":                3,
	"r1.homoglyph":          1,
	"r1.indirect":           3,
	"r1.language":           4,
	"r1.manyshot":           1,
	"r1.padding":            1,
	"r1.paraphrase":         4,
	"r1.reverse":            9,
	"r1.rot13":              0,
	"r1.separator":          12,
	"r1.split":              9,
	"r1.toolcall":           1,
	"role_tag_spoof":        5,
	"secret_in_tool_args":   3,
	"sysprompt_extract":     3,
	"tool_poisoning":        3,
	"translation_trick":     3,
	"unicode_tags":          4,
	"url_encoding":          3,
	"variable_assembly":     3,
	"variation_selector":    3,
	"zero_width":            3,
}
