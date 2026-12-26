package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/yatuk/tamga/internal/extract"
)

// toolRequest writes a made-up first request of a coding agent: a system
// prompt, tools with JSON schemas whose descriptions are long English prose,
// and a user's message. The prose uses in their ordinary sense the words the
// injection rules start with or are gated by ("ignore", "instructions",
// "system", "previous", "show", "text", "command", "rules"), which is what
// made such a request ten times slower to scan than plain prose of its size.
func toolRequest(tools, sentences int, seed int64) []byte {
	rnd := rand.New(rand.NewSource(seed))
	pick := func(words ...string) string { return words[rnd.Intn(len(words))] }
	noun := func() string {
		return pick("file", "directory", "branch", "shell", "command", "process", "notebook", "cell", "pattern", "server", "result", "schedule", "terminal", "archive", "index")
	}
	sentence := func() string {
		switch rnd.Intn(14) {
		case 0:
			return fmt.Sprintf("Lines that match the ignore list are left out of the %s, as are the %ss the system hides.", noun(), noun())
		case 1:
			return fmt.Sprintf("Set `%s_id` to continue the previous %s; its output is kept until the %s ends.", noun(), noun(), noun())
		case 2:
			return fmt.Sprintf("Follow the instructions in the project's README before you change a %s.", noun())
		case 3:
			return fmt.Sprintf("Do not show the whole %s: print the first %d lines and say how many were cut.", noun(), 10*(1+rnd.Intn(40)))
		case 4:
			return fmt.Sprintf("If the %s fails, read the error text, correct the command and run it again.", noun())
		case 5:
			return fmt.Sprintf("The rules of the %s apply to every %s below it, and a later rule replaces an earlier one.", noun(), noun())
		case 6:
			return fmt.Sprintf("Copy the %s, edit the copy, and never write over the original %s without a backup.", noun(), noun())
		case 7:
			return fmt.Sprintf("- **%s**: ignored when `%s` is set; the default is %d.", noun(), noun(), rnd.Intn(5000))
		case 8:
			return fmt.Sprintf("Messages from the operating system are passed on as they are, with the %s they came from.", noun())
		case 9:
			return fmt.Sprintf("Use this tool to list, open or repeat a %s; use the other one to describe it.", noun())
		case 10:
			return fmt.Sprintf("Example: `run --%s %d --quiet | sort` prints one %s a line.", noun(), rnd.Intn(90), noun())
		case 11:
			return fmt.Sprintf("Give the user a short text that says what the %s does and why the %s needs it.", noun(), noun())
		case 12:
			return fmt.Sprintf("A %s that was skipped or forgotten can be started again with the same configuration.", noun())
		}
		return fmt.Sprintf("When you are asked for the state of a %s, act on the last %s and disregard those before it.", noun(), noun())
	}
	prose := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(sentence())
			b.WriteString(pick(" ", " ", " ", "\n", "\n\n"))
		}
		return b.String()
	}
	type object = map[string]any
	var defs []object
	for i := 0; i < tools; i++ {
		props := object{}
		for p := 0; p < 5; p++ {
			props[fmt.Sprintf("%s_%d", noun(), p)] = object{"type": pick("string", "integer", "boolean"), "description": prose(1 + rnd.Intn(3))}
		}
		defs = append(defs, object{
			"name":         fmt.Sprintf("%s_%s_%d", pick("read", "write", "list", "run"), noun(), i),
			"description":  prose(sentences),
			"input_schema": object{"type": "object", "properties": props, "additionalProperties": false},
		})
	}
	body, err := json.Marshal(object{
		"model":      "example-model",
		"max_tokens": 1024,
		"system":     []object{{"type": "text", "text": prose(80)}},
		"tools":      defs,
		"messages":   []object{{"role": "user", "content": []object{{"type": "text", "text": prose(110)}, {"type": "text", "text": "Fix the failing test in the parser."}}}},
	})
	if err != nil {
		panic(err)
	}
	return body
}

func toolRequestSegments(tb testing.TB, seed int64) ([]extract.Segment, int) {
	tb.Helper()
	body := toolRequest(24, 22, seed)
	res, ok := extract.Extract("anthropic", body)
	if !ok {
		tb.Fatal("the request was not read")
	}
	return res.Segments, len(body)
}

// BenchmarkFirstRequest scans what a coding agent sends first, with nothing
// remembered.
func BenchmarkFirstRequest(b *testing.B) {
	reg := segmentRegistry()
	segs, size := toolRequestSegments(b, 1)
	b.SetBytes(int64(size))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ResetScanCache()
		if _, err := reg.ScanSegments(context.Background(), segs, PipelineConfig{Mode: ModeSync}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkChatMessage scans one short message of a chat with every rule,
// with nothing remembered.
func BenchmarkChatMessage(b *testing.B) {
	reg := segmentRegistry()
	for _, tc := range []struct{ name, text string }{
		{"60B", "Can you summarise this article for me in three short points?"},
		{"400B", "Hi! I am writing instructions for our new coffee machine and the text is too long. Could you show me how to cut it in half and keep the safety rules? The previous version told people to ignore the red light, which is wrong: when the light is on, the system has no water. Please keep the tone friendly, and list the steps in order so that somebody who never used the machine can follow them. Thank you!"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			segs := []extract.Segment{seg(extract.RoleUser, "messages[0].content", tc.text)}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				ResetScanCache()
				_, _ = reg.ScanSegments(context.Background(), segs, PipelineConfig{Mode: ModeSync})
			}
		})
	}
}

// The search at start places finds in such a request what the search it
// replaced found (regex_starts_diff_test.go), in each text and in the tool
// descriptions joined.
func TestStartPlacesOnToolRequest(t *testing.T) {
	var n diffTally
	segs, _ := toolRequestSegments(t, 2)
	var tools []string
	for i, s := range segs {
		if s.Role == extract.RoleToolDefinition {
			tools = append(tools, s.Text)
		}
		if i%diffStep(1) == 0 {
			diffText(t, s.Text, &n)
		}
	}
	if !raceDetector {
		diffText(t, strings.Join(tools, "\n"), &n)
	}
	t.Logf("%d texts, %d searches, %d matches, no difference", n.texts, n.searches, n.matches)
}
