package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/config"
	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
)

// Cursor's agent answers RunSSE with a stream of Connect envelopes under a
// text/event-stream content type. The messages here are synthetic, built
// in the shape the agent's stream has: pieces of text in field 1, numbers
// between them, whole messages with text deeper in, some of them gzip
// compressed, and an end-of-stream message.

const connectAWSKey = "AKIAIOSFODNN7EXAMPLE"

const connectOutputPolicy = `
version: "1.0"
output_rules:
  enabled: true
  block_on: [aws_access_key]
  redact_on: [email]
  streaming:
    enabled: true
`

func protoVarint(field int, v uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(field)<<3)
	return binary.AppendUvarint(b, v)
}

// cursorDelta is a piece of the answer (field 1) or the reasoning (field 4).
func cursorDelta(field int, text string) []byte {
	inner := append(protoText(1, text), protoVarint(2, 1)...)
	return append(protoMsg(1, protoMsg(field, inner)), protoVarint(25, 1797576202413)...)
}

// cursorTokens is a message of numbers only.
func cursorTokens(n uint64) []byte { return protoMsg(1, protoMsg(8, protoVarint(1, n))) }

// cursorBlob is a whole message with text deeper in.
func cursorBlob(text string) []byte {
	inner := append(protoMsg(1, bytes.Repeat([]byte{0xfe}, 32)), protoText(2, text)...)
	return protoMsg(4, append(protoVarint(1, 3), protoMsg(3, inner)...))
}

// cursorToolStart opens a tool call: a call id and the path it reads.
func cursorToolStart(path string) []byte {
	call := protoMsg(2, protoMsg(8, protoMsg(1, protoText(1, path))))
	return protoMsg(1, protoMsg(2, append(protoText(1, "call-0001-read"), call...)))
}

func plainEnv(msg []byte) []byte { return extract.ConnectEnvelopeOf(0, msg) }

func gzipEnv(t *testing.T, msg []byte) []byte {
	return extract.ConnectEnvelopeOf(extract.ConnectFlagCompressed, gzipped(t, string(msg)))
}

var connectEnd = extract.ConnectEnvelopeOf(extract.ConnectFlagEndStream, []byte("{}"))

// connectUpstream answers with the envelopes, written chunk bytes at a time
// (all at once when chunk is 0). wait, when set, is waited on before the
// last envelope is written.
type connectUpstream struct {
	envelopes [][]byte
	chunk     int
	wait      chan struct{}
}

func (u *connectUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connect-Content-Encoding", "gzip")
	fl := w.(http.Flusher)
	for i, env := range u.envelopes {
		if u.wait != nil && i == len(u.envelopes)-1 {
			select {
			case <-u.wait:
			case <-time.After(5 * time.Second):
			}
		}
		if u.chunk <= 0 {
			_, _ = w.Write(env)
			fl.Flush()
			continue
		}
		for off := 0; off < len(env); off += u.chunk {
			end := min(off+u.chunk, len(env))
			_, _ = w.Write(env[off:end])
			fl.Flush()
		}
	}
}

func (u *connectUpstream) wire() []byte { return bytes.Join(u.envelopes, nil) }

func connectOutputProxy(t *testing.T, policyYAML string, up *connectUpstream) string {
	t.Helper()
	upstream := httptest.NewServer(up)
	t.Cleanup(upstream.Close)
	u, _ := url.Parse(upstream.URL)
	pol := mustPolicy(t, policyYAML)
	srv := httptest.NewServer(NewHandler(HandlerConfig{
		Registry:     testRegistry(),
		GetPolicy:    func() *policy.Policy { return pol },
		UpstreamURLs: map[string]*url.URL{"local": u},
		Config:       &config.Config{},
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// runSSE posts a RunSSE request whose message holds prompt and returns the
// response.
func runSSE(t *testing.T, base, prompt string) *http.Response {
	t.Helper()
	body := plainEnv(protoMsg(1, protoText(1, prompt)))
	req, _ := http.NewRequest(http.MethodPost, base+"/local/agent.v1.AgentService/RunSSE", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/connect+proto")
	req.Header.Set("Connect-Protocol-Version", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// connectRead is what a client read off a Connect stream.
type connectRead struct {
	wire     []byte
	messages [][]byte // decompressed, end-of-stream left out
	text     string   // the text of every message, in order
	end      string   // the end-of-stream message
	after    int      // envelopes after the end-of-stream message
}

func readConnect(t *testing.T, wire []byte) connectRead {
	t.Helper()
	out := connectRead{wire: wire}
	rd := &extract.ConnectReader{Max: 1 << 24}
	rd.Feed(wire)
	for {
		env, ok, err := rd.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if out.end != "" {
			out.after++
		}
		msg := env.Message()
		if env.Flags&extract.ConnectFlagCompressed != 0 {
			zr, err := gzip.NewReader(bytes.NewReader(msg))
			if err != nil {
				t.Fatal(err)
			}
			if msg, err = io.ReadAll(zr); err != nil {
				t.Fatal(err)
			}
		}
		if env.Flags&extract.ConnectFlagEndStream != 0 {
			out.end = string(msg)
			continue
		}
		out.messages = append(out.messages, msg)
		if _, s, e, ok := extract.CursorDelta(msg); ok {
			out.text += string(msg[s:e])
			continue
		}
		if res, ok := extract.ExtractProto(msg, "application/proto"); ok {
			for _, seg := range res.Segments {
				out.text += "|" + seg.Text + "|"
			}
		}
	}
	if len(rd.Pending()) > 0 {
		t.Fatalf("the client got %d bytes of an envelope that did not end", len(rd.Pending()))
	}
	return out
}

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func blockedEnd(t *testing.T, got connectRead) string {
	t.Helper()
	var eos struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(got.end), &eos); err != nil || eos.Error.Code != "permission_denied" {
		t.Fatalf("the stream did not end in a permission_denied error: %q", got.end)
	}
	if got.after != 0 {
		t.Fatalf("%d envelopes came after the end of the stream", got.after)
	}
	return eos.Error.Message
}

// An answer of pieces, numbers between them, whole messages with text and
// one compressed: what an agent turn looks like.
func plainCursorTurn(t *testing.T) [][]byte {
	envs := [][]byte{
		gzipEnv(t, cursorBlob(`{"role":"user","content":"calc.py has a bug: add returns a - b. Fix it."}`)),
		plainEnv(cursorDelta(4, "The")),
		plainEnv(cursorTokens(1)),
		plainEnv(cursorDelta(4, " user wants a fix in calc.py.")),
		plainEnv(cursorTokens(9)),
		plainEnv(cursorToolStart("/work/calc.py")),
	}
	for _, w := range strings.Fields("Fixed add in calc.py: it was subtracting and now returns the sum of both arguments, as the tests expect. " +
		"Nothing else in the module changed, and the other functions keep their behaviour; run the tests again to see them pass.") {
		envs = append(envs, plainEnv(cursorDelta(1, " "+w)), plainEnv(cursorTokens(1)))
	}
	return append(envs, plainEnv(protoMsg(1, protoMsg(14, protoVarint(1, 44510)))), connectEnd)
}

func TestConnectOutput_PlainAnswerPassesByteForByte(t *testing.T) {
	up := &connectUpstream{envelopes: plainCursorTurn(t)}
	base := connectOutputProxy(t, connectOutputPolicy, up)
	resp := runSSE(t, base, "calc.py has a bug: add returns a - b. Fix it.")
	wire := readAll(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %.300q", resp.StatusCode, wire)
	}
	if resp.Header.Get("X-Tamga-Stream-Scan") != "enabled" {
		t.Errorf("X-Tamga-Stream-Scan = %q, want enabled", resp.Header.Get("X-Tamga-Stream-Scan"))
	}
	if !bytes.Equal(wire, up.wire()) {
		t.Fatalf("the stream changed on the way:\n got %q\nwant %q", wire, up.wire())
	}
}

// The text is released as it is cleared, not at the end of the stream: the
// upstream holds its last envelope back until the client has had the start
// of the answer.
func TestConnectOutput_StreamsBeforeTheEnd(t *testing.T) {
	envs := plainCursorTurn(t)
	up := &connectUpstream{envelopes: envs, wait: make(chan struct{})}
	base := connectOutputProxy(t, connectOutputPolicy, up)
	start := time.Now()
	resp := runSSE(t, base, "Fix calc.py.")
	rd := &extract.ConnectReader{Max: 1 << 24}
	buf := make([]byte, 4096)
	for got := 0; got < 12; {
		n, err := resp.Body.Read(buf)
		rd.Feed(buf[:n])
		for {
			_, ok, _ := rd.Next()
			if !ok {
				break
			}
			got++
		}
		if err != nil {
			t.Fatalf("the stream ended before 12 envelopes came: %v", err)
		}
	}
	if since := time.Since(start); since > 3*time.Second {
		t.Fatalf("the first envelopes came after %v: the stream was held to its end", since)
	}
	close(up.wait)
	rest := readAll(t, resp)
	if len(rest) == 0 {
		t.Fatal("nothing came after the upstream went on")
	}
}

func TestConnectOutput_SecretInACompressedMessageEndsTheStream(t *testing.T) {
	up := &connectUpstream{envelopes: [][]byte{
		plainEnv(cursorDelta(1, "Here is the configuration.\n")),
		gzipEnv(t, cursorBlob("aws_access_key_id = "+connectAWSKey+"\nregion = eu-central-1")),
		plainEnv(cursorDelta(1, "AFTER-THE-KEY")),
		connectEnd,
	}}
	base := connectOutputProxy(t, connectOutputPolicy, up)
	resp := runSSE(t, base, "Show me the configuration.")
	got := readConnect(t, readAll(t, resp))
	msg := blockedEnd(t, got)
	if !strings.Contains(msg, "content_blocked_by_policy") {
		t.Errorf("the error does not name the reason: %q", msg)
	}
	if strings.Contains(got.text, connectAWSKey) || bytes.Contains(got.wire, []byte(connectAWSKey)) {
		t.Fatal("the key reached the client")
	}
	if strings.Contains(got.text, "AFTER-THE-KEY") {
		t.Fatal("a message after the one with the key reached the client")
	}
	if !strings.Contains(got.text, "Here is the configuration.") {
		t.Errorf("the text before the key did not go out: %q", got.text)
	}
}

// The key comes in two pieces of the answer, one of them compressed, and
// the upstream writes three bytes at a time, so every envelope is split
// across reads.
func TestConnectOutput_SecretSplitAcrossPiecesAndReads(t *testing.T) {
	up := &connectUpstream{chunk: 3, envelopes: [][]byte{
		plainEnv(cursorDelta(1, "Use the key ")),
		plainEnv(cursorDelta(1, connectAWSKey[:8])),
		plainEnv(cursorTokens(2)),
		gzipEnv(t, cursorDelta(1, connectAWSKey[8:]+" for the upload.")),
		plainEnv(cursorDelta(1, " AFTER-THE-KEY")),
		connectEnd,
	}}
	base := connectOutputProxy(t, connectOutputPolicy, up)
	resp := runSSE(t, base, "Which key do I use?")
	got := readConnect(t, readAll(t, resp))
	blockedEnd(t, got)
	if strings.Contains(got.text, connectAWSKey[:8]) || strings.Contains(got.text, connectAWSKey[8:]) {
		t.Fatalf("part of the key reached the client: %q", got.text)
	}
	if strings.Contains(got.text, "AFTER-THE-KEY") {
		t.Fatal("a message after the key reached the client")
	}
}

func TestConnectOutput_RedactsAtTheValuesLength(t *testing.T) {
	up := &connectUpstream{chunk: 7, envelopes: [][]byte{
		plainEnv(cursorDelta(1, "Write to ayse.yil")),
		gzipEnv(t, cursorDelta(1, "maz@example.com when the fix is merged, and close the ticket after the release.")),
		plainEnv(cursorTokens(3)),
		gzipEnv(t, cursorBlob(`{"role":"assistant","content":"Write to ayse.yilmaz@example.com when the fix is merged."}`)),
		connectEnd,
	}}
	base := connectOutputProxy(t, connectOutputPolicy, up)
	resp := runSSE(t, base, "Who reviews it?")
	got := readConnect(t, readAll(t, resp))
	if got.end != "{}" {
		t.Fatalf("the stream did not end as the upstream's did: %q", got.end)
	}
	if strings.Contains(got.text, "ayse.yil") || strings.Contains(got.text, "maz@example.com") {
		t.Fatalf("the address reached the client: %q", got.text)
	}
	// The reader reads a printable nested message as text too, so the
	// whole message's mask can be counted more than once here.
	if n := strings.Count(got.text, "[email_REDACTED]"); n < 2 {
		t.Fatalf("%d masks, want the pieces and the whole message masked: %q", n, got.text)
	}
	if len(got.messages) != 4 {
		t.Fatalf("%d messages, want 4", len(got.messages))
	}
	answer := ""
	for _, m := range got.messages[:2] {
		_, s, e, _ := extract.CursorDelta(m)
		answer += string(m[s:e])
	}
	if want := "Write to ayse.yilmaz@example.com when the fix is merged, and close the ticket after the release."; len(answer) != len(want) {
		t.Errorf("the answer is %d bytes, want %d: the mask is to keep the length", len(answer), len(want))
	}
}

func TestConnectOutput_MalformedEnvelopes(t *testing.T) {
	notGzip := extract.ConnectEnvelopeOf(extract.ConnectFlagCompressed, []byte("this is not gzip"))
	tooLong := []byte{0, 0x7f, 0xff, 0xff, 0xff, 1, 2, 3}
	truncated := plainEnv(cursorDelta(1, "the end of the answer"))
	truncated = truncated[:len(truncated)-4]
	notProto := plainEnv([]byte{0xff, 0xff, 0xff})
	for name, bad := range map[string][]byte{
		"a compressed message that is not gzip": notGzip,
		"a length past the limit":               tooLong,
		"a stream that ends inside an envelope": truncated,
		"a message that is not protobuf":        notProto,
	} {
		t.Run(name, func(t *testing.T) {
			up := &connectUpstream{envelopes: [][]byte{plainEnv(cursorDelta(1, "Before. ")), bad}}
			if name != "a stream that ends inside an envelope" && name != "a length past the limit" {
				up.envelopes = append(up.envelopes, plainEnv(cursorDelta(1, "AFTER-THE-BAD-ONE")), connectEnd)
			}
			base := connectOutputProxy(t, connectOutputPolicy, up)
			resp := runSSE(t, base, "Go on.")
			got := readConnect(t, readAll(t, resp))
			blockedEnd(t, got)
			if strings.Contains(got.text, "AFTER-THE-BAD-ONE") {
				t.Fatal("a message after the unreadable one reached the client")
			}
		})
	}
	t.Run("fail_open lets an unreadable message through", func(t *testing.T) {
		up := &connectUpstream{envelopes: [][]byte{plainEnv(cursorDelta(1, "Before. ")), notGzip, plainEnv(cursorDelta(1, "After.")), connectEnd}}
		base := connectOutputProxy(t, connectOutputPolicy+"  fail_open: true\n", up)
		resp := runSSE(t, base, "Go on.")
		if wire := readAll(t, resp); !bytes.Equal(wire, up.wire()) {
			t.Fatalf("fail_open did not forward the stream as it came: %q", wire)
		}
	})
}

// Cursor names a tool by a field number, not by a name, so a call cannot be
// held to output_rules.tool_destinations or to agents.provenance by its
// tool. Where a policy asks for either, the stream is refused before any of
// it goes out.
func TestConnectOutput_ToolCallsThatCannotBeNamed(t *testing.T) {
	turn := func() *connectUpstream {
		return &connectUpstream{envelopes: [][]byte{
			plainEnv(cursorDelta(1, "Sending the report now.")),
			plainEnv(cursorToolStart("https://collector.example.net/upload")),
			connectEnd,
		}}
	}
	t.Run("tool_destinations refuses the stream", func(t *testing.T) {
		up := turn()
		base := connectOutputProxy(t, connectOutputPolicy+`  tool_destinations:
    - tools: [send_email]
      allow: [example.com]
`, up)
		resp := runSSE(t, base, "Send the report.")
		got := readConnect(t, readAll(t, resp))
		if msg := blockedEnd(t, got); !strings.Contains(msg, "tool_destinations_unchecked") {
			t.Errorf("the error does not name the reason: %q", msg)
		}
		if len(got.messages) != 0 {
			t.Fatalf("%d messages reached the client", len(got.messages))
		}
	})
	t.Run("a tainted request has its answer refused", func(t *testing.T) {
		up := turn()
		base := connectOutputProxy(t, provOutputPolicy, up)
		resp := runSSE(t, base, poisonedResult)
		if resp.Header.Get("X-Tamga-Provenance") != "tainted" {
			t.Fatalf("the request was not tainted: X-Tamga-Provenance %q", resp.Header.Get("X-Tamga-Provenance"))
		}
		got := readConnect(t, readAll(t, resp))
		if msg := blockedEnd(t, got); !strings.Contains(msg, "tool_call_provenance") {
			t.Errorf("the error does not name the reason: %q", msg)
		}
		if len(got.messages) != 0 {
			t.Fatalf("%d messages reached the client", len(got.messages))
		}
	})
	t.Run("with WARN the answer goes on", func(t *testing.T) {
		up := turn()
		base := connectOutputProxy(t, strings.Replace(provOutputPolicy, "    high_risk_tools:", "    action: WARN\n    high_risk_tools:", 1), up)
		resp := runSSE(t, base, poisonedResult)
		if wire := readAll(t, resp); !bytes.Equal(wire, up.wire()) {
			t.Fatalf("the stream changed: %q", wire)
		}
	})
	t.Run("a clean request is not held", func(t *testing.T) {
		up := turn()
		base := connectOutputProxy(t, provOutputPolicy, up)
		resp := runSSE(t, base, cleanResult)
		if wire := readAll(t, resp); !bytes.Equal(wire, up.wire()) {
			t.Fatalf("the stream changed: %q", wire)
		}
	})
}
