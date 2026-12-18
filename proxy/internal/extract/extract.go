package extract

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Role says who a piece of text speaks for. It decides which policy rules
// apply: an instruction in a tool result is an attack, the same words in the
// system prompt are the developer's own.
//
// The role is whatever the request says it is. The caller wrote the body and
// can label any text "system"; a rule that exempts a role trusts the caller.
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	// RoleTool is content that came from outside the conversation: tool
	// results, retrieved documents, search results.
	RoleTool Role = "tool"
	// RoleToolDefinition is the description of a tool offered to the model.
	RoleToolDefinition Role = "tool_definition"
	// RoleRequest is a request parameter outside the conversation: the model
	// name, metadata, a user id. The model does not read these as
	// instructions, but they leave the organisation with the request, so
	// they are scanned for data like everything else.
	RoleRequest Role = "request"
)

// Kinds of segment. They refine the role for reporting; rules key on Role.
const (
	KindText       = "text"
	KindToolArgs   = "tool_args"
	KindToolResult = "tool_result"
	KindDocument   = "document"
	KindThinking   = "thinking"
	KindURL        = "url"
	KindDefinition = "definition"
	KindParameter  = "parameter"
	KindUnknown    = "unknown"
)

// Formats Extract recognises.
const (
	FormatOpenAI    = "openai"
	FormatAnthropic = "anthropic"
	FormatGemini    = "gemini"
)

// Segment is one piece of text the model will read, decoded from the body.
type Segment struct {
	Role Role
	Kind string
	// Path locates the string in the body, e.g. "messages[2].content[0].text".
	// For text inside a JSON document that is itself a string (tool call
	// arguments), the inner location follows a "#": "…arguments#city".
	Path string
	Text string
	// Start and End delimit the JSON string token in the body, quotes
	// included: body[Start:End] decodes to Text, or for a Nested segment to
	// the document that contains it.
	Start, End int
	// Nested marks text inside a JSON-in-a-string document. InnerStart and
	// InnerEnd then delimit its token inside the decoded outer string.
	Nested               bool
	InnerStart, InnerEnd int
	// Encoding is "base64" when Text was decoded from a base64 text
	// attachment. The token then holds the encoded form (after any
	// "data:…;base64," prefix), so Text cannot be written back as it is.
	Encoding string
	// Tool is the name of the tool a KindToolArgs segment is an argument
	// of, when the body names it. It is the model's or the client's word
	// for the tool, as written.
	Tool string
	// ResultOf is the name of the tool a KindToolResult segment answers,
	// when the body names it: the name of the call whose id the result
	// carries (tool_call_id, tool_use_id, call_id) or, in Gemini, the name
	// on the function response. Like Tool, it is the client's word.
	ResultOf string
	// HexLevels is set for text read out of a protobuf body (EncodingProto)
	// from inside a field that holds the message as hex digits: Start and
	// End then delimit the hex digits, 2^HexLevels of them a byte.
	HexLevels int
	// Literal is set for text in a tool call's arguments that is not a
	// JSON string: LiteralNumber for a number, LiteralKey for an object's
	// key (see payload). Only findings of a value (PII, secrets, custom
	// entities) are kept for such a segment, and a mask on it is written as
	// a string. Empty for a string.
	Literal string
}

// Kinds of Literal.
const (
	LiteralNumber = "number"
	LiteralKey    = "key"
	// LiteralNumberValue is a number in a Gemini partial argument
	// ({"jsonPath":…,"numberValue":N}). Start and End delimit the member
	// "numberValue":N, and a mask turns it into "stringValue":"…": the
	// field holds a number and nothing else.
	LiteralNumberValue = "number_value"
)

// Skipped is a string under a content root that was deliberately not scanned.
type Skipped struct {
	Path string
	// Reason is "structural" for protocol fields (type, id, role), "binary"
	// for encoded media, "opaque" for signatures and encrypted blobs.
	Reason string
}

// Result is what Extract found in a body.
type Result struct {
	Format   string
	Segments []Segment
	Skipped  []Skipped
	// Unknown lists block types the extractor has no rule for. Their text is
	// still in Segments: an unknown block is scanned generically, not skipped.
	Unknown []string
	// ToolCalls are the calls of tools the client runs, in the order the
	// body holds them, whether their arguments hold any text or none.
	ToolCalls []ToolCall
	// Attachments are the encoded files that were not decoded as text
	// (images, PDFs, office documents, archives), in the order the body
	// holds them. Each is also in Skipped with the reason "binary";
	// internal/attachment reads what it can of them when the policy asks.
	Attachments []Attachment
}

// Attachment is an encoded file in a request body: base64, bare or as a
// data URI.
type Attachment struct {
	Role Role
	// Kind is the kind of segment the file's text would be: KindDocument
	// for a document block, otherwise that of the message it is in.
	Kind string
	Path string
	// MIME is the type the body declares for the file, from the data URI
	// or the media type field next to it, and Filename the name it gives.
	// Both are the caller's words.
	MIME     string
	Filename string
	// Data is the base64 payload, the data URI's prefix removed.
	Data string
	// Start and End delimit the JSON string token that holds the file.
	Start, End int
}

// EncodingExtracted marks a segment whose text was read out of an encoded
// file (internal/attachment), not decoded from the body: the token holds
// the file, which a rewrite cannot put changed text back into.
const EncodingExtracted = "extracted"

// ToolCall is a call of a tool that the client runs: an OpenAI tool call or
// function call, an Anthropic tool_use block, a Gemini functionCall. Tools
// the provider runs itself (server_tool_use, mcp_tool_use, the Responses
// API's mcp_call, Gemini's executableCode) have run before the body reaches
// anyone and are not listed.
type ToolCall struct {
	// Name is the tool's name as written; empty when the body gives none.
	Name string
	// Path locates the call in the body: "choices[0].message.tool_calls[1]".
	Path string
}

// Extract returns the text segments of an LLM request body, or false when the
// body is not a request shape it knows; the caller then scans the raw bytes.
//
// provider is the route the request arrived on. The shape of the body
// decides the format; the provider only settles the one ambiguous case, a
// "messages" array, which both OpenAI and Anthropic use.
func Extract(provider string, body []byte) (*Result, bool) {
	root, err := parseTree(body)
	if err != nil || root.kind != 'o' {
		return nil, false
	}
	x := &extractor{src: body, res: &Result{}}
	switch {
	case root.get("contents") != nil:
		x.res.Format = FormatGemini
		x.gemini(root)
	case root.get("messages") != nil && isAnthropic(provider, root):
		x.res.Format = FormatAnthropic
		x.anthropic(root)
	case root.get("messages") != nil, root.get("input") != nil, root.get("prompt") != nil:
		x.res.Format = FormatOpenAI
		x.openAI(root)
	default:
		return nil, false
	}
	x.nameResults()
	return x.res, true
}

func isAnthropic(provider string, root *node) bool {
	switch provider {
	case "anthropic", "bedrock":
		return true
	}
	return root.get("anthropic_version") != nil
}

type extractor struct {
	src []byte
	res *Result
	// callNames maps a tool call's id to its name; results holds the tool
	// result segments that name a call by id, settled at the end.
	callNames map[string]string
	results   []resultRange
}

// resultRange is the segments [from, to) of a tool result that answers the
// call with id.
type resultRange struct {
	from, to int
	id       string
}

func (x *extractor) callName(id, name string) {
	if id == "" || name == "" {
		return
	}
	if x.callNames == nil {
		x.callNames = map[string]string{}
	}
	x.callNames[id] = name
}

// resultFor records that the segments emitted since from answer the call
// with id.
func (x *extractor) resultFor(from int, id string) {
	if id != "" && from < len(x.res.Segments) {
		x.results = append(x.results, resultRange{from, len(x.res.Segments), id})
	}
}

// nameResults sets ResultOf on the tool result segments whose call is in
// the body.
func (x *extractor) nameResults() {
	for _, r := range x.results {
		name := x.callNames[r.id]
		for i := r.from; i < r.to && name != ""; i++ {
			if x.res.Segments[i].Kind == KindToolResult && x.res.Segments[i].ResultOf == "" {
				x.res.Segments[i].ResultOf = name
			}
		}
	}
}

// ── emitting ────────────────────────────────────────────────────────────

func (x *extractor) emit(n *node, role Role, kind, path string) {
	if n == nil || n.kind != 's' {
		return
	}
	text := n.text(x.src)
	if text == "" {
		return
	}
	x.res.Segments = append(x.res.Segments, Segment{
		Role: role, Kind: kind, Path: path, Text: text, Start: n.start, End: n.end,
	})
}

func (x *extractor) skip(path, reason string) {
	x.res.Skipped = append(x.res.Skipped, Skipped{Path: path, Reason: reason})
}

func (x *extractor) unknown(blockType string) {
	if blockType == "" {
		blockType = "(no type)"
	}
	for _, u := range x.res.Unknown {
		if u == blockType {
			return
		}
	}
	x.res.Unknown = append(x.res.Unknown, blockType)
}

// payload scans every string under n. It is for free-form data — tool
// arguments, tool results, schemas — where no key has a protocol meaning, so
// nothing may be skipped: a field called "type" or "data" there is content.
//
// In a tool call's arguments the model can write a value as a number
// ({"id": 10000000146}) or as a key ({"10000000146": "..."}), and the tool
// reads it there as it would in a string. So in arguments the numbers and
// keys that can hold such a value are segments too (literalNumber,
// literalKey).
func (x *extractor) payload(n *node, role Role, kind, path string) {
	if n == nil {
		return
	}
	switch n.kind {
	case 's':
		x.emit(n, role, kind, path)
	case 'x':
		if kind == KindToolArgs {
			x.literalNumber(n, role, path)
		}
	case 'o':
		for i, k := range n.keys {
			if kind == KindToolArgs && i < len(n.keyNodes) {
				x.literalKey(n.keyNodes[i], k, role, path)
			}
			x.payload(n.vals[i], role, kind, path+"."+k)
		}
	case 'a':
		for i, v := range n.vals {
			x.payload(v, role, kind, index(path, i))
		}
	}
}

// minLiteralDigits is the fewest digits a number in a tool call's arguments
// has to have to be read. Every identifier the scanners know that can be
// written as a number has more (an SSN 9, a TC identity number 11, a card
// 12 to 19). Counts, limits, page numbers and flags are most of the numbers
// in arguments, and each segment is a call to every scanner.
const minLiteralDigits = 6

// literalNumber emits a number in a tool call's arguments that can be an
// identifier: an integer of minLiteralDigits digits or more, as it is
// written. A number with a fraction or an exponent is a measure and is not
// read.
func (x *extractor) literalNumber(n *node, role Role, path string) {
	raw := string(x.src[n.start:n.end])
	digits := strings.TrimPrefix(raw, "-")
	if len(digits) < minLiteralDigits {
		return
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return
		}
	}
	x.res.Segments = append(x.res.Segments, Segment{
		Role: role, Kind: KindToolArgs, Path: path, Text: raw, Start: n.start, End: n.end, Literal: LiteralNumber,
	})
}

// literalKey emits a key of an object in a tool call's arguments, unless it
// is written the way a field name is: ASCII letters, "_" and "-" only, which
// no identifier or secret the scanners know is. Its path is that of the
// object it stands in, so that a finding in it does not carry the value in
// its path; MemberPath gives the path of the value under it.
func (x *extractor) literalKey(tok *node, key string, role Role, path string) {
	if key == "" || fieldName(key) {
		return
	}
	x.res.Segments = append(x.res.Segments, Segment{
		Role: role, Kind: KindToolArgs, Path: path, Text: key, Start: tok.start, End: tok.end, Literal: LiteralKey,
	})
}

// fieldName reports whether a key is written with ASCII letters, "_" and
// "-" only.
func fieldName(key string) bool {
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// MemberPath is the path of the value under key in the object at path
// object: what follows a key segment (Literal LiteralKey), whose own path is
// the object's. Members are reached with a dot, or right after the "#" that
// opens a document inside a string.
func MemberPath(object, key string) string {
	if strings.HasSuffix(object, "#") {
		return object + key
	}
	return object + "." + key
}

// structural are protocol fields whose string value is never model input.
var structural = map[string]bool{
	"type": true, "role": true, "id": true, "name": true,
	"tool_call_id": true, "tool_use_id": true, "call_id": true,
	"media_type": true, "mimeType": true, "mime_type": true,
	"detail": true, "format": true, "status": true, "language": true,
	"file_id": true, "outcome": true,
}

// opaque are fields holding signatures or ciphertext: not text, not media.
var opaque = map[string]bool{
	"signature": true, "encrypted_content": true, "thoughtSignature": true, "thought_signature": true,
}

// rest handles the keys of a protocol object that its handler did not
// consume: known protocol fields are recorded as skipped, anything else is
// scanned as payload, so a field added by a provider is never silently unread.
func (x *extractor) rest(obj *node, done map[string]bool, role Role, kind, path string) {
	for i, k := range obj.keys {
		if done[k] {
			continue
		}
		v := obj.vals[i]
		p := path + "." + k
		if k == "cache_control" && v.kind == 'o' {
			// {"type":"ephemeral","ttl":"1h"}: caching hints, never model input.
			for j, ck := range v.keys {
				if v.vals[j].kind == 's' {
					x.skip(p+"."+ck, "structural")
				}
			}
			continue
		}
		if v.kind == 's' {
			switch {
			case structural[k]:
				x.skip(p, "structural")
				continue
			case opaque[k]:
				x.skip(p, "opaque")
				continue
			}
		}
		x.payload(v, role, kind, p)
	}
}

// restUnknown scans a block the extractor has no rule for. Only "type" and
// "id" are taken as protocol; with no knowledge of the block, a field called
// "name" or "format" may be the text the model reads.
func (x *extractor) restUnknown(obj *node, role Role, path string) {
	for i, k := range obj.keys {
		v := obj.vals[i]
		p := path + "." + k
		if v.kind == 's' && (k == "type" || k == "id") {
			x.skip(p, "structural")
			continue
		}
		x.payload(v, role, KindUnknown, p)
	}
}

// media handles an object that carries encoded media or a link to it:
// {media_type|mimeType|format, data}, {url}, {file_data}. Text media
// ("text/plain") is emitted, everything else is recorded as binary.
func (x *extractor) media(obj *node, role Role, kind, path string) {
	if obj == nil || obj.kind != 'o' {
		x.payload(obj, role, kind, path)
		return
	}
	mime := obj.get("media_type").text(x.src) + obj.get("mimeType").text(x.src) + obj.get("mime_type").text(x.src)
	isText := strings.HasPrefix(mime, "text/") || obj.get("type").text(x.src) == "text"
	filename := obj.get("filename").text(x.src)
	done := map[string]bool{}
	for i, k := range obj.keys {
		v := obj.vals[i]
		p := path + "." + k
		switch k {
		case "data", "file_data":
			done[k] = true
			switch {
			case v.kind != 's':
				x.payload(v, role, kind, p)
			case obj.get("type").text(x.src) == "text":
				// Anthropic's plain-text source carries the text as it is.
				x.emit(v, role, kind, p)
			default:
				x.attachment(v, isText, mime, filename, role, kind, p)
			}
		case "url", "image_url", "file_url", "fileUri", "file_uri":
			done[k] = true
			if v.kind != 's' {
				x.media(v, role, kind, p)
			} else if isDataURI(v.text(x.src)) {
				x.attachment(v, false, mime, filename, role, kind, p)
			} else {
				x.emit(v, role, KindURL, p)
			}
		}
	}
	x.rest(obj, done, role, kind, path)
}

// attachment handles an encoded file: base64, bare or as a data URI. The
// model reads a text file's contents, so those are decoded and scanned.
// Images, audio and PDFs are recorded as binary: what they say to the model
// is not visible here. They are listed in Result.Attachments, and
// internal/attachment reads the kinds it can when the policy asks it to.
func (x *extractor) attachment(v *node, textMime bool, mime, filename string, role Role, kind, path string) {
	raw := v.text(x.src)
	payload := raw
	if isDataURI(raw) {
		head, rest, _ := strings.Cut(raw, ";base64,")
		payload = rest
		textMime = strings.HasPrefix(head, "data:text/")
		mime = strings.TrimPrefix(head, "data:")
	}
	if !textMime {
		x.skip(path, "binary")
		x.res.Attachments = append(x.res.Attachments, Attachment{
			Role: role, Kind: kind, Path: path, MIME: mime, Filename: filename,
			Data: payload, Start: v.start, End: v.end,
		})
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(payload, "="))
	}
	if err != nil || !utf8.Valid(decoded) || len(decoded) == 0 {
		// Declared as text but not base64 text: scan it as written.
		x.emit(v, role, kind, path)
		return
	}
	x.res.Segments = append(x.res.Segments, Segment{
		Role: role, Kind: KindDocument, Path: path, Text: string(decoded),
		Start: v.start, End: v.end, Encoding: "base64",
	})
}

func isDataURI(s string) bool {
	return strings.HasPrefix(s, "data:") && strings.Contains(s[:min(len(s), 128)], ";base64,")
}

// nestedJSON handles a string that holds a JSON document, as OpenAI tool
// call arguments do. The model reads the inner strings, so those are the
// segments; a string that is not JSON is one segment as it stands.
func (x *extractor) nestedJSON(n *node, role Role, kind, path string) {
	if n == nil || n.kind != 's' {
		x.payload(n, role, kind, path)
		return
	}
	inner := n.text(x.src)
	tree, err := parseTree([]byte(inner))
	if err != nil || (tree.kind != 'o' && tree.kind != 'a') {
		x.emit(n, role, kind, path)
		return
	}
	sub := &extractor{src: []byte(inner), res: &Result{}}
	sub.payload(tree, role, kind, path+"#")
	for _, s := range sub.res.Segments {
		s.Path = strings.Replace(s.Path, "#.", "#", 1)
		s.Nested = true
		s.InnerStart, s.InnerEnd = s.Start, s.End
		s.Start, s.End = n.start, n.end
		x.res.Segments = append(x.res.Segments, s)
	}
}

// nameTool sets the tool name on the tool-call segments emitted since the
// segment at from.
func (x *extractor) nameTool(from int, name string) {
	if name == "" {
		return
	}
	for i := from; i < len(x.res.Segments); i++ {
		if x.res.Segments[i].Kind == KindToolArgs {
			x.res.Segments[i].Tool = name
		}
	}
}

func index(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}

// ── OpenAI: chat completions, responses, legacy completions ─────────────

func openAIRole(r string) Role {
	switch r {
	case "system", "developer":
		return RoleSystem
	case "assistant":
		return RoleAssistant
	case "tool", "function":
		return RoleTool
	default:
		return RoleUser
	}
}

func (x *extractor) openAI(root *node) {
	for i, k := range root.keys {
		v := root.vals[i]
		switch k {
		case "messages":
			for j, m := range x.list(v, RoleUser, "messages") {
				x.openAIMessage(m, index("messages", j))
			}
		case "input":
			x.openAIInput(v, "input")
		case "instructions":
			x.payload(v, RoleSystem, KindText, "instructions")
		case "prompt":
			x.payload(v, RoleUser, KindText, "prompt")
		case "tools", "functions":
			x.toolDefinitions(v, k)
		default:
			x.payload(v, RoleRequest, KindParameter, k)
		}
	}
}

func (x *extractor) openAIMessage(m *node, path string) {
	if m.kind != 'o' {
		x.payload(m, RoleUser, KindUnknown, path)
		return
	}
	role := openAIRole(m.get("role").text(x.src))
	kind := KindText
	if role == RoleTool {
		kind = KindToolResult
		defer x.resultFor(len(x.res.Segments), m.get("tool_call_id").text(x.src))
	}
	done := map[string]bool{}
	for i, k := range m.keys {
		v := m.vals[i]
		p := path + "." + k
		switch k {
		case "content":
			done[k] = true
			x.openAIContent(v, role, kind, p)
		case "tool_calls":
			done[k] = true
			for j, tc := range x.list(v, RoleAssistant, p) {
				x.openAIToolCall(tc, index(p, j))
			}
		case "function_call":
			done[k] = true
			x.openAIToolCall(v, p)
		}
	}
	x.rest(m, done, role, kind, path)
}

// openAIToolCall handles {id, type, function:{name, arguments}} and the
// flattened {name, arguments} of the legacy and responses shapes.
func (x *extractor) openAIToolCall(tc *node, path string) {
	if tc.kind != 'o' {
		x.res.ToolCalls = append(x.res.ToolCalls, ToolCall{Path: path})
		x.payload(tc, RoleAssistant, KindToolArgs, path)
		return
	}
	name := tc.get("name").text(x.src)
	for _, key := range []string{"function", "custom"} {
		if fn := tc.get(key); fn != nil && fn.kind == 'o' && name == "" {
			name = fn.get("name").text(x.src)
		}
	}
	x.res.ToolCalls = append(x.res.ToolCalls, ToolCall{Name: name, Path: path})
	x.callName(tc.get("id").text(x.src), name)
	x.callName(tc.get("call_id").text(x.src), name)
	defer x.nameTool(len(x.res.Segments), name)
	done := map[string]bool{}
	if fn := tc.get("function"); fn != nil && fn.kind == 'o' {
		done["function"] = true
		x.nestedJSON(fn.get("arguments"), RoleAssistant, KindToolArgs, path+".function.arguments")
		x.rest(fn, map[string]bool{"arguments": true}, RoleAssistant, KindToolArgs, path+".function")
	}
	if args := tc.get("arguments"); args != nil {
		done["arguments"] = true
		x.nestedJSON(args, RoleAssistant, KindToolArgs, path+".arguments")
	}
	x.rest(tc, done, RoleAssistant, KindToolArgs, path)
}

// openAIContent handles a message's content: a string, or a list of parts.
func (x *extractor) openAIContent(v *node, role Role, kind, path string) {
	if v.kind != 'a' {
		x.payload(v, role, kind, path)
		return
	}
	for j, part := range v.vals {
		x.openAIPart(part, role, kind, index(path, j))
	}
}

// openAIPart handles one part of a message's content.
func (x *extractor) openAIPart(part *node, role Role, kind, p string) {
	if part.kind != 'o' {
		x.payload(part, role, kind, p)
		return
	}
	t := part.get("type").text(x.src)
	switch t {
	case "text", "input_text", "output_text", "refusal", "summary_text", "reasoning_text":
		done := map[string]bool{"text": true, "refusal": true}
		x.emit(part.get("text"), role, kind, p+".text")
		x.emit(part.get("refusal"), role, kind, p+".refusal")
		x.rest(part, done, role, kind, p)
	case "image_url", "input_image", "input_audio", "file", "input_file", "audio":
		done := map[string]bool{}
		for _, key := range []string{"image_url", "input_audio", "file", "audio"} {
			if sub := part.get(key); sub != nil && sub.kind == 'o' {
				done[key] = true
				x.media(sub, role, kind, p+"."+key)
			}
		}
		// The responses shape puts image_url, file_data and file_url on
		// the part itself.
		flat := &node{kind: 'o'}
		for i, k := range part.keys {
			// The file's name goes with it, for the attachment's record;
			// it is scanned there as it would be on the part.
			if !done[k] && (k == "image_url" || k == "file_data" || k == "file_url" || k == "filename") {
				flat.keys = append(flat.keys, k)
				flat.vals = append(flat.vals, part.vals[i])
				done[k] = true
			}
		}
		x.media(flat, role, kind, p)
		x.rest(part, done, role, kind, p)
	default:
		// OpenAI-compatible gateways in front of other models pass their
		// block types through; the Anthropic rules know several of them.
		x.anthropicBlock(part, role, kind, p)
	}
}

// openAIInput handles the responses API "input": a string, or a list of
// messages and tool items. It also covers the embeddings "input".
func (x *extractor) openAIInput(v *node, path string) {
	if v.kind != 'a' {
		x.payload(v, RoleUser, KindText, path)
		return
	}
	for j, item := range v.vals {
		p := index(path, j)
		if item.kind != 'o' {
			x.payload(item, RoleUser, KindText, p)
			continue
		}
		t := item.get("type").text(x.src)
		switch {
		case t == "" || t == "message":
			x.openAIMessage(item, p)
		case t == "function_call" || t == "custom_tool_call":
			x.openAIToolCall(item, p)
		case strings.HasSuffix(t, "_output"):
			from := len(x.res.Segments)
			done := map[string]bool{"output": true}
			if out := item.get("output"); out != nil {
				x.openAIContent(out, RoleTool, KindToolResult, p+".output")
			}
			x.rest(item, done, RoleTool, KindToolResult, p)
			x.resultFor(from, item.get("call_id").text(x.src))
		case t == "reasoning":
			done := map[string]bool{"summary": true, "content": true}
			for _, key := range []string{"summary", "content"} {
				if sub := item.get(key); sub != nil {
					x.openAIContent(sub, RoleAssistant, KindThinking, p+"."+key)
				}
			}
			x.rest(item, done, RoleAssistant, KindThinking, p)
		default:
			x.unknown(t)
			x.restUnknown(item, RoleAssistant, p)
		}
	}
}

// toolDefinitions scans what the model is told about its tools. The text is
// written by whoever supplied the tool, which is not always the developer.
func (x *extractor) toolDefinitions(v *node, path string) {
	for j, tool := range x.list(v, RoleToolDefinition, path) {
		p := index(path, j)
		if tool.kind != 'o' {
			x.payload(tool, RoleToolDefinition, KindDefinition, p)
			continue
		}
		for i, k := range tool.keys {
			if k == "type" && tool.vals[i].kind == 's' {
				x.skip(p+".type", "structural")
				continue
			}
			x.payload(tool.vals[i], RoleToolDefinition, KindDefinition, p+"."+k)
		}
	}
}

// ── Anthropic messages ──────────────────────────────────────────────────

func (x *extractor) anthropic(root *node) {
	for i, k := range root.keys {
		v := root.vals[i]
		switch k {
		case "system":
			x.anthropicContent(v, RoleSystem, KindText, "system")
		case "messages":
			for j, m := range x.list(v, RoleUser, "messages") {
				p := index("messages", j)
				if m.kind != 'o' {
					x.payload(m, RoleUser, KindUnknown, p)
					continue
				}
				role := RoleUser
				if m.get("role").text(x.src) == "assistant" {
					role = RoleAssistant
				}
				done := map[string]bool{}
				if c := m.get("content"); c != nil {
					done["content"] = true
					x.anthropicContent(c, role, KindText, p+".content")
				}
				x.rest(m, done, role, KindText, p)
			}
		case "tools":
			x.toolDefinitions(v, "tools")
		default:
			x.payload(v, RoleRequest, KindParameter, k)
		}
	}
}

// anthropicContent handles a string or a list of content blocks.
func (x *extractor) anthropicContent(v *node, role Role, kind, path string) {
	if v.kind != 'a' {
		x.payload(v, role, kind, path)
		return
	}
	for j, b := range v.vals {
		p := index(path, j)
		if b.kind != 'o' {
			x.payload(b, role, kind, p)
			continue
		}
		x.anthropicBlock(b, role, kind, p)
	}
}

// anthropicBlock handles one content block; role and kind are those of the
// message or block that contains it.
func (x *extractor) anthropicBlock(b *node, role Role, kind, p string) {
	t := b.get("type").text(x.src)
	switch {
	case t == "text", t == "" && isString(b.get("text")):
		// Bedrock's Converse API names a block by its key, not by a type:
		// {"text": "..."}.
		x.emit(b.get("text"), role, kind, p+".text")
		x.rest(b, map[string]bool{"text": true}, role, kind, p)
	case t == "tool_use" || t == "server_tool_use" || t == "mcp_tool_use":
		if t == "tool_use" {
			x.res.ToolCalls = append(x.res.ToolCalls, ToolCall{Name: b.get("name").text(x.src), Path: p})
			x.callName(b.get("id").text(x.src), b.get("name").text(x.src))
		}
		defer x.nameTool(len(x.res.Segments), b.get("name").text(x.src))
		x.payload(b.get("input"), RoleAssistant, KindToolArgs, p+".input")
		x.rest(b, map[string]bool{"input": true}, RoleAssistant, KindToolArgs, p)
	case strings.HasSuffix(t, "tool_result"):
		defer x.resultFor(len(x.res.Segments), b.get("tool_use_id").text(x.src))
		if c := b.get("content"); c != nil {
			x.anthropicContent(c, RoleTool, KindToolResult, p+".content")
		}
		x.rest(b, map[string]bool{"content": true}, RoleTool, KindToolResult, p)
	case t == "image":
		done := map[string]bool{}
		if src := b.get("source"); src != nil {
			done["source"] = true
			x.media(src, role, kind, p+".source")
		}
		x.rest(b, done, role, kind, p)
	case t == "document" || t == "search_result":
		done := map[string]bool{}
		if src := b.get("source"); src != nil {
			done["source"] = true
			if src.kind == 'o' && src.get("content") != nil {
				x.anthropicContent(src.get("content"), RoleTool, KindDocument, p+".source.content")
				x.rest(src, map[string]bool{"content": true}, RoleTool, KindDocument, p+".source")
			} else {
				x.media(src, RoleTool, KindDocument, p+".source")
			}
		}
		if c := b.get("content"); c != nil {
			done["content"] = true
			x.anthropicContent(c, RoleTool, KindDocument, p+".content")
		}
		x.rest(b, done, RoleTool, KindDocument, p)
	case t == "thinking":
		if th := b.get("thinking"); th != nil && th.kind == 'a' {
			// Mistral writes reasoning as a list of text parts.
			x.openAIContent(th, RoleAssistant, KindThinking, p+".thinking")
		}
		x.emit(b.get("thinking"), RoleAssistant, KindThinking, p+".thinking")
		x.rest(b, map[string]bool{"thinking": true}, RoleAssistant, KindThinking, p)
	case t == "redacted_thinking":
		if d := b.get("data"); d != nil && d.kind == 's' {
			x.skip(p+".data", "opaque")
		}
		x.rest(b, map[string]bool{"data": true}, RoleAssistant, KindThinking, p)
	default:
		x.unknown(t)
		r := role
		if strings.HasSuffix(t, "_result") {
			r = RoleTool
		}
		x.restUnknown(b, r, p)
	}
}

// ── Gemini generateContent ──────────────────────────────────────────────

func (x *extractor) gemini(root *node) {
	for i, k := range root.keys {
		v := root.vals[i]
		switch k {
		case "systemInstruction", "system_instruction":
			// The API reads this as the system instruction whatever role
			// it names; some clients write "user" there.
			x.geminiContentAs(v, RoleSystem, k)
		case "contents":
			if v.kind != 'a' {
				x.geminiContent(v, RoleUser, k)
				continue
			}
			for j, c := range v.vals {
				x.geminiContent(c, RoleUser, index(k, j))
			}
		case "tools":
			x.toolDefinitions(v, "tools")
		default:
			x.payload(v, RoleRequest, KindParameter, k)
		}
	}
}

// geminiContent handles {role, parts}; fallback is the role when none is given.
func (x *extractor) geminiContent(c *node, fallback Role, path string) {
	if c.kind != 'o' {
		x.payload(c, fallback, KindText, path)
		return
	}
	role := fallback
	switch c.get("role").text(x.src) {
	case "user":
		role = RoleUser
	case "model":
		role = RoleAssistant
	case "function", "tool":
		role = RoleTool
	}
	x.geminiContentAs(c, role, path)
}

// geminiContentAs handles {role, parts} as text of role, whatever role the
// content names.
func (x *extractor) geminiContentAs(c *node, role Role, path string) {
	if c.kind != 'o' {
		x.payload(c, role, KindText, path)
		return
	}
	done := map[string]bool{}
	if parts := c.get("parts"); parts != nil {
		done["parts"] = true
		for j, part := range x.list(parts, role, path+".parts") {
			x.geminiPart(part, role, index(path+".parts", j))
		}
	}
	x.rest(c, done, role, KindText, path)
}

func (x *extractor) geminiPart(part *node, role Role, path string) {
	if part.kind != 'o' {
		x.payload(part, role, KindText, path)
		return
	}
	done := map[string]bool{}
	for i, k := range part.keys {
		v := part.vals[i]
		p := path + "." + k
		switch k {
		case "text":
			done[k] = true
			x.emit(v, role, KindText, p)
		case "inlineData", "inline_data", "fileData", "file_data":
			done[k] = true
			x.media(v, role, KindText, p)
		case "functionCall", "function_call":
			done[k] = true
			from := len(x.res.Segments)
			x.payloadOf(v, "args", RoleAssistant, KindToolArgs, p)
			call := ToolCall{Path: p}
			if v.kind == 'o' {
				call.Name = v.get("name").text(x.src)
				x.nameTool(from, call.Name)
			}
			x.res.ToolCalls = append(x.res.ToolCalls, call)
		case "functionResponse", "function_response":
			done[k] = true
			from := len(x.res.Segments)
			x.payloadOf(v, "response", RoleTool, KindToolResult, p)
			if v.kind == 'o' {
				name := v.get("name").text(x.src)
				for i := from; i < len(x.res.Segments) && name != ""; i++ {
					x.res.Segments[i].ResultOf = name
				}
			}
		case "executableCode", "executable_code":
			done[k] = true
			x.payloadOf(v, "code", RoleAssistant, KindToolArgs, p)
		case "codeExecutionResult", "code_execution_result":
			done[k] = true
			x.payloadOf(v, "output", RoleTool, KindToolResult, p)
		case "thought":
			done[k] = true // a boolean flag
		}
	}
	for i, k := range part.keys {
		if done[k] {
			continue
		}
		v := part.vals[i]
		if v.kind == 's' && opaque[k] {
			x.skip(path+"."+k, "opaque")
			continue
		}
		x.unknown("gemini:" + k)
		x.payload(v, role, KindUnknown, path+"."+k)
	}
}

// payloadOf scans obj[member] as payload and the other keys as protocol.
func (x *extractor) payloadOf(obj *node, member string, role Role, kind, path string) {
	if obj == nil || obj.kind != 'o' {
		x.payload(obj, role, kind, path)
		return
	}
	x.payload(obj.get(member), role, kind, path+"."+member)
	x.rest(obj, map[string]bool{member: true}, role, kind, path)
}

// list returns the elements of an array node. Anything else found where a
// list belongs is scanned whole as payload, so its text is not lost and its
// path stays the one in the body.
func (x *extractor) list(n *node, role Role, path string) []*node {
	if n == nil {
		return nil
	}
	if n.kind == 'a' {
		return n.vals
	}
	x.payload(n, role, KindUnknown, path)
	return nil
}

// ExtractResponse returns the text segments of a non-streamed provider
// response, or false when the body is not a response shape it knows. Every
// segment is the model's output, so its role is assistant unless the
// response itself carries something else (a tool result echoed back).
func ExtractResponse(provider string, body []byte) (*Result, bool) {
	root, err := parseTree(body)
	if err != nil || root.kind != 'o' {
		return nil, false
	}
	x := &extractor{src: body, res: &Result{}}
	switch {
	case root.get("candidates") != nil:
		x.res.Format = FormatGemini
		for j, c := range x.list(root.get("candidates"), RoleAssistant, "candidates") {
			p := index("candidates", j)
			if c.kind != 'o' || c.get("content") == nil {
				x.payload(c, RoleAssistant, KindUnknown, p)
				continue
			}
			x.geminiContent(c.get("content"), RoleAssistant, p+".content")
		}
	case root.get("choices") != nil:
		x.res.Format = FormatOpenAI
		for j, c := range x.list(root.get("choices"), RoleAssistant, "choices") {
			p := index("choices", j)
			if c.kind != 'o' {
				x.payload(c, RoleAssistant, KindUnknown, p)
				continue
			}
			if m := c.get("message"); m != nil {
				x.openAIMessage(m, p+".message")
			}
			// Legacy completions put the text on the choice itself.
			x.emit(c.get("text"), RoleAssistant, KindText, p+".text")
		}
	case root.get("output") != nil && root.get("output").kind == 'a':
		x.res.Format = FormatOpenAI
		x.openAIInput(root.get("output"), "output")
	case converseMessage(root) != nil:
		// Bedrock's Converse API: {"output": {"message": {"content": [...]}}}.
		x.res.Format = FormatAnthropic
		x.anthropicContent(converseMessage(root).get("content"), RoleAssistant, KindText, "output.message.content")
	case root.get("content") != nil && root.get("content").kind == 'a' && isAnthropicResponse(provider, root):
		x.res.Format = FormatAnthropic
		x.anthropicContent(root.get("content"), RoleAssistant, KindText, "content")
	default:
		return nil, false
	}
	return x.res, true
}

// converseMessage returns the message of a Converse response, or nil.
func converseMessage(root *node) *node {
	out := root.get("output")
	if out == nil || out.kind != 'o' {
		return nil
	}
	msg := out.get("message")
	if msg == nil || msg.kind != 'o' || msg.get("content") == nil || msg.get("content").kind != 'a' {
		return nil
	}
	return msg
}

func isAnthropicResponse(provider string, root *node) bool {
	switch provider {
	case "anthropic", "bedrock":
		return true
	}
	// An Anthropic-shaped message served on another route.
	return root.get("stop_reason") != nil
}

