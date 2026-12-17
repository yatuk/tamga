"""A fake provider side for the providers end-to-end test.

One process, one port per route, each speaking the wire format of the
provider the route stands for and checking what that provider would check:

    port 9101  Azure OpenAI   POST /openai/deployments/<name>/chat/completions
                              ?api-version=<date>, credential in "api-key"
    port 9102  Bedrock        POST /model/<id>/invoke | invoke-with-response-stream
                              | converse | converse-stream, AWS SigV4
    port 9103  Mistral        POST /v1/chat/completions, "Authorization: Bearer"
    port 9104  local          POST /v1/chat/completions (OpenAI-compatible
                              server such as Ollama or vLLM)
    port 9100  control        GET /_seen, the texts and counts it has received

A wrong request gets the provider's own error shape. For Bedrock the SigV4
signature is recomputed from the request as it arrived (method, path, query,
signed headers, body) with the test secret below, so a request signed over a
different body or path than the one sent is refused with 403, as AWS does.

What the model answers is chosen by a word in the last user message:

    e2e-answer-email   an answer holding an e-mail address
    e2e-error-429      the provider's rate limit error
    e2e-error-500      the provider's internal error
    anything else      "ok"

Standard library only. Nothing here calls out.
"""

import base64
import calendar
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, unquote, urlsplit

HOST = os.environ.get("E2E_BIND", "0.0.0.0")
BASE_PORT = int(os.environ.get("E2E_BASE_PORT", "9100"))
PORTS = {"azure": BASE_PORT + 1, "bedrock": BASE_PORT + 2, "mistral": BASE_PORT + 3, "local": BASE_PORT + 4}

# The same values as docker-compose.yml and check.py. They open nothing but
# this test.
AZURE_KEY = "e2e-azure-key-opens-only-this-test"
MISTRAL_KEY = "e2e-mistral-key-opens-only-this-test"
LOCAL_KEY = "e2e-local-key-opens-only-this-test"
AWS_ACCESS_KEY_ID = "AKIAE2EPROXYONLYTEST"
AWS_SECRET_ACCESS_KEY = "e2e-aws-secret-opens-only-this-test"
AWS_REGION = "us-east-1"

AZURE_DEPLOYMENT = "e2e-gpt"
AZURE_API_VERSIONS = {"2024-10-21", "2024-06-01", "2024-02-01"}
BEDROCK_MODELS = {"anthropic.claude-3-haiku-20240307-v1:0"}

EMAIL = "jane.doe@example.com"

_lock = threading.Lock()
_seen = []  # {"provider", "api", "text"} of every request that was answered
_calls = {name: 0 for name in PORTS}  # every POST that arrived, refused or not
_log = []


def text_of(content):
    """The text of a message's content: a string, or a list of parts."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


def last_user_text(request):
    last = ""
    for message in request.get("messages") or []:
        if isinstance(message, dict) and message.get("role") == "user":
            last = text_of(message.get("content"))
    return last


def answer_for(text):
    if "e2e-answer-email" in text:
        return "You can reach her at " + EMAIL + " today."
    return "ok"


def pieces(text, size=7):
    """The answer in small pieces, so an address is cut across chunks."""
    return [text[i:i + size] for i in range(0, len(text), size)]


# ---- AWS event stream (application/vnd.amazon.eventstream) ----

def event_frame(headers, payload):
    """One message: prelude, prelude CRC, headers, payload, message CRC."""
    head = b""
    for name, value in headers.items():
        n, v = name.encode(), value.encode()
        head += bytes([len(n)]) + n + b"\x07" + struct.pack(">H", len(v)) + v
    total = 12 + len(head) + len(payload) + 4
    prelude = struct.pack(">II", total, len(head))
    message = prelude + struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF) + head + payload
    return message + struct.pack(">I", zlib.crc32(message) & 0xFFFFFFFF)


def event(event_type, payload):
    return event_frame({
        ":event-type": event_type,
        ":content-type": "application/json",
        ":message-type": "event",
    }, json.dumps(payload).encode("utf-8"))


# ---- AWS Signature Version 4, as the service checks it ----

def _hmac(key, data):
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).digest()


def verify_sigv4(method, raw_target, headers, body):
    """Returns None when the signature is valid, else the reason.

    headers maps lower-case names to values. The canonical request is built
    from what arrived: the path as it is on the wire, encoded once more (every
    service but S3 does this), the query sorted, the signed headers, and the
    SHA-256 of the body that arrived.
    """
    auth = headers.get("authorization", "")
    m = re.match(r"AWS4-HMAC-SHA256 Credential=([^,\s]+), SignedHeaders=([^,\s]+), Signature=([0-9a-f]+)$", auth)
    if not m:
        return "Authorization header is missing or malformed"
    credential, signed, signature = m.groups()
    try:
        access_key, date, region, service, terminator = credential.split("/")
    except ValueError:
        return "Credential is malformed"
    if terminator != "aws4_request" or service != "bedrock" or region != AWS_REGION:
        return "Credential scope is %s/%s/%s" % (region, service, terminator)
    if access_key != AWS_ACCESS_KEY_ID:
        return "UNRECOGNIZED_KEY"
    amz_date = headers.get("x-amz-date", "")
    if not re.match(r"\d{8}T\d{6}Z$", amz_date) or not amz_date.startswith(date):
        return "X-Amz-Date is missing or does not match the credential date"
    if abs(time.time() - calendar.timegm(time.strptime(amz_date, "%Y%m%dT%H%M%SZ"))) > 900:
        return "X-Amz-Date is out of range"
    names = signed.split(";")
    if "host" not in names:
        return "host is not a signed header"
    for n in names:
        if n not in headers:
            return "signed header %s was not sent" % n

    payload_hash = hashlib.sha256(body).hexdigest()
    sent_hash = headers.get("x-amz-content-sha256")
    if sent_hash is not None and sent_hash != payload_hash:
        return "X-Amz-Content-Sha256 is not the hash of the body"

    split = urlsplit(raw_target)
    canonical_uri = quote(split.path or "/", safe="/~")
    pairs = sorted((quote(k, safe="-_.~"), quote(v, safe="-_.~"))
                   for k, v in parse_qsl(split.query, keep_blank_values=True))
    canonical_query = "&".join("%s=%s" % p for p in pairs)
    canonical_headers = "".join("%s:%s\n" % (n, " ".join(headers[n].split())) for n in names)
    canonical_request = "\n".join([method, canonical_uri, canonical_query,
                                   canonical_headers, signed, payload_hash])
    scope = "%s/%s/%s/aws4_request" % (date, region, service)
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + AWS_SECRET_ACCESS_KEY).encode("utf-8"), date), region), service), "aws4_request")
    expected = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return "The request signature we calculated does not match the signature you provided."
    return None


class Base(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    provider = ""

    # ---- plumbing ----

    def _send(self, status, payload, headers=None, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _start_stream(self, content_type, headers=None):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-cache")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _chunk(self, data):
        self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
        self.wfile.flush()

    def _end_stream(self):
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _headers(self):
        return {k.lower(): v for k, v in self.headers.items()}

    def _record(self, api, text):
        with _lock:
            _seen.append({"provider": self.provider, "api": api, "text": text})

    def log_message(self, fmt, *args):
        line = "fake-upstream %s %s %s" % (self.provider, self.command, urlsplit(self.path).path)
        with _lock:
            _log.append(line)
        print(line, flush=True)

    def do_GET(self):
        self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        with _lock:
            _calls[self.provider] += 1
        self.handle_post(raw)

    def handle_post(self, raw):
        raise NotImplementedError

    def _json(self, raw):
        try:
            value = json.loads(raw)
        except ValueError:
            return None
        return value if isinstance(value, dict) else None


# ---- OpenAI-shaped chat completions (Azure, Mistral, local) ----

def completion_payload(model, text):
    return {
        "id": "chatcmpl-e2e",
        "object": "chat.completion",
        "created": 1700000000,
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }


def chunk_payload(model, delta, finish=None, usage=None):
    out = {
        "id": "chatcmpl-e2e",
        "object": "chat.completion.chunk",
        "created": 1700000000,
        "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }
    if usage:
        out["usage"] = usage
    return out


class ChatBase(Base):
    """Shared by the three OpenAI-shaped routes."""

    def errors(self, status):
        """The provider's own error body for status."""
        raise NotImplementedError

    def check_request(self):
        """Returns (status, body, headers) to refuse the request, or None."""
        raise NotImplementedError

    def handle_post(self, raw):
        refusal = self.check_request()
        if refusal:
            status, body, headers = refusal
            self._send(status, body, headers)
            return
        request = self._json(raw)
        if request is None or not isinstance(request.get("messages"), list):
            self._send(*self.errors(400))
            return
        text = last_user_text(request)
        if "e2e-error-429" in text:
            self._send(*self.errors(429))
            return
        if "e2e-error-500" in text:
            self._send(*self.errors(500))
            return
        self._record("chat", text)
        model = request.get("model") or "fake-model"
        answer = answer_for(text)
        if not request.get("stream"):
            self._send(200, completion_payload(model, answer), self.extra_headers())
            return
        self._start_stream("text/event-stream; charset=utf-8", self.extra_headers())
        for first in self.stream_prologue(model):
            self._chunk(first)
        self._chunk(self.sse(chunk_payload(model, {"role": "assistant", "content": ""})))
        for piece in pieces(answer):
            self._chunk(self.sse(chunk_payload(model, {"content": piece})))
        self._chunk(self.sse(chunk_payload(
            model, {}, "stop", {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5})))
        self._chunk(b"data: [DONE]\n\n")
        self._end_stream()

    def extra_headers(self):
        return {}

    def stream_prologue(self, model):
        return []

    @staticmethod
    def sse(payload):
        return b"data: " + json.dumps(payload).encode("utf-8") + b"\n\n"


class AzureHandler(ChatBase):
    provider = "azure"

    def errors(self, status):
        bodies = {
            400: {"error": {"code": "BadRequest", "message": "Invalid request body."}},
            429: {"error": {"code": "429", "message": "Requests to the ChatCompletions_Create Operation "
                            "under Azure OpenAI API have exceeded call rate limit of your current "
                            "OpenAI pricing tier. Please retry after 1 second."}},
            500: {"error": {"code": "InternalServerError", "message": "The server had an error "
                            "processing your request. Sorry about that!"}},
        }
        headers = {"Retry-After": "1"} if status == 429 else {}
        return status, bodies[status], headers

    def check_request(self):
        split = urlsplit(self.path)
        m = re.match(r"^/openai/deployments/([^/]+)/chat/completions$", split.path)
        if not m:
            return 404, {"error": {"code": "404", "message": "Resource not found"}}, {}
        version = dict(parse_qsl(split.query)).get("api-version", "")
        if version not in AZURE_API_VERSIONS:
            return 404, {"error": {"code": "404", "message": "Resource not found"}}, {}
        if self._headers().get("api-key") != AZURE_KEY:
            return 401, {"error": {"code": "401", "message": "Access denied due to invalid subscription "
                                   "key or wrong API endpoint. Make sure to provide a valid key for an "
                                   "active subscription and use a correct regional API endpoint for "
                                   "your resource."}}, {}
        if unquote(m.group(1)) != AZURE_DEPLOYMENT:
            return 404, {"error": {"code": "DeploymentNotFound", "message": "The API deployment for "
                                   "this resource does not exist. If you created the deployment within "
                                   "the last 5 minutes, please wait a moment and try again."}}, {}
        return None

    def extra_headers(self):
        return {"apim-request-id": "e2e-request"}

    def stream_prologue(self, model):
        # Azure sends the content filter result for the prompt first, in a
        # chunk with no choices.
        return [self.sse({"id": "", "object": "", "created": 0, "model": "", "choices": [],
                          "prompt_filter_results": [{"prompt_index": 0, "content_filter_results": {}}]})]


class MistralHandler(ChatBase):
    provider = "mistral"

    def errors(self, status):
        bodies = {
            400: {"object": "error", "message": "Invalid request", "type": "invalid_request_error",
                  "param": None, "code": None},
            429: {"object": "error", "message": "Rate limit exceeded", "type": "rate_limited",
                  "param": None, "code": "rate_limited"},
            500: {"object": "error", "message": "Internal server error", "type": "internal_server_error",
                  "param": None, "code": None},
        }
        return status, bodies[status], {}

    def check_request(self):
        if urlsplit(self.path).path != "/v1/chat/completions":
            return 404, {"detail": "Not Found"}, {}
        if self._headers().get("authorization") != "Bearer " + MISTRAL_KEY:
            return 401, {"message": "Unauthorized", "request_id": "e2e-request"}, {}
        return None


class LocalHandler(ChatBase):
    provider = "local"

    def errors(self, status):
        bodies = {
            400: {"error": {"message": "Invalid request", "type": "invalid_request_error", "param": None, "code": None}},
            429: {"error": {"message": "Rate limit reached", "type": "rate_limit_error", "param": None, "code": None}},
            500: {"error": {"message": "The server had an error while processing your request",
                            "type": "server_error", "param": None, "code": None}},
        }
        return status, bodies[status], {}

    def check_request(self):
        if urlsplit(self.path).path != "/v1/chat/completions":
            return 404, {"error": {"message": "Not Found", "type": "invalid_request_error", "param": None, "code": None}}, {}
        # An Ollama or vLLM server takes any key unless it was started with
        # one; this one was, so the caller's key is seen to arrive intact.
        if self._headers().get("authorization") != "Bearer " + LOCAL_KEY:
            return 401, {"error": {"message": "Invalid API key", "type": "invalid_request_error",
                                   "param": None, "code": "invalid_api_key"}}, {}
        return None


# ---- Bedrock ----

def bedrock_error(status, error_type, message):
    return status, {"message": message}, {"x-amzn-ErrorType": error_type, "x-amzn-RequestId": "e2e-request"}


class BedrockHandler(Base):
    provider = "bedrock"

    def handle_post(self, raw):
        split = urlsplit(self.path)
        m = re.match(r"^/model/([^/]+)/(invoke|invoke-with-response-stream|converse|converse-stream)$", split.path)
        if not m:
            self._send(404, {"message": "The requested operation is not recognized by the service."},
                       {"x-amzn-ErrorType": "UnknownOperationException"})
            return
        # The signature first: AWS authenticates before it reads the body.
        why = verify_sigv4("POST", self.path, self._headers(), raw)
        if why == "UNRECOGNIZED_KEY":
            self._send(*bedrock_error(403, "UnrecognizedClientException",
                                      "The security token included in the request is invalid."))
            return
        if why:
            self._send(*bedrock_error(403, "InvalidSignatureException", why))
            return
        model, api = unquote(m.group(1)), m.group(2)
        if model not in BEDROCK_MODELS:
            self._send(*bedrock_error(400, "ValidationException", "The provided model identifier is invalid."))
            return
        request = self._json(raw)
        text = self.request_text(api, request)
        if text is None:
            self._send(*bedrock_error(400, "ValidationException", "Malformed input request, please reformat your input and try again."))
            return
        if "e2e-error-429" in text:
            self._send(*bedrock_error(429, "ThrottlingException", "Too many requests, please wait before trying again."))
            return
        if "e2e-error-500" in text:
            self._send(*bedrock_error(500, "InternalServerException", "An internal server error occurred."))
            return
        self._record(api, text)
        answer = answer_for(text)
        getattr(self, "do_" + api.replace("-", "_"))(model, answer)

    @staticmethod
    def request_text(api, request):
        """The last user text, or None when the body is not a valid request."""
        if request is None or not isinstance(request.get("messages"), list) or not request["messages"]:
            return None
        if api.startswith("invoke") and not request.get("anthropic_version"):
            return None
        text = ""
        for message in request["messages"]:
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, list):
                return None  # Bedrock takes content blocks, not a bare string
            for block in content:
                if not isinstance(block, dict):
                    return None
                if api.startswith("invoke"):
                    if block.get("type") != "text":
                        return None
                elif "text" not in block:
                    return None
            if message.get("role") == "user":
                text = text_of(content)
        return text

    def do_invoke(self, model, answer):
        self._send(200, {
            "id": "msg_e2e", "type": "message", "role": "assistant", "model": model,
            "content": [{"type": "text", "text": answer}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 3, "output_tokens": 2},
        }, {"x-amzn-bedrock-input-token-count": "3", "x-amzn-bedrock-output-token-count": "2"})

    def do_invoke_with_response_stream(self, model, answer):
        def chunk(payload):
            data = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
            return event("chunk", {"bytes": data})

        self._start_stream("application/vnd.amazon.eventstream", {"x-amzn-bedrock-content-type": "application/json"})
        self._chunk(chunk({"type": "message_start", "message": {
            "id": "msg_e2e", "type": "message", "role": "assistant", "model": model, "content": [],
            "stop_reason": None, "usage": {"input_tokens": 3, "output_tokens": 1}}}))
        self._chunk(chunk({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}))
        for piece in pieces(answer):
            self._chunk(chunk({"type": "content_block_delta", "index": 0,
                               "delta": {"type": "text_delta", "text": piece}}))
        self._chunk(chunk({"type": "content_block_stop", "index": 0}))
        self._chunk(chunk({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                           "usage": {"output_tokens": 2}}))
        self._chunk(chunk({"type": "message_stop", "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": 3, "outputTokenCount": 2, "invocationLatency": 1, "firstByteLatency": 1}}))
        self._end_stream()

    def do_converse(self, model, answer):
        self._send(200, {
            "output": {"message": {"role": "assistant", "content": [{"text": answer}]}},
            "stopReason": "end_turn",
            "usage": {"inputTokens": 3, "outputTokens": 2, "totalTokens": 5},
            "metrics": {"latencyMs": 1},
        })

    def do_converse_stream(self, model, answer):
        self._start_stream("application/vnd.amazon.eventstream")
        self._chunk(event("messageStart", {"role": "assistant"}))
        for piece in pieces(answer):
            self._chunk(event("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": piece}}))
        self._chunk(event("contentBlockStop", {"contentBlockIndex": 0}))
        self._chunk(event("messageStop", {"stopReason": "end_turn"}))
        self._chunk(event("metadata", {"usage": {"inputTokens": 3, "outputTokens": 2, "totalTokens": 5},
                                       "metrics": {"latencyMs": 1}}))
        self._end_stream()


class ControlHandler(Base):
    provider = "control"

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/health":
            self._send(200, {"status": "ok"})
        elif path == "/_seen":
            with _lock:
                self._send(200, {"seen": list(_seen), "calls": dict(_calls)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        pass


def serve(handler, port):
    ThreadingHTTPServer((HOST, port), handler).serve_forever()


if __name__ == "__main__":
    _calls["control"] = 0
    servers = [
        (ControlHandler, BASE_PORT),
        (AzureHandler, PORTS["azure"]),
        (BedrockHandler, PORTS["bedrock"]),
        (MistralHandler, PORTS["mistral"]),
        (LocalHandler, PORTS["local"]),
    ]
    for handler, port in servers[1:]:
        threading.Thread(target=serve, args=(handler, port), daemon=True).start()
    print("fake upstream on %s: %s" % (HOST, ", ".join("%s %d" % (h.provider, p) for h, p in servers)), flush=True)
    sys.stdout.flush()
    serve(*servers[0])
