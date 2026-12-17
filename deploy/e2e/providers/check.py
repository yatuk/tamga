"""The checks of the providers end-to-end test.

Each of the routes /azure, /bedrock, /mistral and /local is driven with the
provider's own client library (openai's AzureOpenAI and OpenAI, boto3's
bedrock-runtime client, mistralai's Mistral), pointed at Tamga, in front of
the fake provider in fake_upstream.py.

    check.py wait    wait until Tamga and the fake provider answer
    check.py run     send the requests and assert

For every route, plain and streamed, it checks that:
  - a clean prompt reaches the provider and is answered;
  - a request with a Turkish national id (a test number) is refused and never
    reaches the provider;
  - an e-mail address is masked in what the provider receives;
  - an e-mail address in the answer is masked on the way back;
  - the provider's 429 and 500 come back as 429 and 500, in its own shape;
  - a wrong provider key is refused by the provider, and the refusal comes back.

The fake provider also checks, as the real one does, the path, the query, the
credential header and, for Bedrock, the SigV4 signature of the body it got, so
a clean answer is also the proof that Tamga built the request correctly.

Bedrock's streamed answers are AWS event streams, which Tamga cannot read.
With output_rules.streaming on it refuses them unless output_rules.fail_open is
set, so those two are checked against both: Tamga as the policy is written
for the other routes ("strict"), and Tamga with fail_open ("open").

Nothing here prints a prompt, an answer or a key; only names and whether a
check held.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

import boto3
from botocore.config import Config
from mistralai.client import Mistral
from openai import APIConnectionError, APIStatusError, AzureOpenAI, OpenAI

STRICT = os.environ.get("E2E_TAMGA_URL", "http://tamga:8443")
OPEN = os.environ.get("E2E_TAMGA_OPEN_URL", "http://tamga-open:8443")
UPSTREAM = os.environ.get("E2E_UPSTREAM_URL", "http://upstream:9100")

# The same values as docker-compose.yml and fake_upstream.py. They open
# nothing but this test.
AZURE_KEY = "e2e-azure-key-opens-only-this-test"
MISTRAL_KEY = "e2e-mistral-key-opens-only-this-test"
LOCAL_KEY = "e2e-local-key-opens-only-this-test"
WRONG_KEY = "e2e-wrong-key-opens-nothing"
# What a client of the Bedrock route holds. Tamga signs with its own key, so
# these are not the ones the fake provider accepts.
CLIENT_AWS_KEY = "AKIAE2ECLIENTNOTVALID"
CLIENT_AWS_SECRET = "e2e-client-secret-opens-nothing"
BEDROCK_MODEL = "anthropic.claude-3-haiku-20240307-v1:0"

# Passes the TCKN checksum and belongs to no one.
TCKN = "10000000146"
EMAIL = "jane.doe@example.com"
MASK = "[email_REDACTED]"


def get_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def wait():
    targets = [STRICT + "/health", OPEN + "/health", UPSTREAM + "/health"]
    deadline = time.time() + 180
    for url in targets:
        while True:
            try:
                with urllib.request.urlopen(url, timeout=5) as response:
                    if response.status == 200:
                        print(url.rsplit("/", 1)[0] + " is up")
                        break
            except OSError:
                pass
            if time.time() > deadline:
                sys.exit(url + " did not answer within 180 s")
            time.sleep(2)


# ---- one adapter per client library: send(text) -> (status, text) ----
# A refusal is a status, not an exception. For an answer, text is the
# assistant's text; for a refusal, the body of the response.

def _chat_text(chunks):
    out = []
    for chunk in chunks:
        # Azure's first chunk has no choices (the content filter result).
        if chunk.choices and chunk.choices[0].delta.content:
            out.append(chunk.choices[0].delta.content)
    return "".join(out)


def openai_send(client, model):
    def send(text, stream):
        try:
            response = client.chat.completions.create(
                model=model, messages=[{"role": "user", "content": text}], stream=stream)
            if stream:
                return 200, _chat_text(response)
            return 200, response.choices[0].message.content or ""
        except APIStatusError as err:
            return err.status_code, err.response.text
        except APIConnectionError as err:
            return 0, "connection error: " + str(err.__cause__ or err)
    return send


def mistral_send(client):
    def send(text, stream):
        try:
            messages = [{"role": "user", "content": text}]
            if stream:
                out = []
                for event in client.chat.stream(model="e2e-model", messages=messages):
                    choices = event.data.choices
                    if choices and isinstance(choices[0].delta.content, str):
                        out.append(choices[0].delta.content)
                return 200, "".join(out)
            response = client.chat.complete(model="e2e-model", messages=messages)
            return 200, response.choices[0].message.content or ""
        except Exception as err:  # mistralai raises its own SDKError
            status = getattr(err, "status_code", None)
            if status is None:
                return 0, "error: " + type(err).__name__
            return status, getattr(err, "body", "") or str(err)
    return send


def bedrock_client(base):
    # One attempt: boto3 retries throttling and 5xx itself, which would hide
    # what Tamga answered.
    client = boto3.client(
        "bedrock-runtime", region_name="us-east-1", endpoint_url=base + "/bedrock",
        aws_access_key_id=CLIENT_AWS_KEY, aws_secret_access_key=CLIENT_AWS_SECRET,
        config=Config(retries={"total_max_attempts": 1}))
    last = {"body": ""}

    def keep(response_dict, **_):
        body = response_dict.get("body")
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else ""
        # The error's name is in a header, the message in the body.
        name = (response_dict.get("headers") or {}).get("x-amzn-ErrorType", "")
        last["body"] = (name + " " + text).strip()

    # botocore parses an error body it does not know into an empty message;
    # the raw body is what the checks read.
    client.meta.events.register("before-parse.bedrock-runtime.*", keep)
    return client, last


def _claude_body(text):
    return json.dumps({
        "anthropic_version": "bedrock-2023-05-31", "max_tokens": 64,
        "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}],
    })


def bedrock_send(base, api):
    client, last = bedrock_client(base)
    from botocore.exceptions import ClientError, EndpointConnectionError

    def send(text, stream=None):
        last["body"] = ""
        try:
            if api == "invoke":
                response = client.invoke_model(modelId=BEDROCK_MODEL, body=_claude_body(text))
                return 200, json.loads(response["body"].read())["content"][0]["text"]
            if api == "invoke-stream":
                response = client.invoke_model_with_response_stream(modelId=BEDROCK_MODEL, body=_claude_body(text))
                out = []
                for event in response["body"]:
                    payload = json.loads(event["chunk"]["bytes"])
                    if payload.get("type") == "content_block_delta":
                        out.append(payload["delta"]["text"])
                return 200, "".join(out)
            messages = [{"role": "user", "content": [{"text": text}]}]
            if api == "converse":
                response = client.converse(modelId=BEDROCK_MODEL, messages=messages)
                return 200, response["output"]["message"]["content"][0]["text"]
            response = client.converse_stream(modelId=BEDROCK_MODEL, messages=messages)
            out = []
            for event in response["stream"]:
                if "contentBlockDelta" in event:
                    out.append(event["contentBlockDelta"]["delta"]["text"])
            return 200, "".join(out)
        except ClientError as err:
            return err.response["ResponseMetadata"]["HTTPStatusCode"], last["body"] or json.dumps(err.response.get("Error", {}))
        except EndpointConnectionError as err:
            return 0, "connection error: " + str(err)
    return send


# ---- the checks ----

failures = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok or not detail else "  (" + detail + ")"))
    if not ok:
        failures.append(name)


def upstream_state():
    return get_json(UPSTREAM + "/_seen")


def seen_texts(provider):
    return [s["text"] for s in upstream_state()["seen"] if s["provider"] == provider]


def calls(provider):
    return upstream_state()["calls"][provider]


def run_variant(label, provider, send, stream, expect, answer_masked=True, wrong_key=None):
    """The whole list of checks for one route and one way of calling it.

    answer_masked=False is for an answer Tamga cannot read: it reaches the
    caller as a 503 whatever it holds, so no answer is checked for its text.
    """
    # 1. A clean prompt reaches the provider and is answered.
    prompt = "What is the capital of France? [" + label + "]"
    status, text = send(prompt, stream)
    if answer_masked:
        check(label + ": a clean prompt is answered 200", status == 200, "status %d" % status)
        check(label + ": the caller received the provider's answer", text == "ok")
    else:
        check(label + ": the clean answer is withheld with a 503", status == 503, "status %d" % status)
    check(label + ": the clean prompt reached the provider", prompt in seen_texts(provider))

    # 2. A request with a national id is refused and never reaches the provider.
    before = calls(provider)
    status, text = send("The customer's national id is " + TCKN + ". [" + label + "]", stream)
    check(label + ": a request with a TCKN is refused with a 4xx", 400 <= status < 500, "status %d" % status)
    check(label + ": the refusal names the finding", "tc_kimlik" in text, "text: " + text[:80].replace(TCKN, "<id>"))
    check(label + ": the refusal does not repeat the number", TCKN not in text)
    check(label + ": the request with a TCKN did not reach the provider", calls(provider) == before,
          "%d requests reached it" % (calls(provider) - before))

    # 3. An address in the request is masked in what the provider receives.
    status, text = send("Please write to " + EMAIL + " about the invoice. [" + label + "]", stream)
    if answer_masked:
        check(label + ": a request with an address is answered 200", status == 200, "status %d" % status)
    received = [t for t in seen_texts(provider) if t.endswith("[" + label + "]") and "about the invoice" in t]
    check(label + ": the provider received the marker", bool(received) and MASK in received[-1])
    check(label + ": the provider did not receive the address", bool(received) and EMAIL not in received[-1])

    # 4. An address in the answer is masked on the way back.
    status, text = send("e2e-answer-email [" + label + "]", stream)
    if answer_masked:
        check(label + ": an answer with an address is answered 200", status == 200, "status %d" % status)
        check(label + ": the caller received the marker", MASK in text)
        check(label + ": the caller did not receive the address", EMAIL not in text)
    else:
        # Not readable: not forwarded unread.
        check(label + ": an answer that cannot be scanned is withheld with a 503", status == 503, "status %d" % status)
        check(label + ": the withheld answer says why", "tamga_scan_unavailable" in text)
        check(label + ": the caller did not receive the address", EMAIL not in text)

    # 5. The provider's own errors come back as they are.
    status, text = send("e2e-error-429 [" + label + "]", stream)
    check(label + ": a 429 from the provider comes back as 429", status == 429, "status %d" % status)
    check(label + ": the 429 is the provider's own", expect["429"] in text, "text: " + text[:80])
    status, text = send("e2e-error-500 [" + label + "]", stream)
    check(label + ": a 500 from the provider comes back as 500", status == 500, "status %d" % status)
    check(label + ": the 500 is the provider's own", expect["500"] in text, "text: " + text[:80])

    # 6. A key the provider does not accept is refused by the provider.
    if wrong_key is not None:
        status, text = wrong_key("hello [" + label + "]", stream)
        check(label + ": a wrong provider key is refused 401 by the provider", status == 401, "status %d" % status)
        check(label + ": the refusal is the provider's own", expect["401"] in text, "text: " + text[:80])


def run():
    azure = lambda key: openai_send(AzureOpenAI(
        api_key=key, api_version="2024-10-21", azure_endpoint=STRICT + "/azure", max_retries=0), "e2e-gpt")
    local = lambda key: openai_send(OpenAI(
        api_key=key, base_url=STRICT + "/local/v1", max_retries=0), "e2e-model")
    mistral = lambda key: mistral_send(Mistral(api_key=key, server_url=STRICT + "/mistral"))

    expect_azure = {"429": "exceeded call rate limit", "500": "InternalServerError", "401": "invalid subscription key"}
    expect_mistral = {"429": "Rate limit exceeded", "500": "internal_server_error", "401": "Unauthorized"}
    expect_local = {"429": "Rate limit reached", "500": "server_error", "401": "invalid_api_key"}
    expect_bedrock = {"429": "ThrottlingException", "500": "InternalServerException"}

    for stream in (False, True):
        tag = "streamed" if stream else "plain"
        run_variant("azure " + tag, "azure", azure(AZURE_KEY), stream, expect_azure, wrong_key=azure(WRONG_KEY))
        run_variant("mistral " + tag, "mistral", mistral(MISTRAL_KEY), stream, expect_mistral, wrong_key=mistral(WRONG_KEY))
        run_variant("local " + tag, "local", local(LOCAL_KEY), stream, expect_local, wrong_key=local(WRONG_KEY))

    # Bedrock: the proxy signs. The fake provider recomputes the signature of
    # the body and path it received with the proxy's own key.
    for api in ("invoke", "converse"):
        send = bedrock_send(STRICT, api)
        run_variant("bedrock " + api, "bedrock", send, False, expect_bedrock)
    # The streamed operations, with the policy of the other routes: refused
    # unread, not forwarded.
    for api in ("invoke-stream", "converse-stream"):
        send = bedrock_send(STRICT, api)
        run_variant("bedrock " + api + " (strict)", "bedrock", send, True, expect_bedrock, answer_masked=False)
    # And with output_rules.fail_open: forwarded, as they were before output
    # rules existed for them. Nothing is claimed here about the answer.
    for api in ("invoke-stream", "converse-stream"):
        send = bedrock_send(OPEN, api)
        run_open_variant("bedrock " + api + " (fail_open)", "bedrock", send, expect_bedrock)

    if failures:
        sys.exit("%d check(s) failed" % len(failures))
    print("all checks passed")


def run_open_variant(label, provider, send, expect):
    prompt = "What is the capital of France? [" + label + "]"
    status, text = send(prompt, True)
    check(label + ": a clean prompt is answered 200", status == 200, "status %d" % status)
    check(label + ": the clean prompt reached the provider", prompt in seen_texts(provider))
    check(label + ": the caller received the provider's answer", text == "ok")

    before = calls(provider)
    status, text = send("The customer's national id is " + TCKN + ". [" + label + "]", True)
    check(label + ": a request with a TCKN is refused with a 4xx", 400 <= status < 500, "status %d" % status)
    check(label + ": the request with a TCKN did not reach the provider", calls(provider) == before)

    status, text = send("Please write to " + EMAIL + " about the invoice. [" + label + "]", True)
    received = [t for t in seen_texts(provider) if t.endswith("[" + label + "]") and "about the invoice" in t]
    check(label + ": the provider received the marker, not the address",
          status == 200 and bool(received) and MASK in received[-1] and EMAIL not in received[-1])

    status, text = send("e2e-error-429 [" + label + "]", True)
    check(label + ": a 429 from the provider comes back as 429", status == 429 and expect["429"] in text, "status %d" % status)
    status, text = send("e2e-error-500 [" + label + "]", True)
    check(label + ": a 500 from the provider comes back as 500", status == 500 and expect["500"] in text, "status %d" % status)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "wait":
        wait()
    elif command == "run":
        run()
    else:
        sys.exit(__doc__)
