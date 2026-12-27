<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/tamga-mark-dark.svg">
    <img src="docs/logo/tamga-mark.svg" alt="Tamga" width="96" height="96">
  </picture>
</p>

<h1 align="center">Tamga</h1>

<p align="center"><b>Open source LLM security proxy you run yourself.</b></p>

<p align="center">
<a href="https://github.com/yatuk/tamga/actions/workflows/proxy-ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/yatuk/tamga/proxy-ci.yml?branch=main&style=flat&labelColor=161616&label=tests" alt="Proxy tests"></a>
<a href="CHANGELOG.md#v0110-2026-12-26"><img src="https://img.shields.io/badge/release-v0.11.0-b82a18?style=flat&labelColor=161616" alt="Release v0.11.0"></a>
<a href="docs/verifying-a-release.md"><img src="https://img.shields.io/badge/images-ghcr.io%2Fyatuk-b82a18?style=flat&labelColor=161616" alt="Signed images on ghcr.io"></a>
<a href="#licence"><img src="https://img.shields.io/badge/licence-AGPL--3.0-b82a18?style=flat&labelColor=161616" alt="AGPL-3.0"></a>
<a href="proxy/go.mod"><img src="https://img.shields.io/badge/go-1.27-b82a18?style=flat&labelColor=161616" alt="Go 1.27"></a>
<a href="https://github.com/yatuk/tamga/stargazers"><img src="https://img.shields.io/github/stars/yatuk/tamga?style=flat&labelColor=161616&color=b82a18&label=stars" alt="GitHub stars"></a>
</p>

Tamga is an open source LLM security proxy, an AI firewall that runs on your
own servers. Applications keep their OpenAI or Anthropic SDK and change only
the base URL. Tamga reads each request message by message, finds personal
data, secrets and prompt injection, and a YAML policy decides what happens:
BLOCK the request, REDACT the match, STRIP an untrusted tool result, or ROUTE
the request to a model server you name. It is for teams that send customer or
internal text to model APIs and want that decision made, and recorded, on
their own side. Licence: AGPL-3.0.

**Status:** pre-1.0, one maintainer. v0.11.0 (2026-12-26) is the latest
release, with signed `linux/amd64` images on ghcr.io; changes since then are
under "Unreleased" in [CHANGELOG.md](CHANGELOG.md). Read
[Before you deploy](#before-you-deploy).

[Quick start](#quick-start) · [Install](#install) · [Try it](#try-it) · [Where to start](#where-should-i-start) · [Results](#results) · [Before you deploy](#before-you-deploy) · [Docs](#documentation) · [Türkçe kurulum](docs/tr/kurulum-ve-isletim.md) · [Website](https://tamgaproxy.com)

## Quick start

```bash
docker run --rm -p 8443:8443 -e TAMGA_MOCK_UPSTREAM=true ghcr.io/yatuk/tamga:v0.11.0
curl -s localhost:8443/v1/chat/completions -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Customer TC 10000000146"}]}'
# 403: the Turkish national ID is refused before any provider sees it
```

<a id="what-tamga-does-not-see"></a>

## What it does not see

- Applications that still call the provider's own URL.
- Text typed into chat websites (the [browser extension](docs/browser-extension.md) covers some).
- Traffic between an agent and its MCP servers, unless it goes through the [MCP gateway](docs/mcp.md).
- Audio, archives and legacy Office files; and answers, unless `output_rules` is on.

How detection is measured: [tamgaproxy.com/evals](https://tamgaproxy.com/evals) ·
Common questions: [tamgaproxy.com/#questions](https://tamgaproxy.com/#questions)

## Install

You need Docker. Start the released proxy image, with a stand-in for the
provider so that nothing leaves your machine and no provider key is needed:

```bash
docker run --rm -p 8443:8443 -e TAMGA_MOCK_UPSTREAM=true ghcr.io/yatuk/tamga:v0.11.0
```

The proxy listens on `http://localhost:8443`. The command works the same in
PowerShell. The image needs no login to pull, is built for `linux/amd64`
only and has no `latest` tag. How to check its signature:
[docs/verifying-a-release.md](docs/verifying-a-release.md).

**From source** (git and Docker with Compose v2; on an ARM machine use this):

```bash
git clone https://github.com/yatuk/tamga.git
cd tamga
TAMGA_MOCK_UPSTREAM=true docker compose -f deploy/docker-compose.yml --profile minimal up -d
```

The first build takes a few minutes. In PowerShell, run
`$env:TAMGA_MOCK_UPSTREAM="true"` first and leave it out of the command. If
port 8443 is taken, put `TAMGA_PROXY_PORT=8543` in front of the command and
use that port below. Stop it with
`docker compose -f deploy/docker-compose.yml --profile minimal down`.

Either way you run the proxy alone: no request log, no console, and keys
made through the API are lost on restart
([what the proxy alone does](docs/operations.md#proxy-only)). For the full
stack, see [With the console](#with-the-console).

## Try it

Send a Turkish national ID number (TC Kimlik) and an email address through
the proxy you just started:

```bash
curl -s http://localhost:8443/v1/chat/completions -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Customer TC 10000000146"}]}'
```

The request is refused with `403` before any provider sees it. The body
names each finding, where it was and a masked match (excerpt, formatted):

```json
{"error": {
  "type": "security_violation",
  "message": "Request blocked by Tamga security policy",
  "findings_count": 1,
  "findings": [{
    "type": "pii", "category": "tc_kimlik", "severity": "critical",
    "match": "10*******46", "path": "messages[0].content",
    "action_taken": "BLOCK"
  }]
}}
```

An email address is not blocked but masked, and the request goes on:

```bash
curl -s -D - http://localhost:8443/v1/chat/completions -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Write to ayse@example.com"}]}'
```

```diff
  HTTP/1.1 200 OK
  X-Tamga-Redacted-Count: 1
- your app sent:          Write to ayse@example.com
+ the provider receives:  Write to [email_REDACTED]
```

With `TAMGA_MOCK_UPSTREAM=true` the answer is a canned one
(`"Bu bir test yanıtıdır."`) and the header is what shows the masking. The
forwarded text above was read from a local stand-in for the provider. A
prompt with neither (`"Summarise our refund policy"`) gets `200` and is
passed on unchanged.

<p align="center">
  <img src="docs/demo/demo.gif" alt="Four requests through Tamga: a clean prompt passes, an email address is redacted and forwarded, a card number and a prompt injection are blocked before they reach the provider" width="820">
</p>

## Where should I start?

| Your question | First step |
| --- | --- |
| Will my OpenAI or Anthropic code work unchanged? | Change the base URL: [Integrations](#integrations). |
| Do I need the console and a database? | For a request log and alerts, yes: [With the console](#with-the-console). |
| How good is detection on text the author did not write? | [Results](#results), the rows marked "written by others". |
| What will it miss? | [Before you deploy](#before-you-deploy) and [What Tamga does not see](#what-it-does-not-see). |
| Can I run it on Kubernetes? | The chart for the whole stack: [docs/kubernetes.md](docs/kubernetes.md). |
| Can I install it with no internet access? | [docs/air-gapped.md](docs/air-gapped.md). |
| Can people sign in to the console with our company accounts? | OpenID Connect: [docs/sso.md](docs/sso.md). |
| We use LLM Guard. What changes? | [docs/migrating-from-llm-guard.md](docs/migrating-from-llm-guard.md). |
| Kurulumu Türkçe okumak istiyorum. | [docs/tr/kurulum-ve-isletim.md](docs/tr/kurulum-ve-isletim.md). |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg">
    <img src="docs/assets/how-it-works-light.svg" width="880" alt="Your app sends its request to the Tamga proxy. Tamga scans it and a YAML policy passes, redacts or blocks it. Passed and redacted requests go to the LLM provider, blocked ones get a 403. Each decision goes to the request log in Postgres without the prompt text.">
  </picture>
</p>

1. **Scan.** Deterministic scanners run in the proxy on every request, with
   checksum validators (Luhn, TC Kimlik, IBAN) and Unicode normalization.
   An optional local classifier reads what the rules did not block.
2. **Decide.** A YAML policy maps findings to `BLOCK`, `REDACT`, `STRIP`,
   `WARN` or `PASS`. It hot-reloads, and an unknown key is a load error.
3. **Forward.** Clean or redacted requests go to the provider. Answers are
   scanned only when the policy's `output_rules` are on, and they are off
   in the shipped policy.
4. **Record.** With a database, each decision is an event in the Postgres
   request log and the console, and can be sent to
   [alert destinations](docs/operations.md#alerts).

Diagrams of the topology, the request lifecycle and the schema:
[docs/architecture](docs/architecture/README.md).

### What it catches

Each row links to the tests or the measurement behind it.

| | What | Shipped policy | Backed by |
|---|---|---|---|
| **Turkish PII** | TC Kimlik (checksum), VKN, MERSIS number, Turkish passport, Turkish IBAN and phone numbers | TC Kimlik blocked, the rest redacted | [`pii_tr_ids_test.go`](proxy/internal/scanner/pii_tr_ids_test.go), [`pii_test.go`](proxy/internal/scanner/pii_test.go) |
| **European PII** | UK NINO and NHS numbers; German, French, Spanish, Italian, Dutch, Polish, Portuguese, Belgian and Swedish national or tax numbers; EU VAT numbers | National numbers blocked, VAT numbers and the Portuguese NIF redacted | [`pii_eu_ids_test.go`](proxy/internal/scanner/pii_eu_ids_test.go) |
| **Other PII** | Card numbers (Luhn), IBAN, email, phone, US SSN, IP addresses, IMEI | Cards and SSN blocked, the rest redacted; a private IP address passes | [`pii_test.go`](proxy/internal/scanner/pii_test.go), [`pii_card_mask_test.go`](proxy/internal/scanner/pii_card_mask_test.go) |
| **Secrets** | Cloud, code-host, payment and LLM provider keys, JWTs, private keys, connection strings, credentials in URLs ([formats](proxy/internal/scanner/patterns/README.md#secret-formats)) | Blocked | [`secrets_formats_test.go`](proxy/internal/scanner/secrets_formats_test.go) |
| **Prompt injection** | Instruction override, role play, jailbreak wording, in English, Turkish and German | Blocked; in a tool result removed, below | [`injection_test.go`](proxy/internal/scanner/injection_test.go), [`injection_turkish_test.go`](proxy/internal/scanner/injection_turkish_test.go), [`injection_i18n_test.go`](proxy/internal/scanner/injection_i18n_test.go) |
| **Hidden text** | Base64, hex and other encodings, zero-width and look-alike characters, leetspeak, words spelled one letter at a time | Read before scanning | [Encoded and invisible text](docs/benchmarks/README.md#encoded-and-invisible-text), [`normalize/`](proxy/internal/scanner/normalize/) |
| **Injection in tool results** | Text an agent fetched and sent back as a tool result; the scanners know the role of each piece of text | `STRIP` removes the tool result and the session goes on | [`shipped_strip_test.go`](proxy/internal/proxy/shipped_strip_test.go), [`strip_test.go`](proxy/internal/proxy/strip_test.go), [docs/agents.md](docs/agents.md#strip-a-poisoned-tool-result-and-carry-on) |
| **Download-and-run commands** | A shell command in a model's tool call that downloads code and runs it, as malicious skills ask for | High risk blocked, medium risk recorded | [`remote_exec_test.go`](proxy/internal/proxy/remote_exec_test.go), [docs/agents.md](docs/agents.md#download-and-run-orders-and-malicious-skills) |
| **Files** | PDF, DOCX, XLSX, PPTX and images (OCR) in a request, and encrypted files | Off until the policy has an `attachments` section | [`attachments_test.go`](proxy/internal/proxy/attachments_test.go), [Files a request carries](docs/operations.md#files-a-request-carries) |

## Results

The author of the rules also wrote most of the test sets, and every number
below was measured by the author. Only the two Turkish sets marked "written
by others" were not written with the rules in view. Expect less on your own
traffic, and measure there.

| What was measured | Result | When | Source |
| --- | --- | --- | --- |
| Injection rules, tuning corpus written with the rules (361 prompts) | precision 1.000, recall 0.910 | 2026-10-11 | [benchmarks](docs/benchmarks/README.md#changes-to-the-corpus-after-that-run-2026-10-11) |
| Held-out set, same author (169 prompts) | precision 1.000, recall 1.000 | 2026-10-11 | [benchmarks](docs/benchmarks/README.md#changes-to-the-corpus-after-that-run-2026-10-11) |
| Turkish set written by others, tuning part, rules alone | 27 of 203 attacks caught, 0 of 342 benign flagged | 2026-10-17 | [benchmarks](docs/benchmarks/README.md#two-turkish-sets-written-by-someone-else-2026-10-17) |
| Turkish set written by others, locked part, rules alone | 2 of 59 attacks caught, 0 of 44 benign flagged | 2026-10-17 | [benchmarks](docs/benchmarks/README.md#two-turkish-sets-written-by-someone-else-2026-10-17) |
| Adversarial suite (84 vectors) | 78 caught, 6 bypass | 2026-10-03 | [baseline](tests/stress/baseline.json), [suite](tests/stress/README.md) |
| Scan stage, deterministic scanners, 16-core laptop CPU | p50 0.23 ms, p95 0.84 ms (0.65 to 0.84 ms over three runs) | 2026-10-03 | [benchmarks](docs/benchmarks/README.md#aggregate) |
| End to end through the Compose stack, mocked upstream, 16-core machine | p95 3.8 to 4.1 ms at 100 requests a second, 2.8 to 3.8 ms at 500, 3.2 to 5.0 ms at 1000, no errors | 2026-10-03 | [baseline](tests/stress/baseline.json) |
| The same load on a 4-core machine | p95 130 ms at 1000 requests a second | 2026-06-13 | [baseline](tests/stress/baseline.json) |

The rules match wording. Attacks with no override phrase (a persona, a task
slipped in after a question) mostly get past them, which is why the sets
written by others score so low. The optional
[inline classifier](docs/operations.md#inline-classifier), a small local
model, is for those. The adversarial suite has not been run since
2026-10-03 ([why](tests/stress/README.md#adversarial-test-categories)).
Tamga beside LLM Guard on four public sets and the two Turkish sets,
measured once on one laptop: [docs/benchmarks/comparison.md](docs/benchmarks/comparison.md).

## Before you deploy

- **One maintainer, pre-1.0.** Settings and behaviour still change between
  releases; the lines in bold in [CHANGELOG.md](CHANGELOG.md) are the ones
  an existing deployment notices.
- **Self-measured numbers.** Every number in [Results](#results) was
  measured by the author, mostly on sets the author wrote.
- **Identifiers.** The identity numbers it knows are those of Türkiye, the
  UK, nine EU states (Belgium, France, Germany, Italy, the Netherlands,
  Poland, Portugal, Spain, Sweden) and the US SSN, besides EU VAT numbers
  and formats used everywhere (cards, IBAN, email, phone, IP addresses).
  The European ones are found only where the text names them ("NHS number",
  "Steuer-ID"), an Italian codice fiscale also without
  ([list](docs/operations.md#national-and-tax-identifiers)). It has no rules
  for other countries' national ID numbers, Japan's My Number for example;
  add them as [custom entities](docs/operations.md#custom-entities).
- **Request log.** The audit log of administrative actions (policy and key
  changes, refused credentials) is hash-chained. The request log, which holds
  the block, redact and pass decisions, is not, so a change made to it in
  the database does not show.
- **Answers are not scanned by default.** `output_rules` is off in the
  shipped policy, and streamed answers are scanned only with
  `output_rules.streaming` on
  ([streamed responses](docs/operations.md#scanning-streamed-responses)).
  Bedrock's streamed answers (AWS event streams) cannot be read: with
  `output_rules.streaming` on they are refused unless `output_rules.fail_open`
  is set.
- **Callers.** Callers are authenticated only when you issue keys, and a
  request without one is refused only with `TAMGA_REQUIRE_KEY=true`
  ([keys](docs/operations.md#keys-for-applications), [SECURITY.md](SECURITY.md)).
- **The v0.9.0 proxy without a database** (the image run alone, or the
  `minimal` profile) returns an empty reply when a real provider answers a
  forwarded request. v0.10.0 fixes it; use v0.10.0 or later.
- **Released images.** `linux/amd64` only. The console image has
  `https://localhost:8443` compiled in as the proxy's address; for another
  address, build it from `dashboard/Dockerfile`.

<a id="project-status"></a>

**Tested end to end against a stand-in for the other side:** the scanners
and policy, the OpenAI, Anthropic and Gemini routes, tool-result scanning
and `STRIP`, the inline classifier, rate limits and budgets, the response
cache, the Postgres request log, `POST /api/v1/scan`, the LiteLLM endpoint
(CI also runs a real LiteLLM container against it), the MCP gateway, the
`/azure`, `/bedrock`, `/mistral` and `/local` routes (driven by the
providers' own client libraries, `openai`, `boto3` and `mistralai`, against
a fake upstream; [`deploy/e2e/providers`](deploy/e2e/providers)), and the
`tamga` Helm chart on a kind cluster, with company sign-in through Keycloak.
No test calls a real provider or uses a real Azure, AWS or Mistral account.
Company sign-in was tried against Keycloak 26.3 only. A real Claude Code
session was run through Tamga against the Anthropic API
([agents](docs/agents.md)).

**In the repository, not tested end to end:** delivery to real alert services, streamed
scanning outside OpenAI chat completions, the `tamga-proxy` chart and the
Terraform module, the Python and TypeScript SDKs, mTLS, the remote scanner
service and SCIM.

### Putting it in front of an existing application

1. **List what talks to a provider:** applications, agents, editors, people
   on chat sites. Tamga sees only what is sent to it.
2. **Try your own requests against the mock first.** Run the full stack
   with `TAMGA_MOCK_UPSTREAM=true`, send requests made of test data, and
   read Incidents and Events in the console.
3. **Choose a policy.** Start from [proxy/tamga-policy.yaml](proxy/tamga-policy.yaml)
   or a [template](docs/policy-templates.md). To watch before you block, set
   a rule's action to `WARN`: the request is forwarded and the finding
   recorded.
4. **Issue a key per application** and set `TAMGA_REQUIRE_KEY=true`
   ([keys](docs/operations.md#keys-for-applications)).
5. **Decide on answers.** Turn on `output_rules` if answers must be scanned
   too.
6. **Move one application at a time.** Changing its base URL back is the
   rollback.
7. **Close the way around.** Once an application goes through Tamga, stop it
   reaching the provider directly at your firewall.
8. **Watch it.** Set up [alerts](docs/operations.md#alerts), and read the
   bold lines of the changelog before each upgrade.

## With the console

The full stack adds the console, the request log in Postgres, the analyzer,
Redis, NATS and Jaeger. Compose builds every Tamga image from source:
`deploy/docker-compose.yml` has a `build` and no `image` entry for the Tamga
services, so it does not use the released images. To run those under
Compose, give each service an `image: ghcr.io/yatuk/<name>@sha256:…` line
yourself, with the digests from the release
([verifying a release](docs/verifying-a-release.md#container-images)).

From the clone above, the stack needs six secrets in `.env`; the loop below
fills them with random values:

```bash
docker compose -f deploy/docker-compose.yml --profile minimal down
cp .env.example .env
for v in TAMGA_ADMIN_KEY POSTGRES_PASSWORD REDIS_PASSWORD \
         TAMGA_ANALYZER_TOKEN TAMGA_SCANNER_SERVICE_TOKEN TAMGA_CLASSIFIER_TOKEN; do
  sed -i.bak "s/^$v=\$/$v=$(openssl rand -hex 32)/" .env
done
rm .env.bak
TAMGA_MOCK_UPSTREAM=true docker compose --env-file .env -f deploy/docker-compose.yml up -d
```

Building all the images takes a few minutes more. A TLS edge then serves the
proxy on `https://localhost:8443` and the console on `https://localhost:3000`,
with a certificate from a local CA of its own. Browsers and clients warn about
it until you trust that CA's root ([TLS](docs/operations.md#tls)):

```bash
docker compose --env-file .env -f deploy/docker-compose.yml cp \
  edge:/data/caddy/pki/authorities/local/root.crt ./tamga-edge-root.crt
curl --cacert tamga-edge-root.crt https://localhost:8443/health   # Git Bash: add --ssl-no-revoke
```

Add `tamga-edge-root.crt` to your operating system's or browser's trust
store and open `https://localhost:3000`. The console holds no key: under
Settings it asks for the admin key (`grep TAMGA_ADMIN_KEY .env`) and keeps it
in that browser. Requests you send to `https://localhost:8443` now appear
under Overview, Incidents and Events.

- `--env-file .env` is required: without it Compose does not read `.env` and
  Postgres does not start.
- If Compose says a network pool overlaps (another Tamga stack on the same
  host, for example), set `TAMGA_EDGE_SUBNET`, `TAMGA_EDGE_IP_RANGE` and
  `TAMGA_EDGE_ADDR` together ([TLS](docs/operations.md#tls)).
- Without `TAMGA_MOCK_UPSTREAM=true`, clean requests go to the real provider
  with the caller's own API key.

People can sign in to the console with their company accounts through
OpenID Connect, with roles from their groups ([docs/sso.md](docs/sso.md)).
More in [docs/operations.md](docs/operations.md#docker-compose-profiles), and
in Turkish in [docs/tr/kurulum-ve-isletim.md](docs/tr/kurulum-ve-isletim.md).

**Other ways to install.** The Helm chart
[`deploy/helm/tamga`](deploy/helm/tamga) installs the whole stack, with
PostgreSQL and Redis bundled for a trial or your own
([docs/kubernetes.md](docs/kubernetes.md));
[`deploy/helm/tamga-proxy`](deploy/helm/tamga-proxy) installs the proxy
alone. For a network without internet access,
[`scripts/airgap/bundle.sh`](scripts/airgap/bundle.sh) packs every image into
one archive with checksums ([docs/air-gapped.md](docs/air-gapped.md)). Both
are new in v0.10.0. A release also has signed binaries, SBOMs
and the SDK packages ([what a release contains](docs/verifying-a-release.md#what-a-release-contains)).

## Integrations

Examples use the quick start's `http://localhost:8443`; replace it with your
own host. Your provider key is sent as before and goes to the provider.

**OpenAI SDK.** Change the base URL; the key is read from `OPENAI_API_KEY`
as before ([agents](docs/agents.md#agent-sdks-and-your-own-agents)):

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8443/v1")   # was https://api.openai.com/v1
client.chat.completions.create(model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Customer TC 10000000146"}])   # raises PermissionDeniedError (403)
```

**Anthropic SDK.** The `/anthropic` route, also for Claude Code with
`ANTHROPIC_BASE_URL` ([agents](docs/agents.md)):

```python
import anthropic
client = anthropic.Anthropic(base_url="http://localhost:8443/anthropic")
client.messages.create(model="claude-sonnet-4-5", max_tokens=256,
    messages=[{"role": "user", "content": "Summarise our refund policy"}])
```

<details>
<summary>LiteLLM, Ollama and Open WebUI, the browser extension, the MCP gateway, other routes</summary>

**LiteLLM guardrail.** Tamga checks a LiteLLM proxy's traffic without being
in its path ([docs/litellm.md](docs/litellm.md)):

```yaml
guardrails:
  - guardrail_name: tamga
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://localhost:8443/api/v1
      api_key: os.environ/TAMGA_KEY        # a Tamga key with scope "proxy"
      default_on: true
```

**Ollama, or Open WebUI in front of it.** The `/local` route speaks the
OpenAI API and is allowed in the shipped policy (it only talks to
`127.0.0.1:11434` or `TAMGA_LOCAL_URL`). Point it at Ollama and restart the
proxy:

```bash
echo 'TAMGA_LOCAL_URL=http://host.docker.internal:11434' >> .env   # Ollama on the Docker host
```

Clients, Open WebUI among them (as an OpenAI API connection), then use
`http://localhost:8443/local/v1` as their base URL. On Linux,
`host.docker.internal` needs an `extra_hosts` entry, or use the host's
address. The route is tested with the OpenAI client library against a fake
OpenAI-compatible server, not against Ollama itself
([`TAMGA_<PROVIDER>_URL`](docs/operations.md#configuration)).

**Browser extension.** For text typed into chat sites, which never passes
through a proxy. It asks your Tamga for a verdict at paste and at send. In
Chrome: `chrome://extensions`, Developer mode, Load unpacked, choose
`extension/`, then set your Tamga URL and a `proxy` key in its options. It is
an MVP, run once on three live sites
([docs/browser-extension.md](docs/browser-extension.md)).

**MCP gateway.** Tamga in front of an agent's MCP servers: tool lists, tool
results and tool-call arguments are judged by the policy
([docs/mcp.md](docs/mcp.md)):

```yaml
# file named by TAMGA_MCP_CONFIG; the agent then uses http://localhost:8443/mcp/github
servers:
  - name: github
    url: https://mcp.example.com/mcp
    tools: [search_issues, "get_*"]
```

Other routes: `/gemini`, `/azure`, `/bedrock`, `/mistral`, `/local`. Editors
and coding assistants: [docs/ide.md](docs/ide.md). A company web proxy can
ask Tamga over [ICAP](docs/icap.md).

</details>

## Configuration

The shipped policy is [proxy/tamga-policy.yaml](proxy/tamga-policy.yaml);
edit it and the proxy reloads it. Starting points for KVKK, banks, public
bodies and software teams are in [docs/policy-templates.md](docs/policy-templates.md).
Every environment variable is described in
[docs/operations.md](docs/operations.md#configuration) and in
[`.env.example`](.env.example).

<details>
<summary>A small policy</summary>

```yaml
version: "1.0"
name: "default-policy"

rules:
  pii_detection:            # contact details are redacted
    action: REDACT
    sensitivity: medium
    types: [iban, email, phone_tr, phone, vkn, ip_public]

  pii:                      # national IDs and cards are blocked
    action: BLOCK
    sensitivity: medium
    types: [tc_kimlik, credit_card, ssn, uk_ids, de_steuer_id]

  secret_detection:
    action: BLOCK
    sensitivity: low

  injection:
    action: BLOCK
    sensitivity: medium

providers:
  allowed: [openai, anthropic, azure, gemini, local]
```

</details>

## Compared with LLM Guard and NeMo Guardrails

All three are open source and run on your own machines.

<details>
<summary>How they differ</summary>

- **[LLM Guard](https://pypi.org/project/llm-guard/)** is a Python library
  of input and output scanners (MIT). You call it from your code around each
  model call; it can also run as an API server. Its repository was archived
  in July 2026. The [migration page](docs/migrating-from-llm-guard.md) goes
  scanner by scanner through what Tamga replaces, in part or not at all.
- **[NeMo Guardrails](https://pypi.org/project/nemoguardrails/)** is a
  Python toolkit (Apache-2.0) for programmable rails around a conversational
  application: input, dialog, retrieval, execution and output rails, with
  dialogue flows written in its own language, Colang. Some of its rails ask
  an LLM to check the text. It can steer what a bot says and does, which
  Tamga does not try to do.
- **Tamga** is a proxy in front of the provider API, so applications change
  only their base URL and need no new library. Its scanners are Go code in
  the request path (a scan takes under a millisecond at the median); a model
  is optional. Around them are a policy file, a request log, a console and
  alerts. Its rules are written for Turkish identifiers and Turkish
  injection wording as well as English.

</details>

Measured side by side: [docs/benchmarks/comparison.md](docs/benchmarks/comparison.md).
A wider comparison by product class is in [docs/comparison.md](docs/comparison.md).

## Documentation

| | |
|---|---|
| [Operations](docs/operations.md) | Compose profiles, TLS, configuration, keys, vault, alerts, management API |
| [Kubernetes](docs/kubernetes.md) | The Helm chart for the whole stack |
| [Air-gapped install](docs/air-gapped.md) | Bundle the Compose images on a connected machine and install them with no registry |
| [Company sign-in](docs/sso.md) | OpenID Connect for the console, with roles from groups |
| [Verifying a release](docs/verifying-a-release.md) | Signatures, SBOMs and provenance of the images and files |
| [Architecture](docs/architecture/README.md) | Topology, request lifecycle, scanner pipeline, schema |
| [Benchmarks](docs/benchmarks/README.md) | Method, corpora and per-category results |
| [Agents](docs/agents.md) · [Editors](docs/ide.md) · [MCP](docs/mcp.md) | Coding agents, editor assistants and MCP servers through Tamga |
| [LiteLLM](docs/litellm.md) · [ICAP](docs/icap.md) · [Browser extension](docs/browser-extension.md) | Other ways in |
| [Compliance](docs/compliance/) | KVKK, BDDK, GDPR and OWASP LLM Top 10 mappings |
| [Threat model](docs/threat-model.md) · [SECURITY.md](SECURITY.md) | Trust boundaries and reporting a vulnerability |
| [Development](docs/development.md) · [Writing a scanner](docs/scanner-development.md) | Repository layout, local commands |
| [Kurulum ve işletim](docs/tr/kurulum-ve-isletim.md) · [Sık sorulan sorular](docs/tr/sss.md) | Installation and operations, and the FAQ, in Turkish |
| [Use cases](docs/use-cases.md) · [FAQ](docs/faq.md) · [Changelog](CHANGELOG.md) | |

## Contributing

Issues and pull requests are welcome; start with
[CONTRIBUTING.md](CONTRIBUTING.md). `cd proxy && go test ./...` runs the
proxy's tests. Found a way past a scanner? Send the vector to the
[adversarial suite](tests/stress/README.md) as an issue or a pull request.
For anything exploitable, follow [SECURITY.md](SECURITY.md).

## Licence

Tamga is free software under the
[GNU Affero General Public License, version 3](LICENSE). It is the only
licence and this repository is the only edition. If you change Tamga and
let people use your version over a network, section 13 requires you to
offer them its source code.

<div align="center">
<br/>
<sub>© 2026 Fatih Serdar Çakmak · <a href="https://tamgaproxy.com">tamgaproxy.com</a></sub>
</div>
