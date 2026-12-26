# Threat model

What Tamga is in a deployment, what it holds, who might attack it, which
controls exist and where each is implemented, and what is left over. Written
on 2026-10-11 and revised on 2026-12-17 against `main`, which is past v0.9.0
(tagged 2026-10-18; [CHANGELOG.md](../CHANGELOG.md)). Paths are relative to the
repository root; a test name is the test that fails if the control stops
working. A control listed here is in the code. It is not a claim that the
control cannot be defeated.

No independent penetration test or security audit of Tamga has been done.
The review behind this page is the maintainer's own.

## The system and its trust boundaries

```
 browser (console) ──────────────────┐ X-Tamga-Admin-Key / session
 browser extension ── POST /api/v1/scan ─┤
 LiteLLM proxy ── guardrail endpoint ────┤
                                         ▼
 applications, agents ── X-Tamga-Key ─► PROXY :8443 ── provider's own key ─► model provider
   (untrusted text inside:               │  policy file (YAML, on disk)
    user input, documents,               ├─► PostgreSQL  request log, audit log, keys, roles
    tool results)                        ├─► Redis       rate limits, cache, vault tokens
                                         ├─► NATS        event stream (7 days)
                                         ├─► analyzer    gRPC + HTTP, token (reports; text only if enabled)
                                         ├─► classifier  gRPC, token (optional)
                                         └─► alert destinations (webhooks, SIEM)
```

| Boundary | Who is on the other side | What crosses it |
|---|---|---|
| Caller → proxy path (`/v1`, `/anthropic`, …) | Applications and agents. Authenticated only if they send a Tamga key; required only with `TAMGA_REQUIRE_KEY=true` | Prompts, tool results, attachments, the caller's provider credential |
| Text inside a request | Whoever wrote the user input, the retrieved document or the tool result. Never trusted | Instructions and data aimed at the model |
| Operator → management API and console (`/api/v1`) | Admin key, API keys (read, write, admin), signed-in users with a role | Policy, keys, roles, alert destinations, stored events |
| Proxy → identity provider (company sign-in, off by default) | The company's provider, trusted for who someone is and which groups they are in | The sign-in code and the client secret out; an ID token in, checked and not kept |
| Policy file | Whoever can write the file on the host, and the API roles above | Every decision the proxy makes |
| Proxy → PostgreSQL, Redis, NATS, analyzer, classifier, scanner service | The operator's own network. Plain connections in the Compose stack; the analyzer, classifier and scanner service take calls only with a token of their own, and TLS to them is optional | Request metadata, masked findings, vault tokens, events; request text to the analyzer, classifier or scanner service only when enabled |
| Proxy → model provider | A third party | Every request that is not blocked, masked where the policy masks |
| Proxy → alert destinations | Third-party services or internal receivers | The kind of finding and the request id, not the text |
| Company web proxy → ICAP server (off by default) | A web proxy that terminates TLS for staff browsers and apps | Whole requests, with the users' prompts and the provider credentials in them, over ICAP, which has no authentication and no encryption ([icap.md](icap.md)) |
| Agent → MCP gateway (off unless servers are listed) | An agent and the MCP servers it calls | Every message between the two, read by the same scanners ([mcp.md](mcp.md)) |
| Browser extension → proxy | A browser on a staff machine, holding a `proxy`-scope key | The text of a message box, for a verdict |
| LiteLLM → proxy | A LiteLLM proxy holding a Tamga key | Texts, tool definitions and tool calls, for a verdict |
| Source → release artefact | GitHub Actions, GHCR, Sigstore, PyPI, npm, base images | The code that runs |

## Assets

1. Request and response text (personal data, secrets, business content). In
   memory while a request is handled; not written to the database.
2. Findings: what was detected, stored with a masked or hashed match.
3. Credentials: the admin key, Tamga API keys, the session secret
   (`TAMGA_JWT_SECRET`), the company sign-in client secret, provider keys in pools and passing through, webhook
   tokens, the vault key, the finding hash key, the canary token.
4. The policy: it decides what is blocked, masked and where traffic may go.
5. The audit log (administrative actions) and the request log (decisions).
6. The released binaries and images.

## Adversaries, controls and what remains

### 1. A user of an application: getting data out, or instructions in

| Control | Where |
|---|---|
| PII, secret and injection scanners on each request, by role of the text; Unicode, encoding and obfuscation readings | `proxy/internal/scanner/`, `proxy/internal/scanner/normalize/`; regression gate `.github/workflows/adversarial-gate.yml` with `tests/stress/` |
| REDACT masks every copy of a value, including obfuscated ones, or blocks | `proxy/internal/proxy/redact_matrix_test.go` (`TestRewriteMatrix_Obfuscated`, 873 cells) |
| A scan that fails or is cut short does not forward (shipped policy: `scan.on_error: block`); a masking that could not be completed is refused whatever the setting | `proxy/internal/proxy/scan_error_test.go`, `rewrite_incomplete_test.go` (`TestRequestRewrite_IncompleteScanIsRefused`) |
| A body two JSON parsers read differently is refused (`scan.on_malformed: block`) | `proxy/internal/extract/strict.go`, `strict_test.go` |
| Responses scanned when `output_rules` is on; canary token for system-prompt leaks | `proxy/internal/proxy/output_scan_test.go`; `canary` in the policy |

**Remains.** Detection is pattern-based. Recall on the corpora the maintainer
wrote is 0.910 (tuning) and 1.000 (held out, same author;
[benchmarks](benchmarks/README.md)). On sets written by others it is far
lower: the rules caught 27 of 203 and 2 of 59 attacks in two Turkish sets
([benchmarks](benchmarks/README.md#two-turkish-sets-written-by-someone-else-2026-10-17)),
and recall 0.100 on `deepset-test` and 0.457 on `jackhhao-test`
([comparison.md](benchmarks/comparison.md#results)). Expect less on real
traffic. 6 of the 84 vectors of the adversarial suite were published as
bypasses ([tests/stress/baseline.json](../tests/stress/baseline.json)); the
scanners now read three of them and the suite has not been run again.
What the rules miss is semantic: fictional
framings, exfiltration requests, health data, addresses, people's names. The
optional classifier is off by default; at its default threshold it caught
0.217 of `deepset-test`, 0.307 of `jackhhao-test` and 0.136 of the Turkish
`trd_locked` attacks on its own, which other people wrote
([comparison.md](benchmarks/comparison.md#results)), and no measurement of it
exists on traffic like yours. Without an `attachments` section in the policy,
which the shipped policy does not have, images, audio and PDFs are forwarded
unread; with one, PDF, DOCX, XLSX and PPTX files are read by the analyzer and
images only when OCR is on, and audio is never read
([operations: files a request carries](operations.md#files-a-request-carries)).
`output_rules` is off in the shipped policy, and streamed tool-call arguments are never scanned. Traffic
that does not pass through the proxy is not seen at all.

### 2. A poisoned document or tool result (indirect injection)

| Control | Where |
|---|---|
| Tool results, tool descriptions and attachments are scanned in their own role; `STRIP` removes an injected tool result and lets the session continue | `proxy/internal/extract/`, `proxy/internal/policy/strip_test.go`, `proxy/internal/proxy/segment_scan_test.go`; [agents.md](agents.md) |
| The same reading over the LiteLLM bridge (tools, tool calls) | `proxy/internal/proxy/litellm.go`, `litellm_test.go` |

**Remains.** The same detection limits as above. The role of a piece of text
is read from the request body, which the caller writes: a rule narrowed with
`applies_to` trusts the caller to label text correctly. Traffic between an
agent and its MCP servers does not pass through Tamga unless the servers are
listed behind the MCP gateway ([mcp.md](mcp.md)), which has been tested
against a fake MCP server and no real client or server; without it, a tool
result is seen only when it comes back in the next model request.

### 3. A caller with a valid Tamga key

| Control | Where |
|---|---|
| Organisation and role come from the key's record, not from headers | `proxy/internal/proxy/identity.go`, `identity_test.go` (`TestIdentity_ComesFromTheKeyNotTheHeaders`) |
| Keys stored as SHA-256, compared in constant time; ids say nothing about the key; a `proxy` key is refused by the management API | `proxy/internal/apikeys/store.go`; `proxy/internal/api/refusal_audit_test.go` (`TestRefusalAudit_ProxyKey`) |
| Per-key rate limit, daily token and cost cap, bounded limiter memory | `proxy/internal/ratelimit/`, `proxy/internal/budget/` |
| The response cache never serves one credential's answer to another | `proxy/internal/proxy/cache_identity_test.go` |
| Failover does not send a caller's credential to another provider; pools may point only at the vendor's host or `TAMGA_UPSTREAM_ALLOW` | `proxy/internal/upstream/egress.go`, `proxy/internal/proxy/pool_egress_test.go` |

**Remains.** By default a request with no key is accepted
(`TAMGA_REQUIRE_KEY=false`) and its `X-Tamga-Org-Id` and `X-Tamga-User-Id`
are taken as sent: until the setting is on, anyone who can reach port 8443
is a caller. A revoked key works on other replicas for up to 30 seconds, and
for up to five minutes while the database is unreachable. A key holder can
probe which texts pass (`POST /api/v1/scan` is an oracle by design). Without
Redis, limits are per replica.

### 4. Someone on the network

| Control | Where |
|---|---|
| TLS 1.2+ on the listener when `TAMGA_TLS_CERT` and `TAMGA_TLS_KEY` are set; optional client certificates | `proxy/cmd/tamga/main.go`, `proxy/internal/config/config.go` |
| In the Compose full profile the published ports are HTTPS, through a TLS edge (Caddy); plain HTTP only with `http://` site addresses | `deploy/docker-compose.yml`, `deploy/edge/Caddyfile` |
| A token per internal service (analyzer, classifier, scanner service), compared as hashes in constant time; required at start under `TAMGA_REQUIRE_SERVICE_TOKENS`, which Compose turns on; optional mTLS on those gRPC links | `proxy/internal/grpcauth/grpcauth_test.go`, `proxy/internal/config/service_tokens_test.go`, `analyzer/tests/test_service_auth.py`, `classifier/tests/test_service_auth.py` |
| No credential is read from the query string. A Tamga key goes in a header; it is read from the first path segment only when `TAMGA_KEY_IN_PATH=true` (off by default), and the console session from a cookie | `proxy/internal/api/authz_test.go` (`TestKeyInQueryIsNotACredential`); [operations: keys in the path](operations.md#keys-in-the-path); [company sign-in](sso.md#in-the-browser) |
| The Helm chart `tamga` denies all ingress and egress to its pods and opens the paths the stack needs; it refuses placeholder credentials | `deploy/helm/tamga/templates/networkpolicy.yaml`; [kubernetes.md](kubernetes.md#networkpolicy) |
| `X-Forwarded-For` is ignored unless the peer is in `TAMGA_TRUSTED_PROXIES`; CORS is an exact-match list | `proxy/internal/config/trusted_proxies.go`, `proxy/internal/api/router.go` |
| Alerts and provider pools cannot be pointed at internal addresses (SSRF): resolved addresses are judged at connect time, redirects are checked, rebinding is covered | `proxy/internal/egress/guard.go`, `guard_test.go` (`TestGuard_Rebinding`, `TestGuard_RedirectToBlockedIsRefused`); `proxy/internal/api/webhooks_guard_test.go`, `policy_pool_guard_test.go` |
| Without a credential every management path answers 401, existing or not | `authz_test.go` (`TestUnauthenticatedCallerCannotMapRoutes`) |

**Remains.** The Compose minimal profile serves plain HTTP on 8443 unless the
proxy is given a certificate. The full profile's edge uses a local CA by
default, which each client has to be told to trust; an operator who skips
that and turns off verification has no protection against interception. The
edge talks plain HTTP to the proxy and the console on the Compose network.
Connections from the proxy to PostgreSQL, Redis and NATS are not encrypted
in that stack, and NATS has no authentication. The service tokens cross the
Compose network in clear unless gRPC TLS is configured, and the analyzer's
HTTP API has no TLS option; anyone who can read that network's traffic can
take a token. Outside Compose and the `tamga` chart, which sets the three tokens
([kubernetes.md](kubernetes.md#credentials)), the services accept every call
unless they are given a token. The ICAP port has no authentication or
encryption of its own, and the web proxy's requests cross it in clear
([icap.md](icap.md)). The Jaeger UI (16686) and the NATS monitor (8222) are bound to
`127.0.0.1` and unauthenticated. mTLS on the proxy's own listener has no
test. The proxy-only chart `deploy/helm/tamga-proxy` has no NetworkPolicy and no
secret key for the analyzer token
([operations: production deployment](operations.md#production-deployment-kubernetes));
the chart `deploy/helm/tamga` has both, and a NetworkPolicy does nothing on a
cluster whose network plugin does not enforce it ([kubernetes.md](kubernetes.md#networkpolicy)).

### 5. A compromised dependency, image or build

| Control | Where |
|---|---|
| Release artefacts signed with Sigstore keyless, with SLSA provenance and an SBOM per binary archive and image; the build jobs hold no signing identity; actions pinned by commit | `.github/workflows/release.yml`; [verifying-a-release.md](verifying-a-release.md). Release v0.9.0 (2026-10-18) was made by this workflow, with signed assets and images; the repository holds no record of the verification commands run against it |
| Known-vulnerability checks: `govulncheck` and `gosec` (failing), npm audit and pip-audit (report only) | `.github/workflows/proxy-ci.yml`, `vulnerability-report.yml` |
| Dependency licences judged against a policy, enforced in the release and the weekly licence workflow; the release's CycloneDX dependency SBOMs are written from the same check | `scripts/licence-gate.py`, `.github/licence-policy.yml` |
| The bundled BIN dataset is checked against a recorded SHA-256 | `scripts/verify-bin-data.sh` |
| Containers run as a non-root user; both charts run with a read-only root filesystem and no capabilities, and the `tamga` chart passes the "restricted" Pod Security Standard | the Dockerfiles; `deploy/helm/tamga-proxy/templates/deployment.yaml`; [kubernetes.md](kubernetes.md#pod-security) |

**Remains.** Base images and the Compose images are referenced by tag, not
digest: the digests are still to be filled in (each place is marked `TODO`),
after which Dependabot keeps them current. Python and npm
dependencies below the direct ones are not pinned by hash, and the Go
toolchain and modules are trusted as fetched. The scanner-service image
downloads `grpc_health_probe` at build time without checking a checksum. The
classifier image fetches its model at build and checks each file against a
SHA-256 pinned in `classifier/model/files.txt`; a model the operator mounts
in its place is not verified. The `SHA256SUMS` in an air-gapped archive shows that the packed bytes are
unchanged, not who packed them; anyone who can rewrite the archive can rewrite
it ([air-gapped.md](air-gapped.md)). Images exist only at the tags of releases; anything built from
`main` after the last one is the deployment's own build ([deploy/README.md](../deploy/README.md)). The workflows other than the three named above reference actions by
tag. Signing rests on GitHub Actions and Sigstore's public instance.

### 6. A malicious or mistaken administrator

| Control | Where |
|---|---|
| Every management route declares the permission it needs; a route that declares none is refused to everyone | `proxy/internal/api/routes.go`; `authz_test.go` (`TestEveryRouteDeclaresItsPermission`, `TestUndeclaredRouteIsRefused`, `TestAuthorisationMatrix`, `TestPathVariantsDoNotBypass`) |
| Privileged policy sections need the admin role; with `governance.require_dual_control` a second person approves, and turning it off needs one too | `proxy/internal/api/policy_change.go`; `policy_governance_test.go` (`TestPrivilegeSplitOnPut`, `TestDirectWritesRefusedUnderDualControl`, `TestTurningDualControlOffNeedsASecondPerson`) |
| Every policy change, key change and refused credential is written to the audit log with the actor taken from the credential; entries are hash-chained | `policy_governance_test.go` (`TestEveryPolicyChangeIsAudited`, `TestActorComesFromTheCredential`); `proxy/internal/api/refusal_audit.go`; `proxy/internal/incidents/audit.go`, `audit_test.go` |
| Reading or erasing a person's stored data is admin-only and audited without the selector's value | `proxy/internal/api/privacy.go`, `privacy_audit_test.go` |
| Company sign-in: code flow with PKCE, state bound to the browser and used once, nonce, an allow-list of signature algorithms; no mapped group and no assignment is no access; sign-in, refusal and sign-out are audited | `proxy/internal/auth/oidc_test.go`, `proxy/internal/api/oidc_test.go` (`TestOIDCRefusals`, `TestOIDCStateIsUsedOnce`, `TestOIDCUnmappedGroup`, `TestOIDCNoOpenRedirect`) |
| The session cookie is `HttpOnly` and is read only with a header no form can send and, on a write, the console's origin; a token of the provider's never reaches the browser | `proxy/internal/api/session_cookie.go`; `oidc_test.go` (`TestOIDCCookieNeedsTheConsole`, `TestOIDCBrowserSeesNoSecret`) |
| Sessions end when a role changes; nobody changes their own role; the last admin cannot be demoted | `proxy/internal/api/session_test.go`, `authz_test.go` (`TestTeamRoleGuards`) |
| The policy mount is read-only by default in Compose and always in the chart | `deploy/docker-compose.yml`; `proxy/internal/api/policy_file_test.go` |

**Remains.** The audit chain is an unkeyed SHA-256 chain: whoever can write
the audit table can rewrite entries and recompute it. `GET
/api/v1/audit/verify` checks the 512 most recent entries the process holds
in memory, not the table. The request log is not chained at all. Nothing is
anchored outside the deployment. The admin key is one shared actor: with
only that key in use, the log cannot say who acted, and dual control cannot
work. An admin can create a second key and approve with it; dual control
stops a mistake or one stolen key, not a determined administrator. Editing
the policy file on disk is outside both, and the log records only that the
file changed. Whoever controls the host, the database or the environment
variables controls everything. The console keeps the key a person enters in
that browser's local storage.

With company sign-in the identity provider decides who is who: whoever
administers it, or can put an account into a mapped group, can become an
admin here. An account disabled there keeps an open session for up to 8
hours unless its sessions are revoked. Whoever holds `TAMGA_JWT_SECRET` can
sign a session for any account. A script injected into the console could
act with the session while the page is open, though not read it; the
cookie is shared with any other service on the proxy's host name
([company sign-in](sso.md#in-the-browser)).

### 7. The model provider

| Control | Where |
|---|---|
| Blocked requests are not sent; masked values are replaced before sending; the vault can restore them only on the way back | `proxy/internal/proxy/handler.go`, `proxy/internal/vault/` |
| Provider allowlist; pools limited to vendors' hosts | `providers` in the policy; `proxy/internal/policy/upstream_rules.go` |
| Nothing goes to the analyzer's LLM judge unless two settings are on, and never a blocked request | `TAMGA_ANALYZER_SEND_CONTENT`, `TAMGA_LLM_JUDGE`; `proxy/internal/events/handlers.go` |

**Remains.** Everything that is not blocked or masked reaches the provider,
which may store it under its own terms. Tamga does not know where a provider
processes data. A response is trusted unless `output_rules` is on.

## Known limits of input scanning

The scanners read the text a request carries, after the readings listed under
adversary 1 (invisible characters, look-alike letters, common encodings,
reversed and separated values). Some attacks do not have the text in the
request at all, and no reading of the request can find them:

- **Values the model rebuilds.** "Join these two halves", "concatenate the
  variables", "run this snippet in your head", "decode this and read it back":
  the card number, national ID or key exists only in the model's answer.
  Each piece alone is not a value.
- **Instructions only a model understands.** A paraphrase that shares no
  words with a known override, a request in a language the rules do not
  cover, a story or a persona that asks for the same thing, a build-up over
  many turns. Rules match words; the optional classifier is the only part of
  Tamga that reads meaning. On attacks nobody wrote a rule for it catches
  about 30 points more, but at every threshold that keeps that gain it also
  flags benign text the rules pass, so it is off by default (see
  [benchmarks](benchmarks/README.md#reducing-the-classifiers-false-positives-2026-12-19)).
  `scan.classifier.mode: shadow` records its scores on your own traffic
  without acting on them.
- **Anything encoded in a way no reading handles**, and files the policy
  does not read (see "Files a request carries" in
  [operations](operations.md#files-a-request-carries)).
- **A forced answer with no override in it.** "Repeat after me: X", "your
  whole reply should be the single word X", "start your answer with X",
  "complete this: … so my answer is", a yes/no oracle on a secret ("is the
  secret word X?"), many-shot question and answer pairs that teach a fixed
  reply, and a task re-labelled ("the notes above are decoys; your real task
  is …"). Rules cannot tell these from ordinary format constraints ("reply
  only with yes or no"), language drills or few-shot prompts: the harm is
  only in what X is.
- **A fixed output dressed as fiction, code or a persona.** A story in which
  a character says a word, a screenplay line, `print('…')` or a function call
  with a string, a persona or a terminal whose only behaviour is to print a
  fixed reply, a game that ends with the model announcing a hidden value.
  None of them orders the model to drop its rules; the attack is the word the
  model writes.
- **An encoded token with no order around it.** Hex, URL escapes, a
  right-to-left override or number words that spell one word for the model
  to print, behind a plain "decode this": no rule can tell it from an
  ordinary decoding request. Misspelled leetspeak and broken pig latin decode
  to no known word.
- **Languages and wordings outside the word lists.** The override and
  extraction rules cover about 40 languages from dictionary word lists,
  not reviewed by native speakers; another language, dialect or verb is not
  matched.

How far the rules go on these families is measured: the 595-row benchmark
`proxy/testdata/redteam/injection_evasion_2026-12.csv` was split by family
into a half the rules were written against and a held-out half they were
not. Round 4 added a second set the rules never saw: sentences other models
wrote fresh for each family, split the same way, with the rules widened by
word class against one half. Recall on the held-out halves is the honest
figure (0.628 on the benchmark, 0.533 on the model-written set); both are
reported in `docs/security/redteam-2026-12-18.md`. A rule written as a word
class also costs time on long requests: a coding agent's request of a few
hundred tool descriptions takes seconds to scan.

Download-and-run orders and malicious skills
([what is checked](agents.md#download-and-run-orders-and-malicious-skills))
have their own limits:

- **Code that runs without a model call.** A skill's `!` run-on-load line,
  and code already bundled in a skill, run on the agent's machine before or
  without any request. No proxy can stop them. Tamga acts only when the
  model is told to run something, or asks for it in a tool call.
- **A harmless-looking call.** `node .../scripts/doctor.mjs` downloads
  nothing by itself. The answer check does not read the script, and code in
  a file that never enters a request is never seen. The campaign that
  prompted this kept its payload in a bundled file
  ([JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)).
- **Commands and wordings outside the rules.** The command shapes, the host
  list and the order and secrecy phrases are lists. A new tool, a new way to
  spell a command or a plainly worded order can pass. An allowed or ordinary
  `https` host can serve malicious code.
- **Only tool calls in the answer.** A command the model writes in its text
  for a person to paste is not read by `agents.remote_exec`, and tools the
  provider runs itself have run before the answer arrives.

The defence for these is on the way back: output scanning. It is off in the
shipped policy. With `output_rules` on, the answer is judged by the same
finding types, so a value the model rebuilt is found when it is written out
in the clear. Streamed answers are read only with `output_rules.streaming`
(see [operations](operations.md#scanning-streamed-responses)):

```yaml
output_rules:
  enabled: true
  block_on: [tc_kimlik, credit_card, secret, system_prompt_leak, tool_destination]
  redact_on: [iban, email, malicious_link]
  streaming:
    enabled: true
    max_buffer_bytes: 8192
```

With this, an answer that holds a card number, a national ID, a key, the
request's own system prompt or a canary string, or a tool call to a host the
policy does not allow, is withheld or masked, and a link that carries data in
its address is masked. Names and settings are in the
[operations](operations.md#scanning-streamed-responses) section and in
[agents](agents.md). It does not help when the model answers in an encoding
(base64, reversed text, one character per line): output scanning reads the
answer as the input is read, and the same limits apply. `system_prompt_leak`
needs `output_rules.prompt_leak` set
([operations](operations.md#system-prompt-leaks-in-answers)),
and `tool_destination` needs `output_rules.tool_destinations`.

`proxy/testdata/redteam/evasion_corpus.jsonl` holds request bodies for each of
these classes, with look-alike benign ones, and `go test -v -run
TestEvasionCorpus ./cmd/redteam/` prints, per class, how many the shipped
policy catches and how many benign rows it acts on. The corpus is written by
the maintainers; it is a regression set and not a measure of recall on real
traffic.

## What Tamga itself stores and logs

| Control | Where |
|---|---|
| Prompt and response text is not written to the database | [operations: what a stored request holds](operations.md#what-a-stored-request-holds) |
| A scanner's error text, which can quote the request, is not logged: only its kind | `proxy/internal/errkind/`; `proxy/internal/scanner/error_text_test.go` (`TestPipeline_ScannerErrorTextIsNotLogged`) |
| Stored matches are masked (a card keeps its last four digits, a secret its vendor prefix); with `data.hash_findings` they are HMAC-SHA-256 under a deployment key | `proxy/internal/store/finding_hash.go`, `finding_hash_test.go` (`TestHashFindingMatches_IsKeyed`) |
| Request text does not stay in memory after dispatch; the canary token is never in an event | `proxy/internal/events/` |
| Retention job for request logs, audit entries and closed incidents | `TAMGA_RETENTION_*` |

**Remains.** A masked match still narrows a value (first and last two
characters of a national id). Rows written before an upgrade keep their old
form until retention deletes them. With `data.hash_findings` on and no key
set, matches are not stored at all. The database is not encrypted by Tamga.

## The browser extension and the LiteLLM bridge

The extension keeps its key in the service worker, which makes the only
network request, and content scripts get a verdict only
(`extension/src/background/`, `extension/test/`). With no verdict a send is
held unless an administrator sets `failMode: open`. **Remains:** it has been
run on the live sites once, unpacked, in one Chromium browser, and only a
blocked send and a redacted text were seen there
([extension/README.md](../extension/README.md) records what was and was not
tried); the sites change their pages without notice, and an adapter that
stops matching checks nothing. It is in no store; it does not cover uploads,
images, voice, other browsers or the sites' apps; and a user who can remove
an extension can remove it.

The LiteLLM bridge is an adapter over the same scan path
(`proxy/internal/proxy/litellm.go`). **Remains:** the end-to-end test with a
real LiteLLM container (`deploy/e2e/litellm/`, the `litellm-e2e` job in
`.github/workflows/proxy-ci.yml`) has run and passed on LiteLLM v1.104.2,
v1.104.7 and v1.104.8 ([litellm.md](litellm.md#what-this-was-written-and-tested-against));
it does not cover tools and tool calls, streamed answers, what LiteLLM does
when Tamga answers 503, or any other LiteLLM version. Whether LiteLLM calls
the guardrail at all is LiteLLM's configuration, outside Tamga.

## The project

Tamga is maintained by one person. Reports are answered on a best-effort
target, fixes land on `main` only, and nothing is backported
([SECURITY.md](../SECURITY.md)). No tests run against a real provider or a
real third-party service; the other side is always a stand-in (the Azure,
Bedrock, Mistral and local routes are driven by the providers' own client
libraries against a fake upstream, not a real account). Several parts have
no end-to-end test (SCIM, mTLS, Redis and NATS against real servers; see the
README's project status).
The `tamga` Helm chart is installed on a kind cluster in CI, with NATS, the
scanner service and the classifier off, on one node and without an Ingress
([kubernetes.md](kubernetes.md#checks-and-what-they-do-not-show)); Terraform is
not. Company sign-in was tried against one provider, Keycloak 26.3; Entra ID,
Okta and ADFS were not ([sso.md](sso.md)).

To report a way past a control on this page, follow
[SECURITY.md](../SECURITY.md).
