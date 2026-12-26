# Evaluation checklist

The steps an IT team can follow before deciding whether to run Tamga. Each
step says what to do and where the repository documents it. It does not say
what to decide: that depends on your traffic, your law and your people.

## 1. Map the traffic

Find out which AI traffic exists and which of it can pass through Tamga.

- List the applications, scripts, agents, editors and browsers that call a
  model, with the provider and the way each authenticates.
- For each, mark whether it can be pointed at a base URL
  ([agents](agents.md), [editors](ide.md)), only reaches a browser chat site
  ([browser extension](browser-extension.md)), talks to MCP servers
  ([MCP gateway](mcp.md)), or goes through a company web proxy
  ([ICAP](icap.md)).
- Decide how the rest will be stopped from going around Tamga
  ([Closing the bypass](closing-the-bypass.md)), and what you accept will
  escape.

## 2. Test detection on your own data

The published numbers come mostly from sets the maintainer wrote, and on sets
other people wrote the rules caught few injection attacks
([README, What it catches](../README.md#what-it-catches),
[benchmarks](benchmarks/README.md)). Measure on your own.

- Build a set of **synthetic** texts in the languages your staff write:
  made-up identifiers, made-up secrets in the formats you use, and benign
  texts that look like them. Do not use real personal data or real keys.
- Run it through `POST /api/v1/scan`, which returns the verdict without
  sending anything
  ([Checking a text without sending it](operations.md#checking-a-text-without-sending-it)),
  or the console's Playground.
- Count what was missed and what was flagged by mistake, by language. Check
  the languages and file types you rely on
  ([Languages a request may be written in](operations.md#languages-a-request-may-be-written-in),
  [Files a request carries](operations.md#files-a-request-carries)).
- If you consider the optional classifier, measure it the same way
  ([Inline classifier](operations.md#inline-classifier)).

## 3. Decide which untested parts you would rely on

[README, Project status](../README.md#project-status) lists what is tested
end to end against a stand-in and what is only in the repository. Write down
each item you would use and decide, for each, whether you test it yourself
first: the provider routes you use, alert delivery to your SIEM or chat
tool, streamed output scanning, mTLS, SCIM, SDKs. Two notes the README does
not carry:

- The Helm chart `tamga` is installed on a kind cluster in CI; the
  limits of that run are in
  [Kubernetes](kubernetes.md#checks-and-what-they-do-not-show).
- Company sign-in was tried against Keycloak only ([sso.md](sso.md)).

No test calls a real model provider.

## 4. Licence and maintenance

- Read [AGPL-3.0 for a company](agpl-for-companies.md) and ask your lawyer
  the questions at its end.
- Read the [support policy](support-policy.md): one maintainer, pre-1.0,
  fixes on the latest version only, no support contract. Decide who in your
  team follows releases, and what you do if upstream stops.
- Read [SECURITY.md](../SECURITY.md) and the
  [threat model](threat-model.md), including what is not covered.

## 5. Protect the proxy, and decide log retention

- Work through [Hardening](hardening.md): keys, sign-in, TLS, tokens,
  database, policy mount, network.
- Decide the retention of request logs and the audit log
  ([What survives a restart](operations.md#what-survives-a-restart),
  `TAMGA_RETENTION_*` in [Configuration](operations.md#configuration)),
  whether findings are stored masked or hashed
  ([Hashed findings](operations.md#hashed-findings)), and who may look up or
  erase a person's records
  ([Looking a person up](operations.md#looking-a-person-up)).
- Read the compliance mappings your law needs
  ([compliance](compliance/README.md)). They are not legal advice.

## 6. Who reads the refusals

Before the pilot, name:

- who reads blocked requests and alerts, in which tool, and how soon;
- who may approve an exception, and how it is recorded
  ([Who may change the policy](operations.md#who-may-change-the-policy),
  [Two people for a change](operations.md#two-people-for-a-change));
- what the person whose request was blocked sees and who they ask;
- what happens when the scan fails: the shipped policy blocks
  (`scan.on_error: block`), which stops work when a scanner fails
  ([SECURITY.md](../SECURITY.md#trust-assumptions)).

## 7. Run a pilot

Start in observation, then tighten.

1. Install on one host ([README quick start](../README.md#quick-start),
   [Operations](operations.md#docker-compose-profiles)) with
   `TAMGA_MOCK_UPSTREAM=true` if no provider key is to be used yet.
2. Start from the template closest to you
   ([policy templates](policy-templates.md): `gdpr-baseline`, `kvkk-baseline`,
   `bddk-bank`, `public-sector`, `software-team`, or `strict-classifier` for
   the inline classifier on top of the shipped rules) and change what the page says to
   change.
3. For monitor mode, use a policy whose rules are `WARN` or `LOG`: both
   forward the request unchanged and record what was found. A complete
   example, with `scan.default_action: LOG`, is step 2 in
   [Migrating from LLM Guard](migrating-from-llm-guard.md). Responses have no
   observe mode.
4. Point one team's application at Tamga and compare the findings with what
   you expected from step 2.
5. Move one rule at a time to `REDACT` or `BLOCK`, and set
   `scan.on_error: block` before the proxy is trusted to stop anything.
   Check a change first with `POST /api/v1/policies/validate` and
   `POST /api/v1/policies/simulate`.
6. Set `TAMGA_REQUIRE_KEY=true` once every application has a key.

Write down, before you start, what result ends the pilot with a yes and what
ends it with a no.
