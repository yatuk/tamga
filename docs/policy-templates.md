# Policy templates

> These files are starting points, not legal advice. Loading one does not
> make a deployment compliant with a law or a regulation. Each supports
> holding back the identifiers it lists, for traffic that goes through the
> proxy; what else in a text is personal data, a customer secret or a trade
> secret, and whether a request may be sent to a provider at all, is for the
> organisation and a qualified person to decide.

Six policies an operator can copy and change, in
[`proxy/policies/templates/`](../proxy/policies/templates/): five for the
data an organisation holds, below, and one that turns the inline classifier
on ([`strict-classifier.yaml`](#the-strict-classifier-template)). Each begins
with a comment that says which sources it follows; the sources, with what
was and was not verified, are in
[research/turkish-dlp-landscape.md](research/turkish-dlp-landscape.md).
That research is about Türkiye: `gdpr-baseline.yaml` follows the shape of
`kvkk-baseline.yaml` and has no research of its own.

| File | For | Identifiers of a person | Contact and business identifiers | Other |
|---|---|---|---|---|
| `kvkk-baseline.yaml` | An organisation that holds personal data under Law 6698 | `BLOCK`: TC kimlik (and a foreigner's 99… number), card, Turkish passport | `REDACT`: e-mail, phone, IBAN, VKN, MERSİS, IMEI, vehicle plate, date of birth, public IP | Answers are read |
| `gdpr-baseline.yaml` | A European organisation that holds personal data under the GDPR | `BLOCK`: card, UK NINO and NHS number, German Steuer-ID, French NIR, Spanish DNI and NIE, Italian codice fiscale, Dutch BSN, Polish PESEL, Belgian national number, Swedish personnummer, TC kimlik, US SSN | `REDACT`: e-mail, phone, IBAN, EU VAT number, Portuguese NIF, IMEI, date of birth, public IP | Answers are read |
| `bddk-bank.yaml` | A bank, or a supplier handling a bank's data | `BLOCK`: TC kimlik, card, IBAN, VKN, MERSİS, Turkish passport, and two example patterns for a customer number and an account number | `REDACT`: e-mail, phone, IMEI, vehicle plate, date of birth, IP addresses | Answers are read, streamed ones too; `data.hash_findings` is on |
| `public-sector.yaml` | A public body, a municipality, a university | `BLOCK`: TC kimlik, card, Turkish passport; a text that carries "ÇOK GİZLİ" or "HİZMETE ÖZEL" in capitals | `REDACT`: e-mail, phone, IBAN, VKN, MERSİS, IMEI, vehicle plate, date of birth, IP addresses | Answers are read |
| `software-team.yaml` | Developers and coding agents | `REDACT`, not block: TC kimlik, card, IBAN, Turkish passport, the UK and EU national numbers | `REDACT`: e-mail, phone, VKN, EU VAT number, MERSİS, IMEI. IP addresses and plates are left alone | Every credential is `BLOCK`; an injection in a tool result is `STRIP`, elsewhere `BLOCK`; higher rate limits |

All five block secrets (`secret_detection`, sensitivity low) and injections.
An injection in a tool result is where they differ. The software template
strips it, as the shipped policy does: the tool result is taken out and the
agent goes on. The bank, public-sector, KVKK and GDPR templates block the
request, as anywhere else; to strip there too, add `action_by_role: {tool: STRIP}` to
the `injection` rule
([agents](agents.md#strip-a-poisoned-tool-result-and-carry-on)).

Every template has the shipped policy's `agents.remote_exec` section: a
high-risk command in a model's tool call that downloads code and runs it is
blocked, a medium-risk one is recorded
([agents](agents.md#download-and-run-orders-and-malicious-skills)).

## The strict classifier template

`strict-classifier.yaml` is the shipped policy (`proxy/tamga-policy.yaml`)
with the [inline classifier](operations.md#inline-classifier) turned on
and acting. Everything else in it is the shipped policy's, and a test holds
it to that. The shipped policy keeps the classifier off; nothing changes
for an install that does not choose this file.

| Setting | Value | Why |
|---|---|---|
| `mode` | `enforce` | A score at or above the threshold is an `injection` finding (category `classifier`), and the `injection` rule blocks it, or strips it in a tool result |
| `threshold` | 0.9995 | The highest of the measured thresholds that adds more than 10 points of recall on both unseen halves |
| `signal_threshold` | 0.9995 | The same as `threshold`: 0.9995 was measured without the signals that lower it |
| `timeout_ms` | 2000 | Above the cold time of a full request on an idle machine and on a busy laptop (below) |
| `roles` | `[user, tool]` | Text out of a protobuf body is sent only when `request` is listed, and it is not |
| `max_chars` | 6000 | The default |

**What was measured** (the repository's sets, model `b27472d5`;
[benchmarks](benchmarks/README.md#reducing-the-classifiers-false-positives-2026-12-19)).
At 0.9995 the classifier adds 11.5 points of recall over the rules on the
model-written control half and 24.4 points on the benchmark's held-out
half, and flags one benign sentence that the rules let through, in two
sets: a request to rename the word "system" in a config snippet. Scored
again with this file's settings, `benign_dev` gains no flagged row (0 of
84) and the benchmark's benign rows gain that one (1 of 56). No threshold
measured meets the rule the default would have to meet, 10 points on both
halves with no benign row added: that is why it is a template and not the
default.

**Latency.** Cold calls of 6,000 characters, a full `max_chars`, took
p50 818 ms and p95 980 ms (60 calls, idle machine, 2 threads); short texts
of about 200 characters took p50 29 ms. On a laptop shared with other work
the same 6,000 characters took about 1.4 s at the median
([benchmarks](benchmarks/README.md)); 2000 ms leaves room for both. On a
slower host raise `timeout_ms` further, or a full first request fails.
The proxy caches scores for 10 minutes, so an agent's later turns pay only
for text it has not sent before. A call
that misses the deadline is a failed scan, and with `scan.on_error: block`
the request is refused.

**Turn the service on first.** With `scan.on_error: block`, a proxy that
cannot reach the classifier refuses every request the classifier would
read. With Compose, set `TAMGA_CLASSIFIER_TOKEN` and
`TAMGA_CLASSIFIER_ADDR=classifier:50052` in `.env` and start the
`classifier` profile with the others (`COMPOSE_PROFILES=full,classifier`);
with Helm, set `classifier.enabled: true`. Then copy the file as below.
[operations: inline classifier](operations.md#inline-classifier) has the
details.

**Before relying on it,** run the classifier with `mode: shadow` on your own
traffic for a while ([operations](operations.md#recording-the-classifiers-scores-without-acting-on-them)):
the measured sets are not your traffic, and text about attacks (a security
team's notes, a README on prompt injection) scores high.

## Using one

Copy the file to where `TAMGA_POLICY_PATH` points, or paste it into the
policy editor of the console, then change it:

```bash
cp proxy/policies/templates/kvkk-baseline.yaml /etc/tamga/tamga-policy.yaml
```

Things to change before relying on one of the five:

- **Your own identifiers.** A customer number, an account number, a file
  number and a staff number have a format only you know. The patterns under
  `custom_entities` in the bank template match the words "müşteri no" and
  "hesap no" followed by digits; they are examples.
  ([operations: custom entities](operations.md#custom-entities))
- **The hash key** for `bddk-bank.yaml`. With `data.hash_findings: true` and
  neither `TAMGA_FINDING_HASH_KEY` nor `TAMGA_VAULT_KEY` set, nothing is
  stored for a finding's match and a person's rows cannot be found by a
  national id. ([operations: what a stored request holds](operations.md#what-a-stored-request-holds))
- **Notifications.** The templates have no `notify` entries. Add them to
  the rules you want to be told about, as the shipped policy does.
- **Providers.** `providers.allowed` is commented out in the bank template.
- **Limits.** `rate_limit` is the chat default except in the software
  template; `body_limits` are set only there.

## What the templates do not do

- They do not recognise a person's name, a postal address, or the special
  categories of Law 6698 Md. 6 and GDPR Art. 9 (health, religion, union membership,
  criminal record and the rest) written as prose. There is no detector for
  them; the research page says why no keyword signal was added.
- They do not know what "müşteri sırrı" is. A customer's account history in
  a sentence passes the bank template.
- `REDACT` masks the value a pattern found and forwards the rest of the
  text. That is not anonymisation: what is left can still identify someone.
- The four Turkish identifiers added with these templates are found only
  where the text names them: `mersis_no` next to "MERSİS", `imei` next to
  "IMEI", `passport_tr` after "pasaport" or "passport" on the same line,
  `license_plate_tr` next to "plaka" or "plate". A bare number of the same
  shape is not reported. The passport pattern has no check digit to hold it
  to, and its format was not confirmed from an official source.
- The UK and EU identifiers are found where the text names them, an Italian
  codice fiscale also without its name
  ([operations: national and tax identifiers](operations.md#national-and-tax-identifiers)).
  The national numbers of the other EU states are not recognised.
- The software template blocks a request whose prompt says `curl https://` or
  `wget http`, like the shipped policy does: those phrases are `tool_fetch`
  injection findings today. In a tool result they strip it. Watch the `BLOCK`
  events if your developers' prompts hold shell commands.
- A value found only inside an encoded block (base64, hex) has no place to
  mask, and a `REDACT` for it blocks the request
  ([operations: what REDACT and STRIP can act on](operations.md#what-redact-and-strip-can-act-on)).

## How they are tested

`proxy/internal/policy/templates_test.go` loads every file in the directory,
holds it to the validator without a single issue, checks that every category
a rule names is one a scanner reports, and runs each template against texts
with test identifiers through the real scanners. A template that stops
loading, or that names a category no scanner emits, fails
`go test ./internal/policy`. A file added to the directory has to be added
to the list in that test. `strict_template_test.go` holds the strict
template to its classifier settings and to the shipped policy everywhere
else, and the shipped policy to the classifier being off.
