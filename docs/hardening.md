# Hardening Tamga itself

Every request that goes through Tamga passes the proxy in plain text, after
TLS from the application ends and before TLS to the provider begins. The
proxy is therefore one of the most sensitive hosts in a deployment. This page
lists what to set, with the settings in
[operations.md](operations.md#configuration) and where each is explained.
It does not replace the [threat model](threat-model.md), which says what each
control does and does not stop.

## Admin key

`TAMGA_ADMIN_KEY` is the key of an admin and one actor: with only that key in
use, the audit log cannot say who did something and
[two-person approval](operations.md#two-people-for-a-change) cannot work.

- Generate it with `openssl rand -hex 32`, keep it in the platform's secret
  store, and use it for the first sign-in, to create personal keys and for
  emergencies. Not for daily work.
- Rotate it by changing the variable and restarting the proxy. The old value
  stops working at once.
- Never set `TAMGA_DEV_MODE=true` outside a development machine: every caller
  of the management API is then an admin with no key.
- `NEXT_PUBLIC_ADMIN_KEY` is for `next dev` only; the production console
  refuses to build with it, because the value would be in the JavaScript.
- A key typed under Settings is kept in that browser. Use a browser profile
  you control, and clear it on a shared machine.

## Keys with the least scope

[Keys for applications](operations.md#keys-for-applications) lists the four
scopes. Give each application its own key of scope `proxy`: it opens the
proxy path and `POST /api/v1/scan` and nothing in the management API. Give
people `read`, `write` or `admin` as their job needs, with `expires_in_days`,
and revoke a key that may have leaked (other replicas follow within 30
seconds). Once every application has a key, set `TAMGA_REQUIRE_KEY=true`.
Leave `TAMGA_KEY_IN_PATH` off unless an editor client cannot send a header;
a key in a URL is written to every intermediate log
([Keys in the path](operations.md#keys-in-the-path)).
`TAMGA_TRUST_ROLE_HEADER` stays `false` unless a gateway you control sets
the header itself.

## Company sign-in instead of a shared key

With [company sign-in](sso.md) each person has a session of 8 hours and a
role from their groups, and the audit log names them. Map groups to the
lowest role that does the job, and:

- Leave `TAMGA_SSO_DEFAULT_ROLE` empty. `viewer` with GitHub sign-in admits
  any GitHub account.
- Disabling an account at the provider does not end its open Tamga session.
  Revoke the sessions (`POST /api/v1/team/{id}/sessions/revoke`) and take the
  role away.
- A role an admin assigned outlives group membership. Review the assigned
  roles when people leave.
- Whoever administers the identity provider, or can put an account in a
  mapped group, can become an admin. Treat that group like the admin key.
- Only Keycloak has been tried ([sso.md](sso.md)).

## The console host

- Give the proxy a host name of its own. A cookie is not separated by port,
  so another service on the same name can be sent the session cookie
  ([In the browser](sso.md#in-the-browser)).
- `TAMGA_CORS_ORIGINS` is an exact list of console origins. Empty, it is `*`.
  Set it, and set `TAMGA_OIDC_CONSOLE_URL` when it lists more than one.
- Do not publish the Jaeger UI (16686) or the NATS monitor (8222): they have
  no authentication. `TAMGA_OBSERVABILITY_BIND` is `127.0.0.1` by default.
- `TAMGA_IP_ALLOWLIST` limits proxy requests to your ranges. It does not
  replace a firewall.
- Do not put the proxy on the internet. Applications reach it on the company
  network ([Closing the bypass](closing-the-bypass.md)).

## TLS

- Full Compose profile: the edge serves HTTPS. Give each client the edge's
  CA root rather than turning verification off, or use a certificate of your
  own or a public name ([TLS](operations.md#tls)). Leave `TAMGA_TLS_CERT`
  empty there.
- The minimal profile serves plain HTTP unless you give the proxy a
  certificate ([Proxy only](operations.md#proxy-only)).
- Behind a load balancer, list its addresses in `TAMGA_TRUSTED_PROXIES`, and
  only proxies that append to `X-Forwarded-For`.
- Client certificates (`TAMGA_MTLS_STRICT_VERIFY`) are available and have no
  end-to-end test.
- Between the proxy and its services there is no encryption in Compose
  unless you configure it ([Internal service tokens](operations.md#internal-service-tokens)).

## Service tokens, database and Redis

- Set the three service tokens (`TAMGA_ANALYZER_TOKEN`,
  `TAMGA_SCANNER_SERVICE_TOKEN`, `TAMGA_CLASSIFIER_TOKEN`) and leave
  `TAMGA_REQUIRE_SERVICE_TOKENS=true`. A service without a token accepts
  every call. The classifier receives prompt text.
- Rotate a token by recreating the service and the proxy together.
- `POSTGRES_PASSWORD` and `REDIS_PASSWORD` come from `openssl rand -hex 32`
  and are never reused. In Compose neither service is published. The
  connections are not encrypted there and NATS has no authentication, so the
  Compose network must be one only Tamga's containers share. For an external
  database use `sslmode=require` and `rediss://`
  ([Kubernetes: credentials](kubernetes.md#credentials)).
- With Helm, put credentials in a Secret you manage
  (`secrets.existingSecret`), restrict who may read it, and restart the pods
  after changing it.
- Tamga does not encrypt the database. It holds masked matches, the audit log,
  key hashes and incidents ([What a stored request holds](operations.md#what-a-stored-request-holds)).
  Encrypt the volume. With `data.hash_findings` on, a match is stored as a
  keyed hash ([Hashed findings](operations.md#hashed-findings)); keep
  `TAMGA_FINDING_HASH_KEY` and `TAMGA_VAULT_KEY` with the backups of the
  database.
- `TAMGA_JWT_SECRET`: whoever holds it can sign a session for any account.
  32 characters or more, the same on every replica, never in the repository.

## The policy mount

The policy decides every verdict. `TAMGA_POLICY_MOUNT` is `ro` by default:
the console shows the policy and cannot change it. The Helm chart is always
read-only; change `policy.inline` and upgrade. If you set `rw` so that the
console can save, follow [Who may change the policy](operations.md#who-may-change-the-policy)
and turn on `governance.require_dual_control` so that a second person
approves. Whoever can write the file on the host is outside both and is
recorded only as "the file changed". Keep the file in version control, and
treat a change to `providers`, `exceptions` and `scan.on_error` as a review
item.

## Logs and retention

- The proxy's own log is written to hold no request text, no matched value
  and no key; an error line names the kind of error. Keep it that way: do not add a
  request logger in front that records bodies, and do not log the path if
  `TAMGA_KEY_IN_PATH` is on.
- `TAMGA_ANALYZER_SEND_CONTENT` stays `false` and `TAMGA_LLM_JUDGE` empty
  unless you read what each sends and to whom ([Analyzer](operations.md#analyzer)).
- Set the retention you decided on: `TAMGA_RETENTION_REQUEST_LOGS_DAYS`
  (30 by default), `TAMGA_RETENTION_AUDIT_DAYS` (365) and
  `TAMGA_RETENTION_INCIDENT_CLOSED_DAYS` (0, never).
- The audit log's hash chain is unkeyed and `GET /api/v1/audit/verify` checks
  only the 512 latest entries in memory ([threat model](threat-model.md)).
  Copy the audit log to a store the proxy's administrators cannot write to,
  if you need to prove that it was not edited.
- Alert webhooks carry the kind of finding and the request id, not the text
  ([Alerts](operations.md#alerts)). Keep them to receivers you control
  ([Where alerts may go](operations.md#where-alerts-may-go)).

## Backups

Back up the database, the policy file and the environment, and keep the
environment file (it holds every secret) encrypted and apart from the
database dump. The scripts in [deploy/backup](../deploy/backup/README.md)
dump the database only. Test a restore before you rely on it. A dump is as
sensitive as the database.

## The proxy host and its network

- Let the Tamga host reach the providers and the services it needs, and
  nothing else outbound; let the application networks reach Tamga only.
  The two rules together are [Closing the bypass](closing-the-bypass.md).
- Run containers as shipped: non-root, read-only root filesystem for the
  chart. Do not mount a home folder or a Docker socket into them.
- Alert destinations and provider pools cannot be pointed at internal
  addresses unless you list them (`TAMGA_ALERT_ALLOW_PRIVATE`,
  `TAMGA_UPSTREAM_ALLOW`). Keep those lists short.
- Pin the images by digest and watch the Dependabot pull requests
  ([Image pins](operations.md#image-pins)).

## What an attacker who controls the proxy can do

Control of the proxy host, its environment, its database or its policy file
means control of Tamga. From there, an attacker can:

- read every request and response that passes, in clear, including personal
  data and the provider credentials the applications send;
- read the provider keys held for pools, and the webhook destinations;
- change the policy to `PASS`, turn scanning off or point traffic at another
  host that `TAMGA_UPSTREAM_ALLOW` allows. Tamga records a policy change in
  the audit log, but only the fact that the file changed when it was edited
  on disk, and an attacker with the database can rewrite the log;
- create keys, assign roles and sign sessions with `TAMGA_JWT_SECRET`;
- rewrite audit entries and recompute the hash chain.

What limits the damage is outside Tamga: short-lived provider keys per
application, alerts at the provider on unusual use, the egress rules above,
a separate copy of the audit log, and few people with access to the host.
Report a way past a control in this list through [SECURITY.md](../SECURITY.md).
