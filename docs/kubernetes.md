# Kubernetes

How to run the whole Tamga stack on Kubernetes with the Helm chart in
[`deploy/helm/tamga`](../deploy/helm/tamga). The values are listed in the
[chart's README](../deploy/helm/tamga/README.md); the Compose stack in
`deploy/docker-compose.yml` is the reference for environment names, ports and
limits. [`deploy/helm/tamga-proxy`](../deploy/helm/tamga-proxy) installs the
proxy alone and is described in [deploy/README.md](../deploy/README.md#helm).

Which chart:

| | `tamga` | `tamga-proxy` |
|---|---|---|
| Installs | proxy, console, analyzer, PostgreSQL, Redis, migrations; optionally scanner service, classifier, NATS | the proxy |
| Database | bundled for a trial, or yours by URL from a Secret | yours, by URL |
| Migrations | a Job that records what it applied | not applied |
| NetworkPolicy, Ingress, ServiceMonitor | yes | no |
| Secrets | generated and kept across upgrades, or `existingSecret` | `existingSecret` or `adminKey` |

## Requirements

- Kubernetes 1.25 or later and Helm 3.10 or later.
- A default StorageClass, for the bundled PostgreSQL (or `postgresql.persistence.enabled: false`).
- A network plugin that enforces NetworkPolicy, if you rely on `networkPolicy.enabled`. On a cluster whose plugin ignores it, the policies are created and do nothing.
- An Ingress controller, if you set `ingress.enabled`.
- Images your nodes can pull (next section).

## Images

Five images belong to the stack. The release workflow builds them from the
Dockerfiles in the repository and pushes them when a version tag is pushed
([verifying-a-release.md](verifying-a-release.md)). The five defaults below
exist at the tag of every release since v0.9.0 and pull without logging in;
changes on `main` after the last release are in no image, so build those
yourself. Check the signatures before you use them:

| Chart value | Default repository | Built from |
|---|---|---|
| `proxy.image` | `ghcr.io/yatuk/tamga` | `proxy/Dockerfile` |
| `console.image` | `ghcr.io/yatuk/tamga-dashboard` | `dashboard/Dockerfile` |
| `analyzer.image` | `ghcr.io/yatuk/tamga-analyzer` | `analyzer/Dockerfile` |
| `scannerService.image` | `ghcr.io/yatuk/tamga-scanner-service` | `proxy/cmd/scanner-service/Dockerfile` |
| `classifier.image` | `ghcr.io/yatuk/tamga-classifier` | `classifier/Dockerfile` |

The default tag is `v<appVersion>`, the form the release workflow uses. Set
`<component>.image.tag` or `.digest` to use another.

**The console image is built for one address.** The console's browser code calls
the proxy at the address compiled into it, `NEXT_PUBLIC_API_URL`, a build
argument of `dashboard/Dockerfile`. Setting it on the running pod changes
nothing. Build the console image with the address the browser reaches the proxy
at, normally `https://<ingress.proxy.host>`:

```bash
docker build -t registry.example.com/yatuk/tamga-dashboard:v0.11.0 \
  --build-arg NEXT_PUBLIC_API_URL=https://tamga.example.com dashboard
```

A release image is built for `https://localhost:8443`, which works through
`kubectl port-forward svc/<release>-proxy 8443:8443` and nowhere else.

### Private registry and offline installs

`global.imageRegistry` replaces the registry host of every image, the bundled
PostgreSQL, Redis and NATS and the migration Job's `psql` included, and keeps the
path after it. With `global.imageRegistry=registry.internal:5000`, the proxy is
pulled from `registry.internal:5000/yatuk/tamga`, PostgreSQL from
`registry.internal:5000/library/postgres`. Push each image to that path:

| Source | Mirror at |
|---|---|
| `ghcr.io/yatuk/tamga:<tag>` and the four siblings above | `<registry>/yatuk/tamga:<tag>`, `<registry>/yatuk/tamga-dashboard:<tag>`, ... |
| `docker.io/library/postgres:16-alpine` | `<registry>/library/postgres:16-alpine` |
| `docker.io/library/redis:7-alpine` | `<registry>/library/redis:7-alpine` |
| `docker.io/library/nats:2.15-alpine` | `<registry>/library/nats:2.15-alpine` |

`global.imagePullSecrets` names the pull Secrets. Pin each image with
`<component>.image.digest` (`sha256:` and 64 hex digits; with a tag the reference
is `repo:tag@digest`). A component whose mirror has another layout can set its
own `image.registry` and `image.repository` and leave `global.imageRegistry`
empty. [`ci/airgapped-values.yaml`](../deploy/helm/tamga/ci/airgapped-values.yaml)
is a complete example; its digests are all zeros and must be replaced.

The scanner service's image downloads `grpc_health_probe` from GitHub when it is
built (docs/operations.md, "Image pins"): build it where that is reachable, then
move the image.

## A trial

```bash
helm upgrade --install tamga ./deploy/helm/tamga \
  --namespace tamga --create-namespace \
  --set global.imageRegistry=registry.example.com \
  --set proxy.mockUpstream=true

kubectl -n tamga get pods
kubectl -n tamga get secret tamga -o jsonpath='{.data.TAMGA_ADMIN_KEY}' | base64 -d; echo
kubectl -n tamga port-forward svc/tamga-proxy 8443:8443
curl http://127.0.0.1:8443/health
```

That is PostgreSQL and Redis in the release, as one pod each, credentials
generated, the migrations applied, and the proxy answering with a canned
response instead of calling a provider (`proxy.mockUpstream`). Without
`mockUpstream` it forwards to the providers, which the default egress policy
allows on port 443. Release and Secret names follow `fullnameOverride` and the
release name; `NOTES.txt` prints the ones in use.

## Production

1. **Database and Redis.** Set `postgresql.enabled=false` and
   `redis.enabled=false` and give each URL in a Secret you manage (next
   section). The bundled ones are a single pod without backup, for a trial.
2. **Credentials.** Put the admin key, the service tokens and anything else in a
   Secret you manage (External Secrets, a sealed secret, your platform's tool)
   and set `secrets.existingSecret`.
3. **Ingress and TLS.** Set `ingress.enabled`, the two hosts, `ingress.className`
   and `ingress.tls.secretName`. The chart terminates nothing itself: TLS ends at
   the Ingress and the proxy serves plain HTTP inside the cluster. Turn off
   response buffering for the proxy's host in your controller (set it in
   `ingress.annotations`), because streamed answers must reach the caller as they
   arrive.
4. **Trusted proxies.** Set `proxy.trustedProxies` to the addresses of the
   Ingress controller pods. Empty, the proxy ignores `X-Forwarded-For`, every
   caller without a key shares one rate-limit bucket, and `TAMGA_IP_ALLOWLIST`
   sees the controller ([docs/operations.md](operations.md#configuration)).
5. **Console address.** Build the console image for your proxy host (above).
   `proxy.corsOrigins` defaults to the console's address.
6. **NetworkPolicy.** Narrow `networkPolicy.proxyFrom` and `consoleFrom`, and add
   egress for what you run outside the cluster (below).
7. **Sizing.** `proxy.replicaCount` or `proxy.autoscaling`, and the `resources`
   of each component. The defaults are the limits of `docker-compose.yml`
   ([Resource limits](operations.md#resource-limits)); they are starting points.
8. **Provider keys.** Applications normally send their own provider key; for a
   key the proxy holds, use `proxy.extraSecretEnv`
   (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or the name a policy pool's
   `api_key_env` names).

[`ci/external-db-values.yaml`](../deploy/helm/tamga/ci/external-db-values.yaml)
puts these together.

## Credentials

Nothing secret is placed in a ConfigMap, and none is written as a plain value in
a pod spec: every credential reaches a container from a Secret, and the bundled
database and Redis URLs are put together by Kubernetes from the password
variable (`$(POSTGRES_PASSWORD)` in the variable's value).

**The chart's Secret.** With `secrets.existingSecret` empty the chart creates a
Secret named after the release. Each value you leave empty is generated once, 40
random letters and digits, and is read back from the cluster on every `helm
upgrade` (Helm's `lookup`), so an upgrade does not change it. A value you set
wins and is used from the next upgrade. `helm template` and `--dry-run` cannot
see the cluster and show new values each time; those are not what is installed.

**Your Secret.** `secrets.existingSecret` must hold:

| Key | When |
|---|---|
| `TAMGA_ADMIN_KEY`, `TAMGA_ANALYZER_TOKEN` | always |
| `TAMGA_SCANNER_SERVICE_TOKEN` | `scannerService.enabled` |
| `TAMGA_CLASSIFIER_TOKEN` | `classifier.enabled` |
| `POSTGRES_PASSWORD` | `postgresql.enabled`, unless `postgresql.auth.existingSecret` |
| `REDIS_PASSWORD` | `redis.enabled`, unless `redis.auth.existingSecret` |
| `TAMGA_JWT_SECRET`, `TAMGA_VAULT_KEY`, `TAMGA_FINDING_HASH_KEY` | optional; passed to the proxy when present |

```bash
kubectl -n tamga create secret generic tamga-credentials \
  --from-literal=TAMGA_ADMIN_KEY="$(openssl rand -hex 32)" \
  --from-literal=TAMGA_ANALYZER_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=TAMGA_DB_URL='postgresql://tamga:<password>@db.internal:5432/tamga?sslmode=require' \
  --from-literal=REDIS_URL='rediss://:<password>@cache.internal:6380'
```

and `--set secrets.existingSecret=tamga-credentials --set externalDatabase.existingSecret=tamga-credentials --set externalRedis.existingSecret=tamga-credentials`.
`externalDatabase.secretKey` and `externalRedis.secretKey` rename the keys. The
database URL is read by the proxy, the analyzer (as `DATABASE_URL`) and the
migration Job.

**Refused values.** The render fails on a value you set that is a known
placeholder (`change-me`, `password`, `secret`, `admin`, `tamga`, anything that
starts with `change`, `replace` or `your-`, and similar), and on an inline value
combined with `existingSecret`. `values.schema.json` requires at least 16
characters for the admin key, the service tokens and the bundled passwords. The
chart cannot read a Secret you manage, so it cannot check what is in it.

**Characters.** The bundled database and Redis passwords are placed in a URL, so
keep to letters, digits and `. _ ~ -`; the schema enforces that for inline
values, and the chart cannot check a password in your own Secret.

**Rotation.** Pods read Secrets at start. After changing a Secret you manage,
restart the pods (`kubectl rollout restart`). The service tokens must change on
the proxy and the service in the same restart; calls between the two restarts
are refused ([Internal service tokens](operations.md#internal-service-tokens)).
Changing `postgresql.auth.password` does not change the password inside an
initialised database: run `ALTER USER` there first.

## Migrations

`deploy/migrations/*.up.sql` is applied by a Job, and the proxy's init container
waits until the last one is recorded: the proxy reads its database and Redis
once, when it starts, and would go on in memory without them. The Job's name
ends in a hash of what it runs with, so an upgrade that brings new migrations
starts a new Job; one that does not, starts none. The Job uses the `psql` of the PostgreSQL image (`migrations.image`),
waits up to `migrations.waitSeconds` for the database, and records each file it
applied in the table `tamga_schema_migrations`; the next run applies only the
files not recorded. If it fails, the new proxy pods stay in Init and the old ones
go on; read its log:

```bash
kubectl -n tamga logs -l app.kubernetes.io/component=migrations
```

- A file is not run inside a transaction: `002` uses `CREATE INDEX
  CONCURRENTLY` and `008` and `011` have their own `BEGIN` and `COMMIT`. A file
  that fails half way leaves what it did and is not recorded. Fix the cause and
  upgrade again, or finish by hand. `001`, `010` and `011` cannot run a second time
  on the same database.
- The chart carries a copy of the SQL files in `files/migrations/`, because Helm
  reads files only inside the chart. `scripts/helm-check.sh` fails when the copy
  differs from `deploy/migrations`: after adding a migration, copy it
  (`cp deploy/migrations/*.up.sql deploy/helm/tamga/files/migrations/`).
- **A database that already has the schema** (made by Docker Compose or by hand)
  has no `tamga_schema_migrations` table. The Job refuses to guess: it stops and
  asks for `migrations.baseline`, the number of the last migration the database
  has (`--set migrations.baseline=021`). Those migrations are recorded without
  being run and only the later ones are applied. The baseline is used once, when
  the table is empty.
- Down migrations are never run by the chart. Roll back by hand
  ([deploy/README.md](../deploy/README.md#sql-migrations)) and delete the row of
  the migration from `tamga_schema_migrations`.
- Because the Job runs before an upgrade, the database must exist already: enable
  the bundled PostgreSQL when you first install, not in a later upgrade.
- To manage the schema yourself, set `migrations.enabled: false`.

## Company sign-in

Set the `oidc` values to let people sign in to the console with the account
they have at your identity provider (OpenID Connect): `oidc.enabled`, `issuer`,
`clientId`, `existingSecret` (a Secret you made, holding the client secret under
`oidc.secretKey`), `roleMap` and, as needed, `groupsClaim`, `scopes`,
`emailDomains` and `caSecret` for a private CA. The redirect URL and the
console's address come from `ingress.proxy.host` and `ingress.console.host`,
unless `oidc.redirectUrl` and `oidc.consoleUrl` are set. What the provider
needs, how roles are decided and what the sessions are is in
[docs/sso.md](sso.md); the values are in the chart's README.

- The proxy and the console must be under one site, for example
  `tamga-api.bank.example` and `tamga.bank.example`, and both on HTTPS.
- A provider in the cluster or at a private address needs an egress rule,
  `oidc.egress.to` (below, under NetworkPolicy).
- Put `TAMGA_JWT_SECRET` (32 characters or more) in `secrets.existingSecret`,
  or leave `secrets.jwtSecret` empty and the chart generates one while
  `oidc.enabled` is true.
- Restart the proxy after you change the client secret: it reads it at start.

## Inline classifier

The classifier is off: `classifier.enabled` is `false`. Set it to `true` and
the chart deploys the classifier, gives the proxy its address
(`TAMGA_CLASSIFIER_ADDR`) and token, lets the proxy reach it on port 50052
(NetworkPolicy), and has the proxy's init container wait until it listens,
which it does once its model is loaded. The proxy asks it only where the
policy says `scan.classifier.enabled: true` (`policy.inline`; the policy in
the image leaves it off). See [operations](operations.md#inline-classifier)
for the settings, and for what a call costs, which decides `timeout_ms`.

The image carries the injection model, so no claim and no download is
needed, offline either. `classifier.models.injection.existingClaim` mounts a
model of your own in its place; an empty claim directory keeps the built-in
one. The classifier asks for 500m CPU and 1 GiB and may use 2 CPUs and 3 GiB
(`classifier.resources`).

## NetworkPolicy

With `networkPolicy.enabled` (the default) the chart denies all ingress and
egress for the pods of the release and then allows:

| From | To | Port |
|---|---|---|
| `networkPolicy.proxyFrom` (default: any namespace) | proxy | 8443 |
| `networkPolicy.consoleFrom` (default: any namespace) | console | 3000 |
| proxy | analyzer | 50051, 8444 |
| proxy | PostgreSQL, Redis, NATS, scanner service, classifier (those that are installed) | 5432, 6379, 4222, 50052, 50052 |
| analyzer | PostgreSQL | 5432 |
| migration Job | PostgreSQL | 5432 |
| every pod | DNS in `networkPolicy.dns.namespaceSelector` (default `kube-system`) | 53 |
| proxy | any address outside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (`networkPolicy.providerEgress`) | 443 |
| analyzer, only with `analyzer.llmJudge` | the same | 443 |

The console has no egress at all: its server calls nothing in the cluster; the
browser calls the proxy. The scanner service and the classifier call nothing.

Things the defaults do not cover, each fixed with `networkPolicy` values:

- **An internal model server, a company gateway, or a provider on a private
  address.** Add a rule under `networkPolicy.extraEgress.proxy`.
- **A company sign-in provider in the cluster or at a private address.**
  `oidc.egress.to` takes NetworkPolicy peers and adds one egress rule for the
  proxy, on the issuer's port or `oidc.egress.ports`; with a peer that is a
  pod, give the port of the pod, not of its Service. Default deny stays.
- **An external PostgreSQL, Redis, NATS or trace collector.** The same, and
  `extraEgress.analyzer` and `extraEgress.migrations` for the database. The
  example file has the shape.
- **A provider that needs a port other than 443**, or an egress proxy:
  `providerEgress.ports` and `.cidr`, or `providerEgress.enabled: false` with your own rules.
- **Callers.** `proxyFrom` allows every namespace so that applications anywhere can
  reach the proxy; replace it with the namespaces of your applications and of the
  Ingress controller and the scraper.
- **A DNS cache on a node-local address** is not in a namespace; add it under the
  rule of each component, or disable the policy and apply your own.

A NetworkPolicy only does something if the cluster's network plugin enforces it.

## Pod security

Every container of the chart runs as a non-root user with a read-only root
filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped and a
`RuntimeDefault` seccomp profile; no pod mounts a service-account token. That
passes the "restricted" Pod Security Standard: label the namespace with
`pod-security.kubernetes.io/enforce: restricted`. The user numbers are the
images' own (proxy, console and scanner service 1001, PostgreSQL 70, Redis 999)
or, where the Dockerfile does not fix one (analyzer, classifier), 999: any
non-root number works because the files are world-readable and every writable
path is a volume. Writable paths:

| Pod | Writable |
|---|---|
| proxy, scanner service | `/tmp` |
| console | `/tmp`, `/app/.next/cache` |
| analyzer, classifier | `/tmp` (set as `HOME`) |
| PostgreSQL | its data volume, `/var/run/postgresql`, `/tmp` |
| Redis, NATS | their data volume, `/tmp` |

The proxy's policy is read-only (docs/operations.md, "Who may change the policy"):
change `policy.inline` and upgrade. Without a database the proxy would also write
policy history under `./data`, which the read-only filesystem refuses; the chart
always gives it a database.

## Availability and scaling

- The proxy runs two replicas, spread over nodes (`topologySpread`, which only
  prefers it: `ScheduleAnyway`). `proxy.autoscaling` adds a HorizontalPodAutoscaler
  on CPU (requests are set, which it needs).
- Each stateless component has a PodDisruptionBudget that the chart renders only
  when it cannot block a node drain: `minAvailable` must be lower than the
  replica count. The analyzer, console, scanner service and classifier run one
  replica by default, so they have none until you scale them.
- The bundled PostgreSQL, Redis and NATS are one pod each, with no replication or
  backup ([deploy/backup](../deploy/backup/README.md) is for Compose). Use
  managed or operated services for anything you cannot lose.
- Redis holds rate-limit counters, the response cache and vault tokens. With
  `redis.persistence.enabled: false` they are gone when the pod restarts.

## Metrics

`GET /api/v1/metrics` on the proxy is a Prometheus text endpoint, and it needs a
management credential. The proxy takes that as the header `X-Tamga-Admin-Key`, or
as a signed session token in `Authorization: Bearer`. A ServiceMonitor can send
only the second. `serviceMonitor.enabled` therefore needs
`serviceMonitor.authorization.secretName`, a Secret holding a session token (it
needs `TAMGA_JWT_SECRET` on the proxy to be issued, and it expires); without it
every scrape is answered 401, and the render refuses the setting. If that does not
fit, scrape through a sidecar or a scrape configuration that can set the header.

## Upgrade and remove

```bash
helm upgrade tamga ./deploy/helm/tamga --namespace tamga --reuse-values --set proxy.image.tag=<new tag>
```

The Job applies the new migrations, and the new proxy pods start after it. Pods restart
when a value that reaches them through the chart's Secret or the policy changes
(a checksum annotation); they do not restart when a Secret you manage changes.

`helm uninstall` removes the release but not the PersistentVolumeClaims of
PostgreSQL, Redis and NATS (a StatefulSet keeps them). Installing again with
generated credentials makes a new password that does not match the old database:
delete the claims (`kubectl -n tamga delete pvc -l app.kubernetes.io/instance=tamga`)
for a clean start, or keep the old password in a Secret you manage and set
`postgresql.auth.existingSecret`.

## Checks, and what they do not show

`scripts/helm-check.sh static` runs `helm lint --strict`, renders every file in
`deploy/helm/tamga/ci/` with `helm template`, audits the rendered pods for the
fields above, and checks that the chart refuses the values it should, those of
company sign-in included. `scripts/helm-check.sh install` builds the proxy,
analyzer, console and classifier images, installs the chart on a kind cluster
with `ci/trial-values.yaml` and `ci/classifier-values.yaml`, waits for the
rollouts, upgrades it, sends a clean and a blocked request through the proxy
with `TAMGA_MOCK_UPSTREAM`, and checks that the proxy was given the
classifier's address. `scripts/helm-check.sh sso` then deploys Keycloak into
the namespace `sso` behind HTTPS with a CA it makes, upgrades the release with
`ci/sso-values.yaml`, and signs in through the browser flow with a Python client
(an admin group member, an account without a group, the cookie flags, the
origin rule, sign-out). `.github/workflows/helm.yml` runs all three on a pull
request that touches `deploy/helm`.

The install does not enable NATS or the scanner service, does
not use an Ingress, and leaves the policy in the image, which does not turn
the classifier on, so no request is read by it. It runs on one node, so it
shows nothing about topology
spread across nodes, a NetworkPolicy plugin that enforces egress, or a real
provider. The sign-in check installs no Ingress controller either: its client
reaches the proxy with `kubectl port-forward` and stands in for the browser and
for the Ingress's TLS. It shows that the proxy can sign in against a provider
behind a private CA with the egress rule in place; it does not show that the
rule was needed, which depends on the cluster's network plugin. Entra ID, Okta
and ADFS are not exercised.
