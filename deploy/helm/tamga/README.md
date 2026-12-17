# Tamga Helm chart

Installs the whole Tamga stack: the proxy, the console, the analyzer,
PostgreSQL and Redis (bundled for a trial, or yours by URL from a Secret), the
SQL migrations, and optionally the scanner service, the classifier and NATS.
For the proxy alone use [`../tamga-proxy`](../tamga-proxy), which is unchanged.

The full guide, with the choices to make before production, is
[docs/kubernetes.md](../../../docs/kubernetes.md). This page is the reference
for the values. `deploy/docker-compose.yml` is the reference for environment
names, ports, health checks and limits.

```bash
helm upgrade --install tamga ./deploy/helm/tamga \
  --namespace tamga --create-namespace \
  --set global.imageRegistry=registry.example.com \
  --set proxy.image.tag=<tag> --set console.image.tag=<tag> --set analyzer.image.tag=<tag>
```

With no other value this makes a trial: bundled PostgreSQL and Redis, generated
credentials, a Job that applies the migrations, a default-deny NetworkPolicy,
no Ingress. `scripts/helm-check.sh` (run by `.github/workflows/helm.yml`) lints and
renders the chart, installs it on kind and signs in through a Keycloak with
company sign-in on.

## What the chart sets up

| Component | Kind | Port | Notes |
|---|---|---|---|
| proxy | Deployment (2), Service, PodDisruptionBudget, optional HorizontalPodAutoscaler | 8443 | `GET /health` for the probes |
| console | Deployment, Service | 3000 | the browser calls the proxy; the address is compiled into the image |
| analyzer | Deployment, Service | 8444 HTTP, 50051 gRPC | spaCy and Presidio; allow three minutes to start |
| scanner service | Deployment, Service, off by default | 50052 gRPC | |
| classifier | Deployment, Service, off by default | 50052 gRPC | the image carries the injection model; a PersistentVolumeClaim replaces it. Enabled, the proxy waits for it at start |
| PostgreSQL | StatefulSet (1 pod), headless Service | 5432 | optional, `postgresql.enabled` |
| Redis | StatefulSet (1 pod), headless Service | 6379 | optional, `redis.enabled` |
| NATS | StatefulSet (1 pod), headless Service, off by default | 4222, 8222 | JetStream |
| migrations | ConfigMap and Job | | runs again when the migrations or their settings change; the proxy waits for it |
| | ServiceAccount, Secret, NetworkPolicies, Ingress, ServiceMonitor | | the last three optional or switchable |

Every pod runs with `runAsNonRoot`, a read-only root filesystem, all capabilities
dropped, `allowPrivilegeEscalation: false`, seccomp `RuntimeDefault` and no
service-account token, which is Pod Security "restricted". Writable paths are
`emptyDir` volumes (and the volumes of PostgreSQL, Redis and NATS).

## Values

Every value is validated by `values.schema.json`; an unknown key, a wrong type or
a malformed digest is refused. Components that appear in several rows take the
same keys: `resources`, `podSecurityContext`, `securityContext`, `podAnnotations`,
`nodeSelector`, `tolerations`, `affinity`; the stateless ones also `podLabels`,
`podDisruptionBudget` and `topologySpreadConstraints`.

### Images

| Value | Default | Meaning |
|---|---|---|
| `global.imageRegistry` | empty | Replaces the registry of every image, bundled PostgreSQL, Redis and NATS included. The path after the registry is kept: `<registry>/<image.repository>:<tag>` |
| `global.imagePullSecrets` | `[]` | `[{name: ...}]`, Secrets of type `kubernetes.io/dockerconfigjson` |
| `<component>.image.registry` | `ghcr.io` (`docker.io` for PostgreSQL, Redis, NATS) | Used when `global.imageRegistry` is empty |
| `<component>.image.repository` | `yatuk/tamga`, `yatuk/tamga-dashboard`, `yatuk/tamga-analyzer`, `yatuk/tamga-scanner-service`, `yatuk/tamga-classifier`; `library/postgres`, `library/redis`, `library/nats` | `migrations.image` is PostgreSQL's, for `psql` |
| `<component>.image.tag` | empty: `v<appVersion>` for Tamga images; `16-alpine`, `7-alpine`, `2.15-alpine` | |
| `<component>.image.digest` | empty | `sha256:` and 64 hex digits. With a tag too the reference is `repo:tag@digest` |
| `<component>.image.pullPolicy` | `IfNotPresent` | |

`<component>` is `proxy`, `console`, `analyzer`, `scannerService`, `classifier`,
`postgresql`, `redis`, `nats`, `migrations`.

### Credentials

| Value | Default | Meaning |
|---|---|---|
| `secrets.existingSecret` | empty | A Secret you made. Keys: `TAMGA_ADMIN_KEY`, `TAMGA_ANALYZER_TOKEN`; `TAMGA_SCANNER_SERVICE_TOKEN` with `scannerService.enabled`; `TAMGA_CLASSIFIER_TOKEN` with `classifier.enabled`; `POSTGRES_PASSWORD` and `REDIS_PASSWORD` for the bundled ones; optional `TAMGA_JWT_SECRET`, `TAMGA_VAULT_KEY`, `TAMGA_FINDING_HASH_KEY` |
| `secrets.adminKey`, `analyzerToken`, `scannerServiceToken`, `classifierToken` | empty: generated | At least 16 characters. A placeholder such as `change-me` is refused. Refused too when `existingSecret` is set |
| `secrets.jwtSecret`, `vaultKey`, `findingHashKey` | empty: not set | Passed to the proxy only when set. With `oidc.enabled` and an empty `jwtSecret`, the chart generates `TAMGA_JWT_SECRET` and keeps it across upgrades |
| `requireServiceTokens` | `true` | `TAMGA_REQUIRE_SERVICE_TOKENS` on every service |
| `postgresql.auth.username`, `database` | `tamga`, `tamga` | |
| `postgresql.auth.password`, `redis.auth.password` | empty: generated | At least 16 of `A-Z a-z 0-9 . _ ~ -`, because they go in a URL |
| `postgresql.auth.existingSecret`, `secretKey` | empty, `POSTGRES_PASSWORD` | A Secret for the password alone |
| `redis.auth.existingSecret`, `secretKey` | empty, `REDIS_PASSWORD` | The same for Redis |
| `externalDatabase.existingSecret`, `secretKey` | empty, `TAMGA_DB_URL` | With `postgresql.enabled: false`: a Secret holding the whole connection URL |
| `externalRedis.existingSecret`, `secretKey` | empty, `REDIS_URL` | With `redis.enabled: false`: the whole Redis URL |
| `serviceAccount.create`, `name`, `annotations` | `true`, empty, `{}` | One ServiceAccount, without a token mount |

### Proxy

| Value | Default | Meaning |
|---|---|---|
| `proxy.replicaCount` | `2` | Ignored when `autoscaling.enabled` |
| `proxy.service.type`, `port`, `annotations` | `ClusterIP`, `8443`, `{}` | |
| `proxy.mockUpstream` | `false` | `TAMGA_MOCK_UPSTREAM` |
| `proxy.trustedProxies` | `[]` | `TAMGA_TRUSTED_PROXIES`: the Ingress controller's addresses |
| `proxy.corsOrigins` | `[]` | `TAMGA_CORS_ORIGINS`; empty with `ingress.console.host` set: the console's address |
| `proxy.ssoDefaultRole` | empty | `TAMGA_SSO_DEFAULT_ROLE`: empty or `viewer` |
| `proxy.retention.enabled` | `true` | `TAMGA_RETENTION_ENABLED` |
| `proxy.env` | `{}` | Other variables as name: value. Refused: names the chart sets, TLS variables, and names ending in `_KEY`, `_SECRET`, `_TOKEN`, `_PASSWORD`, `_WEBHOOK_URL` |
| `proxy.extraSecretEnv` | `[]` | `[{name, secretName, key}]`, variables read from a Secret |
| `proxy.autoscaling.enabled`, `minReplicas`, `maxReplicas`, `targetCPUUtilizationPercentage` | `false`, `2`, `10`, `70` | HorizontalPodAutoscaler |
| `proxy.extraVolumes`, `extraVolumeMounts` | `[]` | |
| `policy.inline` | empty | A complete policy document; empty keeps the image's policy. Mounted read-only, so the console cannot save changes to it |
| `tracing.endpoint`, `sampleRate` | empty, `"0.05"` | `TAMGA_OTEL_ENDPOINT` and `TAMGA_OTEL_SAMPLE_RATE`; no collector is installed |

### Company sign-in

Off until `oidc.enabled`. What the provider needs and how roles are decided:
[docs/sso.md](../../../docs/sso.md). The render refuses `oidc.enabled` without
`issuer`, `clientId` and `existingSecret`, an `issuer`, `redirectUrl` or
`consoleUrl` that is not `https` (`http` only for `localhost`, `127.0.0.1`,
`[::1]`), scopes without `openid`, `TAMGA_OIDC_` names in `proxy.env` or
`proxy.extraSecretEnv`, and any of these values set while `enabled` is `false`.

| Value | Default | Meaning |
|---|---|---|
| `oidc.enabled` | `false` | Sets the `TAMGA_OIDC_*` variables of the proxy |
| `oidc.issuer` | empty | `TAMGA_OIDC_ISSUER`, as the discovery document names it, trailing slash included |
| `oidc.clientId` | empty | `TAMGA_OIDC_CLIENT_ID` |
| `oidc.existingSecret`, `secretKey` | empty, `TAMGA_OIDC_CLIENT_SECRET` | A Secret you made; the key holds the client secret (`TAMGA_OIDC_CLIENT_SECRET`, read from the Secret, never in the pod spec). The proxy reads it at start: restart it after a change |
| `oidc.redirectUrl` | empty: `<scheme>://<ingress.proxy.host>/api/v1/auth/oidc/callback` | `TAMGA_OIDC_REDIRECT_URL`; the scheme is `https` unless `ingress.tls.enabled` is `false`. Register it with the provider letter for letter |
| `oidc.consoleUrl` | empty: `<scheme>://<ingress.console.host>`, else the one entry of `proxy.corsOrigins` | `TAMGA_OIDC_CONSOLE_URL`, an origin without a path |
| `oidc.roleMap` | `{}` | `{group: role}`, a role being `admin`, `analyst` or `viewer` (`TAMGA_OIDC_ROLE_MAP`). Empty: only accounts an admin gave a role can sign in. A group name with a comma is refused |
| `oidc.groupsClaim` | empty: `groups` | `TAMGA_OIDC_GROUPS_CLAIM` |
| `oidc.scopes` | `[]`: `openid profile email` | `TAMGA_OIDC_SCOPES`; must contain `openid` |
| `oidc.emailDomains` | `[]` | `TAMGA_OIDC_EMAIL_DOMAINS`: other, missing or unverified addresses are refused |
| `oidc.caSecret`, `caSecretKey` | empty, `ca.crt` | A Secret with a PEM file, a private CA. Mounted read-only into the proxy at `/etc/tamga-oidc-ca/ca.crt` and named in `TAMGA_OIDC_CA_FILE` |
| `oidc.egress.to`, `ports` | `[]`, `[]` | NetworkPolicy peers (`namespaceSelector` with `podSelector`, or `ipBlock`) the proxy may reach, for a provider in the cluster or at a private address. `ports` empty: the issuer's port, 443 without one. For a provider in the cluster, the port of its pod. Default deny stays in force |

`TAMGA_JWT_SECRET` has to be 32 characters or more: leave `secrets.jwtSecret`
empty to have one generated, or put it in `secrets.existingSecret`.

### Console, analyzer, scanner service, classifier

| Value | Default | Meaning |
|---|---|---|
| `console.enabled`, `replicaCount` | `true`, `1` | |
| `console.service.type`, `port`, `annotations` | `ClusterIP`, `3000`, `{}` | |
| `analyzer.replicaCount` | `1` | |
| `analyzer.sendContent` | `false` | `TAMGA_ANALYZER_SEND_CONTENT` on the proxy |
| `analyzer.llmJudge` | empty | `TAMGA_LLM_JUDGE`: empty or `anthropic`. On, the analyzer sends request text to that provider |
| `analyzer.workers` | `2` | `TAMGA_ANALYZER_WORKERS` |
| `analyzer.env`, `extraSecretEnv` | `{}`, `[]` | As for the proxy |
| `scannerService.enabled`, `replicaCount` | `false`, `1` | |
| `scannerService.pipelineMode`, `workerPoolSize`, `workerQueueSize` | `adaptive`, `4`, `0` | `SCANNER_PIPELINE_MODE`, `SCANNER_WORKER_POOL_SIZE`, `SCANNER_WORKER_QUEUE_SIZE` |
| `classifier.enabled`, `replicaCount` | `false`, `1` | `true` deploys the classifier and gives the proxy its address. The proxy asks it only where the policy says `scan.classifier.enabled: true` |
| `classifier.models.injection`, `topics`, `shadow` | `existingClaim: ""`, `subPath: ""`, a model `name` | A PersistentVolumeClaim you filled with the model. Empty mounts an empty directory: for `injection` the model in the image is used, `topics` and `shadow` report themselves unavailable |
| `classifier.threads`, `topicsThreads`, `shadowThreads`, `shadowWaitMs`, `window`, `overlap`, `maxWindows` | `0`, `0`, `0`, `20`, `512`, `64`, `16` | The `TAMGA_CLASSIFIER_*` and `TAMGA_TOPICS_*` settings of Compose |

### PostgreSQL, Redis, NATS, migrations

| Value | Default | Meaning |
|---|---|---|
| `postgresql.enabled`, `redis.enabled` | `true`, `true` | `false` needs `externalDatabase` or `externalRedis` |
| `postgresql.persistence.enabled`, `size`, `storageClass`, `existingClaim`, `accessModes` | `true`, `8Gi`, empty, empty, `[ReadWriteOnce]` | `"-"` writes an empty `storageClassName`. `enabled: false` uses an `emptyDir`: data is lost with the pod |
| `redis.persistence.*` | `enabled: false`, `1Gi`, ... | The same keys. On: a snapshot every 60 seconds when a key changed |
| `nats.enabled` | `false` | JetStream, store in `/data` |
| `nats.persistence.*` | `enabled: false`, `2Gi`, ... | The same keys |
| `migrations.enabled` | `true` | The Job and its ConfigMap |
| `migrations.waitSeconds` | `300` | How long the Job, and the proxy before it starts, wait for the database |
| `migrations.baseline` | empty | For a database that already has the schema: the number of its last migration, for example `021` |
| `migrations.activeDeadlineSeconds` | `900` | |

### Network and exposure

| Value | Default | Meaning |
|---|---|---|
| `ingress.enabled`, `className`, `annotations` | `false`, empty, `{}` | |
| `ingress.proxy.host`, `ingress.console.host` | empty | At least one when enabled |
| `ingress.tls.enabled`, `secretName` | `true`, empty | Empty `secretName`: the controller's default certificate |
| `networkPolicy.enabled` | `true` | Default deny, then the paths in docs/kubernetes.md |
| `networkPolicy.dns.namespaceSelector` | `kube-system` | Where DNS answers, port 53 |
| `networkPolicy.proxyFrom`, `consoleFrom` | any namespace | NetworkPolicy peers that may reach the proxy and the console |
| `networkPolicy.providerEgress.enabled`, `cidr`, `except`, `ports` | `true`, `0.0.0.0/0`, the private ranges, `[443]` | Where the proxy (and the analyzer, when `llmJudge` is on) may call out |
| `networkPolicy.extraEgress.proxy`, `analyzer`, `migrations` | `[]` | Egress rules appended; needed for an external database, Redis, NATS or collector. For a sign-in provider use `oidc.egress` |
| `topologySpread.enabled`, `maxSkew`, `topologyKey`, `whenUnsatisfiable` | `true`, `1`, `kubernetes.io/hostname`, `ScheduleAnyway` | Replaced by a component's own `topologySpreadConstraints` |
| `serviceMonitor.enabled`, `namespace`, `interval`, `scrapeTimeout`, `labels`, `authorization.secretName`, `authorization.key` | `false`, release namespace, `30s`, `10s`, `{}`, empty, `token` | Needs the Prometheus Operator CRDs and a Secret with a bearer token; see docs/kubernetes.md, "Metrics" |

### Names and defaults

| Value | Default | Meaning |
|---|---|---|
| `nameOverride`, `fullnameOverride` | empty | |
| `global.podSecurityContext`, `global.securityContext` | the restricted settings | Merged under each component's own; leave them |
| `<component>.podSecurityContext` | the image's user: proxy, console, scanner 1001; analyzer, classifier, Redis 999; PostgreSQL 70; NATS 1000 | `runAsUser`, `runAsGroup`, `fsGroup` |
| `<component>.podDisruptionBudget.enabled`, `minAvailable` | `true`, `1` | Rendered only when the replica count is above `minAvailable`, so it cannot block a node drain |
| `<component>.resources` | the limits of docker-compose.yml, small requests | |

## Examples

`ci/` holds values files that `scripts/helm-check.sh` renders:

| File | Shows |
|---|---|
| `ci/trial-values.yaml` | A trial: bundled databases without persistence, canned upstream, no Ingress. Installed on kind by CI |
| `ci/external-db-values.yaml` | PostgreSQL and Redis outside the cluster from a Secret, Ingress with TLS, autoscaling, ServiceMonitor, egress rules for the databases |
| `ci/sso-values.yaml` | Company sign-in against a Keycloak in the cluster behind a private CA, with the egress rule for it. Installed on kind by `scripts/helm-check.sh sso`, which makes the Secrets it names |
| `ci/airgapped-values.yaml` | One private registry, every image pinned by digest, scanner service, classifier with model claims and NATS on, no provider egress |

## Open points

- The kind install in `scripts/helm-check.sh` does not enable NATS, the
  scanner service or the classifier. Their behaviour with a read-only root
  filesystem and the user numbers in the values (the Dockerfiles of the
  analyzer and the classifier do not fix theirs) is not exercised by it.
- Dependabot does not read these values, so the PostgreSQL, Redis and NATS tags
  here are moved by hand.
