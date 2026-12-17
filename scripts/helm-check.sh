#!/usr/bin/env bash
# ============================================================
# Tamga - checks for the Helm chart deploy/helm/tamga.
# ============================================================
# Used by .github/workflows/helm.yml; runs the same way on a workstation.
#
#   bash scripts/helm-check.sh static    chart and migrations in step, helm lint --strict,
#                                        helm template of every ci/*.yaml file with an audit
#                                        of the output, and the values the chart must refuse
#   bash scripts/helm-check.sh images    build the proxy, analyzer and console images
#   bash scripts/helm-check.sh install   install on a kind cluster (created if absent), wait for
#                                        the rollouts, upgrade, send one clean and one blocked
#                                        request; leaves the cluster up
#   bash scripts/helm-check.sh sso       on the cluster that install left up: deploy a Keycloak (quay.io/keycloak/keycloak)
#                                        behind HTTPS with a CA made here, turn company sign-in on with
#                                        ci/sso-values.yaml, and sign in through the browser flow with a
#                                        Python client (admin group, no group, cookie flags, origin, sign-out)
#   bash scripts/helm-check.sh cleanup   delete the kind cluster
#   bash scripts/helm-check.sh all       static, images, install, sso, cleanup (also after a failure)
#
# Needs: helm 3.10 or later, python3 with PyYAML (static); docker, kind,
# kubectl, curl, jq (images, install); openssl and python3 as well (sso).
# Nothing here contacts a model provider: the proxy runs with
# TAMGA_MOCK_UPSTREAM. The sso step pulls the Keycloak image from quay.io.
#
# Environment (all optional):
#   HELM_CHECK_CLUSTER    kind cluster name           (default tamga-helm)
#   HELM_CHECK_NAMESPACE  namespace of the release    (default tamga)
#   HELM_CHECK_RELEASE    release name                (default tamga)
#   HELM_CHECK_TAG        tag of the images built     (default ci)
# ============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART="$ROOT/deploy/helm/tamga"
PROXY_CHART="$ROOT/deploy/helm/tamga-proxy"
CLUSTER="${HELM_CHECK_CLUSTER:-tamga-helm}"
NS="${HELM_CHECK_NAMESPACE:-tamga}"
REL="${HELM_CHECK_RELEASE:-tamga}"
TAG="${HELM_CHECK_TAG:-ci}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

FAILS=0
fail() {
  echo "FAIL: $*" >&2
  FAILS=$((FAILS + 1))
}
need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing tool: $1" >&2
    exit 2
  }
}

# ---- static ---------------------------------------------------------------

# The chart carries its own copy of the SQL files, because Helm reads files
# only from inside the chart directory. The copy must be the repository's.
check_migrations_in_step() {
  echo "--- migrations in the chart match deploy/migrations"
  local f name
  for f in "$ROOT"/deploy/migrations/*.up.sql; do
    name="$(basename "$f")"
    if ! cmp -s "$f" "$CHART/files/migrations/$name"; then
      fail "$name differs from, or is missing in, deploy/helm/tamga/files/migrations (copy it: cp deploy/migrations/*.up.sql deploy/helm/tamga/files/migrations/)"
    fi
  done
  for f in "$CHART"/files/migrations/*.up.sql; do
    name="$(basename "$f")"
    [ -f "$ROOT/deploy/migrations/$name" ] || fail "$name is in the chart but not in deploy/migrations"
  done
  sh -n "$CHART/files/migrate.sh" || fail "files/migrate.sh does not parse"
}

lint() {
  echo "--- helm lint --strict"
  helm lint --strict "$CHART" || fail "helm lint --strict (defaults)"
  local f
  for f in "$CHART"/ci/*.yaml; do
    helm lint --strict "$CHART" -f "$f" || fail "helm lint --strict -f $(basename "$f")"
  done
  # The proxy-only chart, as release.yml lints it.
  helm lint "$PROXY_CHART" --set secrets.adminKey=lint-only-not-a-key || fail "helm lint tamga-proxy"
}

# Reads helm template output and checks what the chart promises: Pod Security
# "restricted" fields on every pod, resources, no token mount, every mounted
# volume defined, every $(VAR) in an env value defined earlier, no duplicate
# env names, no secret value in a ConfigMap.
audit_rendered() {
  python3 - "$1" <<'PY'
import re
import sys

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is not installed (python3 -c 'import yaml' fails)")

problems = []
docs = [d for d in yaml.safe_load_all(open(sys.argv[1], encoding="utf-8")) if d]
secrets = []
for d in docs:
    if d["kind"] == "Secret":
        secrets += [str(v) for v in (d.get("stringData") or {}).values()]

pods = 0
for d in docs:
    kind, name = d["kind"], d["metadata"]["name"]
    where = f"{kind}/{name}"
    if kind == "ConfigMap":
        for key, value in (d.get("data") or {}).items():
            for s in secrets:
                if len(s) >= 8 and s in str(value):
                    problems.append(f"{where}: key {key} holds a value that is in a Secret")
    if kind not in ("Deployment", "StatefulSet", "Job"):
        continue
    pods += 1
    spec = d["spec"]["template"]["spec"]
    psc = spec.get("securityContext") or {}
    if psc.get("runAsNonRoot") is not True:
        problems.append(f"{where}: pod runAsNonRoot is not true")
    if (psc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        problems.append(f"{where}: pod seccompProfile is not RuntimeDefault")
    if spec.get("automountServiceAccountToken") is not False:
        problems.append(f"{where}: automountServiceAccountToken is not false")
    volumes = {v["name"] for v in spec.get("volumes", [])}
    volumes |= {t["metadata"]["name"] for t in d["spec"].get("volumeClaimTemplates", [])}
    for c in spec["containers"] + spec.get("initContainers", []):
        cw = f"{where}/{c['name']}"
        sc = c.get("securityContext") or {}
        if sc.get("allowPrivilegeEscalation") is not False:
            problems.append(f"{cw}: allowPrivilegeEscalation is not false")
        if sc.get("readOnlyRootFilesystem") is not True:
            problems.append(f"{cw}: readOnlyRootFilesystem is not true")
        if (sc.get("capabilities") or {}).get("drop") != ["ALL"]:
            problems.append(f"{cw}: capabilities do not drop ALL")
        res = c.get("resources") or {}
        if not res.get("requests") or not res.get("limits"):
            problems.append(f"{cw}: resources.requests and limits are not both set")
        if kind != "Job" and c in spec["containers"] and not (c.get("readinessProbe") and c.get("livenessProbe")):
            problems.append(f"{cw}: no readiness or liveness probe")
        seen = []
        for e in c.get("env", []):
            for ref in re.findall(r"\$\(([A-Za-z_][A-Za-z0-9_]*)\)", e.get("value", "") or ""):
                if ref not in seen:
                    problems.append(f"{cw}: {e['name']} uses $({ref}) before it is defined")
            if e["name"] in seen:
                problems.append(f"{cw}: env {e['name']} is set twice")
            seen.append(e["name"])
            if re.search(r"(KEY|SECRET|TOKEN|PASSWORD)$", e["name"]) and "value" in e and e["value"]:
                problems.append(f"{cw}: {e['name']} has its value in the pod spec")
        for m in c.get("volumeMounts", []):
            if m["name"] not in volumes:
                problems.append(f"{cw}: mounts {m['name']}, which the pod does not define")
if pods == 0:
    problems.append("no Deployment, StatefulSet or Job in the output")
for p in problems:
    print("  " + p)
sys.exit(1 if problems else 0)
PY
}

template() {
  echo "--- helm template, with an audit of the output"
  local f name out
  out="$WORK/default.yaml"
  if helm template "$REL" "$CHART" --namespace "$NS" >"$out"; then
    audit_rendered "$out" || fail "audit of the default values"
  else
    fail "helm template (default values)"
  fi
  for f in "$CHART"/ci/*.yaml; do
    name="$(basename "$f" .yaml)"
    out="$WORK/$name.yaml"
    if helm template "$REL" "$CHART" --namespace "$NS" -f "$f" >"$out"; then
      audit_rendered "$out" || fail "audit of ci/$name.yaml"
    else
      fail "helm template -f ci/$name.yaml"
    fi
  done
  # The proxy-only chart must still render.
  helm template "$REL" "$PROXY_CHART" --set secrets.adminKey=render-check-only-key >"$WORK/proxy.yaml" || fail "helm template tamga-proxy"
}

# expect_refused <text the message must contain> <helm arguments after "template tamga CHART">...
expect_refused() {
  local needle="$1" out status
  shift
  set +e
  out="$(helm template "$REL" "$CHART" "$@" 2>&1)"
  status=$?
  set -e
  if [ "$status" -eq 0 ]; then
    fail "accepted, should be refused: $*"
  elif ! grep -qF -- "$needle" <<<"$out"; then
    fail "refused, but the message lacks '$needle' (args: $*): $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
  else
    echo "  refused: $*"
  fi
}

refusals() {
  echo "--- values the chart must refuse"
  # values.schema.json
  expect_refused "replicaCount" --set proxy.replicaCount=0
  expect_refused "digest" --set proxy.image.digest=latest
  expect_refused "adminKey" --set secrets.adminKey=short
  expect_refused "replicas" --set proxy.replicas=3
  expect_refused "type" --set proxy.service.type=Nope
  expect_refused "sampleRate" --set tracing.sampleRate=2
  expect_refused "password" --set postgresql.auth.password='has/slash/and-is-long-enough'
  # templates
  expect_refused "placeholder" --set secrets.adminKey=change-me-change-me
  expect_refused "placeholder" --set secrets.analyzerToken=your-token-goes-here-123
  expect_refused "placeholder" --set secrets.jwtSecret=change-me-change-me-change-me-change-me
  expect_refused "placeholder" --set postgresql.auth.password=changeme-changeme-changeme
  expect_refused "both set" --set secrets.existingSecret=creds --set secrets.adminKey=0123456789abcdef0123
  expect_refused "externalDatabase" --set postgresql.enabled=false
  expect_refused "externalRedis" --set redis.enabled=false
  expect_refused "chart sets this variable" --set-json 'proxy.env={"TAMGA_DB_URL":"x"}'
  expect_refused "chart sets this variable" --set-json 'proxy.env={"TAMGA_TLS_CERT":"/x"}'
  expect_refused "secret does not belong" --set-json 'proxy.env={"OPENAI_API_KEY":"x"}'
  expect_refused "ingress.enabled" --set ingress.enabled=true
  expect_refused "serviceMonitor" --set serviceMonitor.enabled=true
  oidc_refusals
}

# expect_rendered <text the output must contain> <helm arguments>...
expect_rendered() {
  local needle="$1" out status
  shift
  set +e
  out="$(helm template "$REL" "$CHART" "$@" 2>&1)"
  status=$?
  set -e
  if [ "$status" -ne 0 ]; then
    fail "refused, should render: $* : $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
  elif ! grep -qF -- "$needle" <<<"$out"; then
    fail "rendered, but the output lacks '$needle' (args: $*)"
  else
    echo "  rendered with '$needle': $*"
  fi
}

# Company sign-in (oidc.*): what the chart refuses, and what it derives.
oidc_refusals() {
  local base=(--set oidc.enabled=true --set oidc.issuer=https://login.example.com/realms/staff
    --set oidc.clientId=tamga --set oidc.existingSecret=tamga-oidc
    --set oidc.redirectUrl=https://api.example.com/api/v1/auth/oidc/callback
    --set oidc.consoleUrl=https://console.example.com)
  expect_refused "half configured" --set oidc.enabled=true
  expect_refused "oidc.clientId, oidc.existingSecret" --set oidc.enabled=true --set oidc.issuer=https://login.example.com
  expect_refused "oidc.enabled is false" --set oidc.issuer=https://login.example.com
  expect_refused "oidc.enabled is false" --set-json 'oidc.roleMap={"admins":"admin"}'
  expect_refused "must use https" "${base[@]}" --set oidc.issuer=http://login.example.com/realms/staff
  expect_refused "must use https" "${base[@]}" --set oidc.issuer=http://127.0.0.1.example.com/realms/staff
  expect_refused "must not contain credentials" "${base[@]}" --set oidc.issuer=https://user@login.example.com/realms/staff
  expect_refused "oidc.redirectUrl is empty" "${base[@]}" --set oidc.redirectUrl=
  expect_refused "followed by /api/v1/auth/oidc/callback" "${base[@]}" --set oidc.redirectUrl=https://api.example.com/callback
  expect_refused "must use https" "${base[@]}" --set oidc.redirectUrl=http://api.example.com/api/v1/auth/oidc/callback
  expect_refused "without a path" "${base[@]}" --set oidc.consoleUrl=https://console.example.com/app
  expect_refused "both use https" "${base[@]}" --set oidc.issuer=http://localhost:8080/realms/staff --set oidc.redirectUrl=http://localhost:8443/api/v1/auth/oidc/callback
  expect_refused "must contain openid" "${base[@]}" --set-json 'oidc.scopes=["profile","email"]'
  expect_refused "roleMap" "${base[@]}" --set-json 'oidc.roleMap={"admins":"root"}'
  expect_refused "has a comma" "${base[@]}" --set-json 'oidc.roleMap={"a,b":"admin"}'
  expect_refused "emailDomains" "${base[@]}" --set-json 'oidc.emailDomains=["not a domain"]'
  expect_refused "32 characters" "${base[@]}" --set secrets.jwtSecret=0123456789abcdef0123
  expect_refused "oidc.enabled are both set" "${base[@]}" --set-json 'proxy.env={"TAMGA_OIDC_ISSUER":"https://x.example.com"}'
  expect_refused "oidc.enabled are both set" "${base[@]}" --set-json 'proxy.extraSecretEnv=[{"name":"TAMGA_OIDC_CLIENT_SECRET","secretName":"s","key":"k"}]'
  expect_refused "caSecret" "${base[@]}" --set 'oidc.caSecret=Not_A_Name'
  expect_refused "egress" "${base[@]}" --set-json 'oidc.egress.to=[{"cidr":"10.0.0.0/8"}]'
  # Accepted, and what it becomes.
  expect_rendered "name: TAMGA_OIDC_ISSUER" "${base[@]}"
  # The proxy needs TAMGA_JWT_SECRET: with the chart's own Secret one is generated.
  expect_rendered 'TAMGA_JWT_SECRET: "' "${base[@]}"
  expect_rendered '"https://console.example.com"' "${base[@]}"
  expect_rendered '"https://api.example.com/api/v1/auth/oidc/callback"' --set oidc.enabled=true --set oidc.issuer=https://login.example.com --set oidc.clientId=tamga --set oidc.existingSecret=tamga-oidc --set ingress.enabled=true --set ingress.proxy.host=api.example.com --set ingress.console.host=console.example.com
  expect_rendered '"https://console.example.com"' --set oidc.enabled=true --set oidc.issuer=https://login.example.com --set oidc.clientId=tamga --set oidc.existingSecret=tamga-oidc --set ingress.enabled=true --set ingress.proxy.host=api.example.com --set ingress.console.host=console.example.com
  expect_rendered '"admins=admin,soc=analyst"' "${base[@]}" --set-json 'oidc.roleMap={"soc":"analyst","admins":"admin"}'
  expect_rendered "http://localhost:8080/realms/staff" --set oidc.enabled=true --set oidc.issuer=http://localhost:8080/realms/staff --set oidc.clientId=tamga --set oidc.existingSecret=tamga-oidc --set oidc.redirectUrl=http://localhost:8443/api/v1/auth/oidc/callback --set oidc.consoleUrl=http://localhost:3000
  expect_rendered "mountPath: /etc/tamga-oidc-ca" "${base[@]}" --set oidc.caSecret=corp-ca
  # The egress rule takes the issuer's port, or the ports given.
  expect_rendered "{port: 9443, protocol: TCP}" "${base[@]}" --set oidc.issuer=https://login.corp.example:9443/realms/staff --set-json 'oidc.egress.to=[{"ipBlock":{"cidr":"10.1.2.3/32"}}]'
  expect_rendered "{port: 9000, protocol: TCP}" "${base[@]}" --set-json 'oidc.egress.to=[{"podSelector":{"matchLabels":{"app":"idp"}}}]' --set-json 'oidc.egress.ports=[9000]'
}

static() {
  need helm
  need python3
  check_migrations_in_step
  lint
  template
  refusals
  if [ "$FAILS" -ne 0 ]; then
    echo "$FAILS check(s) failed" >&2
    exit 1
  fi
  echo "static checks passed"
}

# ---- kind -------------------------------------------------------------------

images() {
  need docker
  echo "--- building the images (tag $TAG)"
  docker build -t "tamga-ci/proxy:$TAG" --build-arg VERSION="$TAG" "$ROOT/proxy"
  docker build -t "tamga-ci/analyzer:$TAG" "$ROOT/analyzer"
  docker build -t "tamga-ci/dashboard:$TAG" "$ROOT/dashboard"
  # Installed with ci/classifier-values.yaml; the build fetches the model it carries.
  docker build -t "tamga-ci/classifier:$TAG" "$ROOT/classifier"
}

diagnostics() {
  echo "--- diagnostics" >&2
  kubectl -n "$NS" get pods,svc,jobs,networkpolicy -o wide >&2 || true
  kubectl -n "$NS" describe pods >&2 || true
  local p
  for p in $(kubectl -n "$NS" get pods -o name 2>/dev/null); do
    echo "=== logs of $p" >&2
    kubectl -n "$NS" logs "$p" --all-containers --tail=80 >&2 || true
  done
  kubectl -n "$NS" get events --sort-by=.lastTimestamp >&2 || true
}

http_code() {
  curl -s -o /dev/null -w '%{http_code}' "$@" || true
}

kind_install() {
  need kind
  need kubectl
  need helm
  need curl
  need jq
  local admin_key code i rows
  pf_pid=""
  cleanup_pf() {
    [ -n "$pf_pid" ] && kill "$pf_pid" 2>/dev/null || true
  }
  trap 'rc=$?; cleanup_pf; if [ "$rc" -ne 0 ]; then diagnostics; fi; rm -rf "$WORK"' EXIT

  if ! grep -qx "$CLUSTER" <<<"$(kind get clusters 2>/dev/null)"; then
    echo "--- creating the kind cluster $CLUSTER"
    kind create cluster --name "$CLUSTER" --wait 180s
  fi
  kind load docker-image --name "$CLUSTER" "tamga-ci/proxy:$TAG" "tamga-ci/analyzer:$TAG" "tamga-ci/dashboard:$TAG" "tamga-ci/classifier:$TAG"

  echo "--- helm install (ci/trial-values.yaml and ci/classifier-values.yaml)"
  # An empty registry and pullPolicy Never: the images were loaded into the
  # nodes above. PostgreSQL and Redis come from their registries as usual.
  helm upgrade --install "$REL" "$CHART" --namespace "$NS" --create-namespace \
    -f "$CHART/ci/trial-values.yaml" \
    -f "$CHART/ci/classifier-values.yaml" \
    --set proxy.image.registry= --set proxy.image.repository=tamga-ci/proxy --set proxy.image.tag="$TAG" --set proxy.image.pullPolicy=Never \
    --set analyzer.image.registry= --set analyzer.image.repository=tamga-ci/analyzer --set analyzer.image.tag="$TAG" --set analyzer.image.pullPolicy=Never \
    --set console.image.registry= --set console.image.repository=tamga-ci/dashboard --set console.image.tag="$TAG" --set console.image.pullPolicy=Never \
    --set classifier.image.registry= --set classifier.image.repository=tamga-ci/classifier --set classifier.image.tag="$TAG" --set classifier.image.pullPolicy=Never \
    --wait --timeout 12m

  echo "--- rollouts"
  local r
  for r in deployment/"$REL"-proxy deployment/"$REL"-console deployment/"$REL"-analyzer deployment/"$REL"-classifier statefulset/"$REL"-postgresql statefulset/"$REL"-redis; do
    kubectl -n "$NS" rollout status "$r" --timeout=300s
  done

  echo "--- migrations were recorded"
  rows="$(kubectl -n "$NS" exec "statefulset/$REL-postgresql" -- psql -U tamga -d tamga -At -c 'SELECT count(*) FROM tamga_schema_migrations')"
  expected="$(find "$ROOT/deploy/migrations" -name '*.up.sql' | wc -l | tr -d ' ')"
  [ "$rows" = "$expected" ] || { echo "tamga_schema_migrations has $rows rows, expected $expected" >&2; exit 1; }

  echo "--- an upgrade changes no row and keeps the generated values"
  admin_key="$(kubectl -n "$NS" get secret "$REL" -o jsonpath='{.data.TAMGA_ADMIN_KEY}' | base64 -d)"
  helm upgrade "$REL" "$CHART" --namespace "$NS" --reuse-values --wait --timeout 12m
  [ "$(kubectl -n "$NS" get secret "$REL" -o jsonpath='{.data.TAMGA_ADMIN_KEY}' | base64 -d)" = "$admin_key" ] ||
    { echo "the admin key changed on upgrade" >&2; exit 1; }
  rows="$(kubectl -n "$NS" exec "statefulset/$REL-postgresql" -- psql -U tamga -d tamga -At -c 'SELECT count(*) FROM tamga_schema_migrations')"
  [ "$rows" = "$expected" ] || { echo "after the upgrade: $rows rows, expected $expected" >&2; exit 1; }

  echo "--- requests through the proxy (TAMGA_MOCK_UPSTREAM)"
  kubectl -n "$NS" port-forward "svc/$REL-proxy" 18443:8443 >"$WORK/port-forward.log" 2>&1 &
  pf_pid=$!
  for i in $(seq 1 30); do
    [ "$(http_code http://127.0.0.1:18443/health)" = "200" ] && break
    sleep 1
  done
  [ "$(http_code http://127.0.0.1:18443/health)" = "200" ] || { echo "the proxy did not answer /health" >&2; exit 1; }

  admin_key="$(kubectl -n "$NS" get secret "$REL" -o jsonpath='{.data.TAMGA_ADMIN_KEY}' | base64 -d)"
  curl -fsS -H "X-Tamga-Admin-Key: $admin_key" http://127.0.0.1:18443/api/v1/health/detailed |
    jq -e '.status == "ok" and .database == "connected" and .redis == "connected"' >/dev/null ||
    { echo "health/detailed does not show the database and Redis connected" >&2; exit 1; }

  # Same requests as .github/workflows/integration-smoke.yml: a clean one is
  # answered, one with a card number is blocked by the default policy.
  code="$(http_code -X POST http://127.0.0.1:18443/v1/chat/completions \
    -H 'Content-Type: application/json' -H 'Authorization: Bearer demo-key' \
    -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}')"
  [ "$code" = "200" ] || { echo "clean request: expected 200, got $code" >&2; exit 1; }
  code="$(http_code -X POST http://127.0.0.1:18443/v1/chat/completions \
    -H 'Content-Type: application/json' -H 'Authorization: Bearer demo-key' \
    -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Card 4532015112830366"}]}')"
  [ "$code" = "403" ] || { echo "blocked request: expected 403, got $code" >&2; exit 1; }

  echo "--- the proxy is given the classifier's address"
  curl -fsS -H "X-Tamga-Admin-Key: $admin_key" http://127.0.0.1:18443/api/v1/health/detail |
    jq -e '.classifier.configured == true' >/dev/null ||
    { echo "health/detail does not show a classifier configured" >&2; exit 1; }

  echo "--- the request log reaches the database"
  for i in $(seq 1 15); do
    rows="$(kubectl -n "$NS" exec "statefulset/$REL-postgresql" -- psql -U tamga -d tamga -At -c 'SELECT count(*) FROM request_logs')"
    [ "$rows" -ge 1 ] && break
    sleep 2
  done
  [ "$rows" -ge 1 ] || { echo "no row reached request_logs" >&2; exit 1; }

  echo "--- the console answers"
  kubectl -n "$NS" port-forward "svc/$REL-console" 13000:3000 >"$WORK/port-forward-console.log" 2>&1 &
  pf2=$!
  for i in $(seq 1 30); do
    code="$(http_code http://127.0.0.1:13000/)"
    case "$code" in 2* | 3*) break ;; esac
    sleep 1
  done
  kill "$pf2" 2>/dev/null || true
  case "$code" in 2* | 3*) ;; *) echo "console: expected 2xx or 3xx, got $code" >&2; exit 1 ;; esac

  echo "install checks passed"
}

# ---- company sign-in --------------------------------------------------------

# Keycloak runs in this namespace, and the names below are those of
# deploy/helm/tamga/ci/sso-values.yaml: change them there too.
SSO_NS=sso
SSO_HOST="keycloak.$SSO_NS.svc.cluster.local"
SSO_API_HOST="tamga-api.sso.test"
SSO_CONSOLE_HOST="tamga.sso.test"
sso_pids=""

sso_diagnostics() {
  echo "--- diagnostics (company sign-in)" >&2
  kubectl -n "$SSO_NS" get pods,svc -o wide >&2 || true
  kubectl -n "$SSO_NS" describe pods >&2 || true
  echo "=== log of keycloak" >&2
  kubectl -n "$SSO_NS" logs deployment/keycloak --tail=200 >&2 || true
  echo "=== log of the proxy" >&2
  kubectl -n "$NS" logs -l "app.kubernetes.io/instance=$REL,app.kubernetes.io/component=proxy" --prefix --tail=200 >&2 || true
  diagnostics
}

# sso_secret <namespace> <name> <kubectl create secret arguments>...
# Created again each time, and not through "apply", which would copy the
# values into an annotation.
sso_secret() {
  local ns="$1" name="$2"
  shift 2
  kubectl -n "$ns" delete secret "$name" --ignore-not-found >/dev/null
  kubectl -n "$ns" create secret "$@" "$name" >/dev/null
}

# The Python client plays the browser (and the Ingress: it sends the proxy
# plain HTTP, as the Ingress would). Standard library only.
write_sso_client() {
  cat >"$1" <<'PY'
import html
import http.client
import json
import os
import socket
import ssl
import sys
import traceback
import urllib.parse

ISSUER = os.environ["SSO_ISSUER"]
REDIRECT = os.environ["SSO_REDIRECT_URL"]
CONSOLE = os.environ["SSO_CONSOLE_URL"]
api = urllib.parse.urlsplit(REDIRECT)
API_HOST = api.hostname
API_ORIGIN = f"{api.scheme}://{api.netloc}"
KC_HOST = urllib.parse.urlsplit(ISSUER).hostname
# Where each host name is reached: 127.0.0.1 and a local port that kubectl
# port-forward serves, with TLS (checked against the private CA, by name) for
# Keycloak, and plain HTTP for the proxy, where the Ingress would end TLS.
ROUTES = {
    API_HOST: (int(os.environ["SSO_PROXY_PORT"]), False),
    KC_HOST: (int(os.environ["SSO_KC_PORT"]), True),
}
CTX = ssl.create_default_context(cafile=os.environ["SSO_CA_FILE"])

failures = []


def check(cond, what):
    print(("ok:   " if cond else "FAIL: ") + what, flush=True)
    if not cond:
        failures.append(what)
    return cond


class Resp:
    def __init__(self, status, headers, body, set_cookies):
        self.status, self.headers, self.body, self.set_cookies = status, headers, body, set_cookies

    def location(self):
        return self.headers.get("Location", "")

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return {}


def parse_cookie(line):
    parts = [p.strip() for p in line.split(";")]
    name, _, value = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, value, attrs


def fetch(method, url, jar, headers=None, data=None):
    u = urllib.parse.urlsplit(url)
    port, tls = ROUTES[u.hostname]
    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    if tls:
        sock = CTX.wrap_socket(sock, server_hostname=u.hostname)
    conn = http.client.HTTPConnection(u.hostname, timeout=30)
    conn.sock = sock
    h = {"Host": u.netloc, "Connection": "close", "Accept": "*/*", "User-Agent": "tamga-helm-check"}
    cookies = jar.get(u.hostname, {})
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    h.update(headers or {})
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        body = r.read().decode("utf-8", "replace")
        set_cookies = r.headers.get_all("Set-Cookie") or []
        for line in set_cookies:
            name, value, attrs = parse_cookie(line)
            store = jar.setdefault(u.hostname, {})
            if attrs.get("max-age") == "0" or value == "":
                store.pop(name, None)
            else:
                store[name] = value
        return Resp(r.status, r.headers, body, set_cookies)
    finally:
        conn.close()


def login_form_action(page):
    import re

    for tag in re.findall(r"<form\b[^>]*>", page):
        if "kc-form-login" in tag:
            m = re.search(r'\baction="([^"]*)"', tag)
            if m:
                return html.unescape(m.group(1))
    return None


def sign_in(username, password):
    """The browser's flow: the proxy's login address, the provider's form, the callback."""
    jar = {}
    r = fetch("GET", API_ORIGIN + "/api/v1/auth/oidc/login?return_to=/dashboard", jar)
    check(r.status == 302 and r.location().startswith(ISSUER + "/protocol/openid-connect/auth?"),
          f"login sends the browser to the provider's authorization endpoint (status {r.status})")
    flow = [c for c in r.set_cookies if c.startswith("__Host-tamga_signin=")]
    if check(len(flow) == 1, "login sets the sign-in cookie __Host-tamga_signin"):
        _, _, attrs = parse_cookie(flow[0])
        check("httponly" in attrs and "secure" in attrs and attrs.get("samesite") == "Lax" and attrs.get("path") == "/"
              and "domain" not in attrs, "the sign-in cookie is HttpOnly, Secure, SameSite=Lax, Path=/, without Domain")
    url = r.location()
    for _ in range(10):
        r = fetch("GET", url, jar)
        loc = urllib.parse.urljoin(url, r.location())
        if r.status in (301, 302, 303) and urllib.parse.urlsplit(loc).hostname == KC_HOST:
            url = loc
            continue
        break
    action = login_form_action(r.body)
    if not check(r.status == 200 and action is not None, f"the provider shows its sign-in form (status {r.status})"):
        print(r.body[:600], file=sys.stderr)
        return None, jar
    form = urllib.parse.urlencode({"username": username, "password": password, "credentialId": ""})
    r = fetch("POST", urllib.parse.urljoin(url, action), jar,
              {"Content-Type": "application/x-www-form-urlencoded"}, form)
    for _ in range(10):
        loc = urllib.parse.urljoin(url, r.location())
        if r.status in (301, 302, 303) and urllib.parse.urlsplit(loc).hostname == KC_HOST:
            r = fetch("GET", loc, jar)
            continue
        break
    loc = r.location()
    if not check(r.status in (302, 303) and loc.startswith(REDIRECT + "?"),
                 f"the provider sends the browser back to the redirect URL (status {r.status})"):
        print(r.body[:600], file=sys.stderr)
        return None, jar
    callback = fetch("GET", loc, jar)
    callback.url = loc
    return callback, jar


def session_headers(extra=None):
    h = {"X-Tamga-Session": "1"}
    h.update(extra or {})
    return h


def main():
    r = fetch("GET", API_ORIGIN + "/api/v1/auth/oidc", {})
    check(r.status == 200 and r.json().get("enabled") is True, "GET /api/v1/auth/oidc says company sign-in is on")

    print("--- a member of the admin group")
    cb, jar = sign_in("ci-admin", os.environ["SSO_ADMIN_PASS"])
    if cb is not None:
        check(cb.status == 302 and cb.location() == CONSOLE + "/dashboard",
              f"the callback sends the browser to the console's page (status {cb.status}, {cb.location()[:80]})")
        sess = [c for c in cb.set_cookies if c.startswith("__Secure-tamga_session=")]
        if check(len(sess) == 1, "the callback sets the session cookie __Secure-tamga_session"):
            _, _, attrs = parse_cookie(sess[0])
            check("httponly" in attrs, "the session cookie is HttpOnly")
            check("secure" in attrs, "the session cookie is Secure")
            check(attrs.get("samesite") == "Strict", "the session cookie is SameSite=Strict")
            check(attrs.get("path") == "/api/v1" and "domain" not in attrs, "the session cookie is for Path=/api/v1, without Domain")
        check(any(c.startswith("__Host-tamga_signin=") and parse_cookie(c)[2].get("max-age") == "0" for c in cb.set_cookies),
              "the callback takes the sign-in cookie back")
        token = jar.get(API_HOST, {}).get("__Secure-tamga_session", "")
        check(token != "", "the browser holds a session")

        r = fetch("GET", API_ORIGIN + "/api/v1/auth/session", jar, session_headers())
        user = r.json().get("user", {})
        check(r.status == 200 and user.get("role") == "admin",
              f"the session is the admin role (status {r.status}, role {user.get('role')!r})")
        check(str(user.get("id", "")).startswith("oidc:") and user.get("email") == "ci-admin@sso.test",
              "the account is an oidc: account with the provider's address")

        r = fetch("GET", API_ORIGIN + "/api/v1/auth/session", jar)
        check(r.status == 403 and r.json().get("code") == "session_origin",
              f"the cookie is refused without the X-Tamga-Session header (status {r.status})")
        r = fetch("POST", API_ORIGIN + "/api/v1/auth/logout", jar, session_headers())
        check(r.status == 403 and r.json().get("code") == "session_origin",
              f"a write with the cookie is refused without an Origin (status {r.status})")
        r = fetch("POST", API_ORIGIN + "/api/v1/auth/logout", jar, session_headers({"Origin": "https://evil.sso.test"}))
        check(r.status == 403 and r.json().get("code") == "session_origin",
              f"a write with the cookie is refused from another origin (status {r.status})")
        r = fetch("POST", API_ORIGIN + "/api/v1/auth/logout", jar, session_headers({"Origin": API_ORIGIN}))
        check(r.status == 403 and r.json().get("code") == "session_origin",
              f"a write with the cookie is refused from the proxy's own origin (status {r.status})")
        r = fetch("GET", API_ORIGIN + "/api/v1/auth/session", jar, session_headers())
        check(r.status == 200, "the refused requests did not end the session")

        r = fetch("POST", API_ORIGIN + "/api/v1/auth/logout", jar, session_headers({"Origin": CONSOLE}))
        check(r.status == 200 and r.json().get("ok") is True, f"sign-out from the console's origin works (status {r.status})")
        check(r.json().get("end_session_url", "").startswith(ISSUER + "/protocol/openid-connect/logout?"),
              "sign-out names the provider's logout address")
        check(any(c.startswith("__Secure-tamga_session=") and parse_cookie(c)[2].get("max-age") == "0" for c in r.set_cookies),
              "sign-out takes the session cookie back")
        r = fetch("GET", API_ORIGIN + "/api/v1/auth/session", {API_HOST: {"__Secure-tamga_session": token}}, session_headers())
        check(r.status == 401 and r.json().get("code") == "session_revoked",
              f"the signed-out session is refused when presented again (status {r.status})")

        r = fetch("GET", cb.url, {})
        check(r.status == 302 and "error=sign_in_expired" in r.location(),
              f"the same callback cannot be used again (status {r.status})")

    print("--- an account without a group")
    cb, jar = sign_in("ci-nogroup", os.environ["SSO_NOGROUP_PASS"])
    if cb is not None:
        check(cb.status == 302 and cb.location().startswith(CONSOLE + "/sign-in?error=account_not_assigned"),
              f"the account is refused (status {cb.status}, {cb.location()[:100]})")
        check(not any(c.startswith("__Secure-tamga_session=") and parse_cookie(c)[1] for c in cb.set_cookies)
              and "__Secure-tamga_session" not in jar.get(API_HOST, {}), "no session cookie is set")

    if failures:
        print(f"{len(failures)} check(s) failed", file=sys.stderr)
        sys.exit(1)
    print("company sign-in checks passed")


try:
    main()
except SystemExit:
    raise
except Exception:
    traceback.print_exc()
    sys.exit(1)
PY
}

sso_check() {
  need kubectl
  need helm
  need curl
  need jq
  need openssl
  need python3
  helm status "$REL" --namespace "$NS" >/dev/null 2>&1 ||
    { echo "release $REL is not installed in namespace $NS: run 'install' first" >&2; exit 2; }
  trap 'rc=$?; for p in $sso_pids; do kill "$p" 2>/dev/null || true; done; if [ "$rc" -ne 0 ]; then sso_diagnostics; fi; rm -rf "$WORK"' EXIT

  local d="$WORK/sso" issuer="https://$SSO_HOST:8443/realms/staff" i
  mkdir -p "$d"

  echo "--- a private CA, and a certificate for $SSO_HOST"
  openssl genrsa -out "$d/ca.key" 2048 2>/dev/null
  openssl req -x509 -new -key "$d/ca.key" -sha256 -days 2 -subj "/CN=tamga-ci-private-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$d/ca.crt"
  openssl genrsa -out "$d/tls.key" 2048 2>/dev/null
  openssl req -new -key "$d/tls.key" -subj "/CN=$SSO_HOST" -out "$d/tls.csr"
  printf '%s\n' "subjectAltName=DNS:$SSO_HOST" "basicConstraints=CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth" >"$d/ext.cnf"
  openssl x509 -req -in "$d/tls.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 2 -sha256 \
    -extfile "$d/ext.cnf" -out "$d/tls.crt"

  echo "--- generated credentials and the realm"
  local f
  for f in kc-admin-pass client-secret admin-pass nogroup-pass; do
    openssl rand -hex 16 | tr -d '\n' >"$d/$f"
  done
  printf '%s' admin >"$d/kc-admin-user"
  SSO_DIR="$d" SSO_REDIRECT_URL="https://$SSO_API_HOST/api/v1/auth/oidc/callback" SSO_CONSOLE_URL="https://$SSO_CONSOLE_HOST" python3 - <<'PY'
import json
import os

d = os.environ["SSO_DIR"]


def read(name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return f.read()


def user(name, password, groups):
    return {
        "username": name, "enabled": True, "emailVerified": True,
        "email": f"{name}@sso.test", "firstName": name, "lastName": "Ci",
        "groups": groups,
        "credentials": [{"type": "password", "value": password, "temporary": False}],
    }


realm = {
    "realm": "staff", "enabled": True, "sslRequired": "external",
    "groups": [{"name": "tamga-admins"}],
    "users": [user("ci-admin", read("admin-pass"), ["/tamga-admins"]), user("ci-nogroup", read("nogroup-pass"), [])],
    "clients": [{
        "clientId": "tamga", "enabled": True, "protocol": "openid-connect",
        "publicClient": False, "clientAuthenticatorType": "client-secret", "secret": read("client-secret"),
        "standardFlowEnabled": True, "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
        "redirectUris": [os.environ["SSO_REDIRECT_URL"]], "webOrigins": [],
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "post.logout.redirect.uris": os.environ["SSO_CONSOLE_URL"] + "/sign-in",
        },
        "protocolMappers": [{
            "name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
            "consentRequired": False,
            "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
                       "access.token.claim": "false", "userinfo.token.claim": "false"},
        }],
    }],
}
with open(os.path.join(d, "realm.json"), "w", encoding="utf-8") as f:
    json.dump(realm, f)
PY

  echo "--- Keycloak in namespace $SSO_NS, with HTTPS"
  kubectl create namespace "$SSO_NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  # A Keycloak left by an earlier run holds the earlier credentials.
  kubectl -n "$SSO_NS" delete deployment keycloak --ignore-not-found --wait=true >/dev/null
  sso_secret "$SSO_NS" keycloak-tls tls --cert="$d/tls.crt" --key="$d/tls.key"
  sso_secret "$SSO_NS" keycloak-admin generic --from-file=username="$d/kc-admin-user" --from-file=password="$d/kc-admin-pass"
  sso_secret "$SSO_NS" keycloak-realm generic --from-file=staff-realm.json="$d/realm.json"
  # The two Secrets ci/sso-values.yaml names.
  sso_secret "$NS" tamga-oidc generic --from-file=TAMGA_OIDC_CLIENT_SECRET="$d/client-secret"
  sso_secret "$NS" tamga-oidc-ca generic --from-file=ca.crt="$d/ca.crt"
  kubectl apply -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: keycloak
  namespace: sso
  labels:
    app.kubernetes.io/name: keycloak-ci
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: keycloak-ci
  template:
    metadata:
      labels:
        app.kubernetes.io/name: keycloak-ci
    spec:
      enableServiceLinks: false
      containers:
        - name: keycloak
          image: quay.io/keycloak/keycloak:26.3
          args: ["start-dev", "--import-realm"]
          env:
            - name: KC_BOOTSTRAP_ADMIN_USERNAME
              valueFrom: {secretKeyRef: {name: keycloak-admin, key: username}}
            - name: KC_BOOTSTRAP_ADMIN_PASSWORD
              valueFrom: {secretKeyRef: {name: keycloak-admin, key: password}}
            # The name the proxy and the browser both use. It is the issuer's
            # host, and the host of every endpoint in the discovery document.
            - name: KC_HOSTNAME
              value: https://keycloak.sso.svc.cluster.local:8443
            - name: KC_HTTPS_CERTIFICATE_FILE
              value: /etc/keycloak-tls/tls.crt
            - name: KC_HTTPS_CERTIFICATE_KEY_FILE
              value: /etc/keycloak-tls/tls.key
          ports:
            - {name: https, containerPort: 8443}
          # Ready once the realm has been imported.
          readinessProbe:
            httpGet:
              path: /realms/staff/.well-known/openid-configuration
              port: https
              scheme: HTTPS
            periodSeconds: 5
            failureThreshold: 3
          startupProbe:
            httpGet:
              path: /realms/staff/.well-known/openid-configuration
              port: https
              scheme: HTTPS
            periodSeconds: 5
            failureThreshold: 120
          resources:
            requests: {cpu: 250m, memory: 768Mi}
            limits: {memory: 2Gi}
          volumeMounts:
            - {name: tls, mountPath: /etc/keycloak-tls, readOnly: true}
            - {name: realm, mountPath: /opt/keycloak/data/import, readOnly: true}
      volumes:
        - name: tls
          secret: {secretName: keycloak-tls}
        - name: realm
          secret: {secretName: keycloak-realm}
---
apiVersion: v1
kind: Service
metadata:
  name: keycloak
  namespace: sso
spec:
  selector:
    app.kubernetes.io/name: keycloak-ci
  ports:
    - {name: https, port: 8443, targetPort: https}
YAML
  kubectl -n "$SSO_NS" rollout status deployment/keycloak --timeout=600s

  echo "--- the discovery document names the issuer, and every endpoint is on its host"
  kubectl -n "$SSO_NS" port-forward svc/keycloak 18444:8443 >"$WORK/port-forward-keycloak.log" 2>&1 &
  sso_pids="$sso_pids $!"
  for i in $(seq 1 30); do
    curl -fsS --cacert "$d/ca.crt" --resolve "$SSO_HOST:18444:127.0.0.1" \
      "https://$SSO_HOST:18444/realms/staff/.well-known/openid-configuration" -o "$d/discovery.json" 2>/dev/null && break
    sleep 2
  done
  jq -e --arg i "$issuer" '.issuer == $i and (.authorization_endpoint | startswith($i + "/")) and (.token_endpoint | startswith($i + "/")) and (.jwks_uri | startswith($i + "/"))' \
    "$d/discovery.json" >/dev/null || { echo "Keycloak's discovery document does not name $issuer for the issuer and its endpoints" >&2; exit 1; }

  echo "--- helm upgrade with ci/sso-values.yaml"
  helm upgrade "$REL" "$CHART" --namespace "$NS" --reuse-values -f "$CHART/ci/sso-values.yaml" --wait --timeout 10m
  kubectl -n "$NS" rollout status "deployment/$REL-proxy" --timeout=300s

  echo "--- what the chart derived and the network policy"
  local env_json
  env_json="$(kubectl -n "$NS" get "deployment/$REL-proxy" -o json | jq '.spec.template.spec.containers[0].env')"
  [ "$(printf '%s' "$env_json" | jq -r '.[] | select(.name == "TAMGA_OIDC_REDIRECT_URL") | .value')" = "https://$SSO_API_HOST/api/v1/auth/oidc/callback" ] ||
    { echo "TAMGA_OIDC_REDIRECT_URL is not built from ingress.proxy.host" >&2; exit 1; }
  [ "$(printf '%s' "$env_json" | jq -r '.[] | select(.name == "TAMGA_OIDC_CONSOLE_URL") | .value')" = "https://$SSO_CONSOLE_HOST" ] ||
    { echo "TAMGA_OIDC_CONSOLE_URL is not built from ingress.console.host" >&2; exit 1; }
  printf '%s' "$env_json" | jq -e '[.[] | select(.name == "TAMGA_OIDC_CLIENT_SECRET") | has("value")] == [false]' >/dev/null ||
    { echo "the client secret is in the pod spec" >&2; exit 1; }
  kubectl -n "$NS" get networkpolicy "$REL-default-deny" >/dev/null ||
    { echo "the default-deny NetworkPolicy is gone" >&2; exit 1; }
  kubectl -n "$NS" get networkpolicy "$REL-proxy" -o json |
    jq -e '[.spec.egress[] | select(.to[0].namespaceSelector.matchLabels["kubernetes.io/metadata.name"] == "sso") | .ports[].port] == [8443]' >/dev/null ||
    { echo "the proxy's egress rule for Keycloak (port 8443) is not there" >&2; exit 1; }
  # Read the whole log first: grep -q leaving a pipe early is a failed
  # pipeline under pipefail. Every proxy pod is read, a terminating one too.
  proxy_logs="$(kubectl -n "$NS" logs -l "app.kubernetes.io/instance=$REL,app.kubernetes.io/component=proxy" --tail=500 --max-log-requests=10 2>/dev/null || true)"
  grep -q 'company sign-in (OpenID Connect) is on' <<<"$proxy_logs" ||
    { echo "the proxy's log does not say company sign-in is on" >&2; exit 1; }

  echo "--- signing in through the browser flow"
  kubectl -n "$NS" port-forward "svc/$REL-proxy" 18445:8443 >"$WORK/port-forward-proxy.log" 2>&1 &
  sso_pids="$sso_pids $!"
  for i in $(seq 1 30); do
    [ "$(http_code http://127.0.0.1:18445/health)" = "200" ] && break
    sleep 1
  done
  [ "$(http_code http://127.0.0.1:18445/health)" = "200" ] || { echo "the proxy did not answer /health" >&2; exit 1; }
  write_sso_client "$d/client.py"
  SSO_CA_FILE="$d/ca.crt" SSO_ISSUER="$issuer" \
    SSO_REDIRECT_URL="https://$SSO_API_HOST/api/v1/auth/oidc/callback" SSO_CONSOLE_URL="https://$SSO_CONSOLE_HOST" \
    SSO_KC_PORT=18444 SSO_PROXY_PORT=18445 \
    SSO_ADMIN_PASS="$(cat "$d/admin-pass")" SSO_NOGROUP_PASS="$(cat "$d/nogroup-pass")" \
    python3 -I "$d/client.py"

  echo "company sign-in checks passed"
}

cleanup_cluster() {
  need kind
  kind delete cluster --name "$CLUSTER" || true
}

case "${1:-}" in
  static) static ;;
  images) images ;;
  install) kind_install ;;
  sso) sso_check ;;
  cleanup) cleanup_cluster ;;
  all)
    static
    images
    # Separate processes: inside "if", set -e would not stop the function at
    # the first failing command.
    rc=0
    bash "${BASH_SOURCE[0]}" install || rc=$?
    if [ "$rc" -eq 0 ]; then bash "${BASH_SOURCE[0]}" sso || rc=$?; fi
    cleanup_cluster
    exit "$rc"
    ;;
  *)
    sed -n '2,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
