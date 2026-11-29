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
#   bash scripts/helm-check.sh cleanup   delete the kind cluster
#   bash scripts/helm-check.sh all       static, images, install, cleanup (also after a failure)
#
# Needs: helm 3.10 or later, python3 with PyYAML (static); docker, kind,
# kubectl, curl, jq (images, install). Nothing here contacts a model
# provider: the proxy runs with TAMGA_MOCK_UPSTREAM.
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
  elif ! printf '%s' "$out" | grep -qF -- "$needle"; then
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

  if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    echo "--- creating the kind cluster $CLUSTER"
    kind create cluster --name "$CLUSTER" --wait 180s
  fi
  kind load docker-image --name "$CLUSTER" "tamga-ci/proxy:$TAG" "tamga-ci/analyzer:$TAG" "tamga-ci/dashboard:$TAG"

  echo "--- helm install (ci/trial-values.yaml)"
  # An empty registry and pullPolicy Never: the images were loaded into the
  # nodes above. PostgreSQL and Redis come from their registries as usual.
  helm upgrade --install "$REL" "$CHART" --namespace "$NS" --create-namespace \
    -f "$CHART/ci/trial-values.yaml" \
    --set proxy.image.registry= --set proxy.image.repository=tamga-ci/proxy --set proxy.image.tag="$TAG" --set proxy.image.pullPolicy=Never \
    --set analyzer.image.registry= --set analyzer.image.repository=tamga-ci/analyzer --set analyzer.image.tag="$TAG" --set analyzer.image.pullPolicy=Never \
    --set console.image.registry= --set console.image.repository=tamga-ci/dashboard --set console.image.tag="$TAG" --set console.image.pullPolicy=Never \
    --wait --timeout 12m

  echo "--- rollouts"
  local r
  for r in deployment/"$REL"-proxy deployment/"$REL"-console deployment/"$REL"-analyzer statefulset/"$REL"-postgresql statefulset/"$REL"-redis; do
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

cleanup_cluster() {
  need kind
  kind delete cluster --name "$CLUSTER" || true
}

case "${1:-}" in
  static) static ;;
  images) images ;;
  install) kind_install ;;
  cleanup) cleanup_cluster ;;
  all)
    static
    images
    # A separate process: inside "if", set -e would not stop the function at
    # the first failing command.
    if bash "${BASH_SOURCE[0]}" install; then rc=0; else rc=$?; fi
    cleanup_cluster
    exit "$rc"
    ;;
  *)
    sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
