#!/usr/bin/env bash
# End-to-end test of the /azure, /bedrock, /mistral and /local routes with the
# providers' own client libraries (openai, boto3, mistralai) and a fake
# provider. Nothing reaches a real provider.
#
# With Docker (the CI job): builds the proxy image from this checkout and an
# image with the three libraries, and runs check.py inside an internal compose
# network. Needs Docker with the compose plugin.
#
#   bash deploy/e2e/providers/run.sh
#   E2E_KEEP_STACK=1 bash deploy/e2e/providers/run.sh   # leave the stack up
#
# Without Docker: starts the proxy (twice, one with output_rules.fail_open),
# the fake provider and check.py as plain processes on loopback. Needs Go and
# Python 3; the libraries are installed into a virtual environment.
#
#   bash deploy/e2e/providers/run.sh --local
#   E2E_VENV=/path/to/venv bash deploy/e2e/providers/run.sh --local
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
HERE="$(pwd)"

if [ "${1:-}" = "--local" ]; then
  PY_BOOT="${E2E_PYTHON:-python3}"
  command -v "$PY_BOOT" >/dev/null 2>&1 || PY_BOOT=python
  VENV="${E2E_VENV:-$HERE/.venv}"
  if [ -x "$VENV/bin/python" ]; then
    PY="$VENV/bin/python"
  elif [ -x "$VENV/Scripts/python.exe" ]; then
    PY="$VENV/Scripts/python.exe"
  else
    "$PY_BOOT" -m venv "$VENV"
    if [ -x "$VENV/bin/python" ]; then PY="$VENV/bin/python"; else PY="$VENV/Scripts/python.exe"; fi
  fi
  # A no-op when the pinned versions are there already.
  "$PY" -m pip install --quiet --disable-pip-version-check -r requirements.txt

  WORK="$(mktemp -d)"
  PIDS=()
  finish() {
    status=$?
    for pid in "${PIDS[@]:-}"; do
      [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
    if [ "$status" -ne 0 ]; then
      for log in upstream tamga tamga-open; do
        echo "---- $log log ----"
        tail -n 60 "$WORK/$log.log" 2>/dev/null || true
      done
    fi
    sleep 1
    # A program that was just stopped can still hold its directory (Windows).
    rm -rf "$WORK" 2>/dev/null || true
    exit "$status"
  }
  trap finish EXIT

  BASE="${E2E_BASE_PORT:-19100}"
  STRICT_PORT="${E2E_PROXY_PORT:-18443}"
  OPEN_PORT="${E2E_PROXY_OPEN_PORT:-18444}"

  # A native path for the policy files and the proxy binary: on Windows the
  # proxy is a Windows program and does not read /c/... paths.
  native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi; }
  EXE=""
  case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;; esac

  # The proxy is built, then run, rather than started with `go run`: stopping
  # `go run` leaves the program it started running.
  (cd ../../../proxy && go build -o "$WORK/tamga$EXE" ./cmd/tamga)

  E2E_BIND=127.0.0.1 E2E_BASE_PORT="$BASE" "$PY" fake_upstream.py >"$WORK/upstream.log" 2>&1 &
  PIDS+=("$!")

  start_proxy() { # name port policy
    (
      export TAMGA_PROXY_PORT="$2"
      export TAMGA_ADMIN_KEY=e2e-providers-admin-key-opens-only-this-test
      export TAMGA_ANALYZER_ADDR=""
      export TAMGA_POLICY_PATH
      TAMGA_POLICY_PATH="$(native "$HERE/$3")"
      export TAMGA_AZURE_URL="http://127.0.0.1:$((BASE + 1))"
      export TAMGA_BEDROCK_URL="http://127.0.0.1:$((BASE + 2))"
      export TAMGA_MISTRAL_URL="http://127.0.0.1:$((BASE + 3))"
      export TAMGA_LOCAL_URL="http://127.0.0.1:$((BASE + 4))"
      export AWS_ACCESS_KEY_ID=AKIAE2EPROXYONLYTEST
      export AWS_SECRET_ACCESS_KEY=e2e-aws-secret-opens-only-this-test
      export AWS_REGION=us-east-1
      export TAMGA_BREAKER_FAILURE_THRESHOLD=100
      # Its own directory: the proxy writes a data/ folder where it runs.
      cd "$WORK"
      exec "$WORK/tamga$EXE"
    ) >"$WORK/$1.log" 2>&1 &
    PIDS+=("$!")
  }
  start_proxy tamga "$STRICT_PORT" policy.yaml
  start_proxy tamga-open "$OPEN_PORT" policy-fail-open.yaml

  export E2E_TAMGA_URL="http://127.0.0.1:$STRICT_PORT"
  export E2E_TAMGA_OPEN_URL="http://127.0.0.1:$OPEN_PORT"
  export E2E_UPSTREAM_URL="http://127.0.0.1:$BASE"
  "$PY" check.py wait
  "$PY" check.py run
  exit 0
fi

compose() { docker compose -f docker-compose.yml "$@"; }

finish() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "---- container logs ----"
    compose logs --no-color --tail=200 || true
  fi
  if [ -z "${E2E_KEEP_STACK:-}" ]; then
    compose down --volumes --remove-orphans || true
  fi
  exit "$status"
}
trap finish EXIT

compose up -d --build upstream tamga tamga-open checker
compose exec -T checker python /e2e/check.py wait
compose exec -T checker python /e2e/check.py run
