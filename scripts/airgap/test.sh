#!/usr/bin/env bash
# Exercises bundle.sh and install.sh with a fake docker on PATH.
# No registry and no real docker. Runs under Linux bash and Git Bash.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

bash -n "$SCRIPT_DIR/bundle.sh"
bash -n "$SCRIPT_DIR/install.sh"
bash -n "$SCRIPT_DIR/test.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${DOCKER_FAKE_LOG:?}"
case "${1:-}" in
  compose)
    for arg in "$@"; do
      if [[ "$arg" == "--images" ]]; then
        printf '%s\n' \
          "caddy:2.11.7-alpine@sha256:$(printf '%064d' 1)" \
          "postgres:16-alpine" \
          "redis:7-alpine" \
          "tamga-proxy:airgap" \
          "tamga-analyzer:airgap" \
          "tamga-classifier:airgap"
        exit 0
      fi
    done
    exit 0
    ;;
  image)
    [[ "${2:-}" == "inspect" ]] || { echo "fake docker: bad image $*" >&2; exit 1; }
    fmt=""
    img=""
    shift 2
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --format|-f) fmt=$2; shift 2 ;;
        *) img=$1; shift ;;
      esac
    done
    [[ -n "$img" ]] || { echo "fake docker: inspect without an image" >&2; exit 1; }
    id="sha256:$(printf '%s' "$img" | sha256sum | awk '{print $1}')"
    if [[ -n "${DOCKER_FAKE_BAD_ID:-}" ]]; then
      id="sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
    fi
    case "$fmt" in
      *Size*) printf '%s\n' 4096 ;;
      *) printf '%s\n' "$id" ;;
    esac
    ;;
  save)
    out=""
    img=""
    shift
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -o|--output) out=$2; shift 2 ;;
        *) img=$1; shift ;;
      esac
    done
    [[ -n "$out" && -n "$img" ]] || { echo "fake docker: save needs -o and an image" >&2; exit 1; }
    printf 'fake image %s\n' "$img" > "$out"
    ;;
  load)
    shift
    [[ "${1:-}" == "-i" && -n "${2:-}" ]] || { echo "fake docker: load needs -i" >&2; exit 1; }
    [[ -f "$2" ]] || { echo "fake docker: missing $2" >&2; exit 1; }
    ;;
  tag|push)
    exit 0
    ;;
  *)
    echo "fake docker: unexpected command: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH"
unset DOCKER_FAKE_BAD_ID

BUNDLE="$SCRIPT_DIR/bundle.sh"
INSTALL="$SCRIPT_DIR/install.sh"

# --- dry-run: plan only, no docker, no archive ---
DRY_LOG="$TMP/dry-docker.log"
DRY_OUT="$TMP/dry.tar.gz"
export DOCKER_FAKE_LOG="$DRY_LOG"
dry_out=$(bash "$BUNDLE" --version v0.0.0-test --output "$DRY_OUT" --dry-run)
[[ ! -f "$DRY_LOG" ]] || fail "dry-run invoked docker"
[[ ! -e "$DRY_OUT" ]] || fail "dry-run wrote an archive"
printf '%s\n' "$dry_out" | grep -q "config --images" || fail "dry-run did not name config --images"
printf '%s\n' "$dry_out" | grep -q -- "--profile full" || fail "dry-run missed the full profile"
printf '%s\n' "$dry_out" | grep -q "classifier" || fail "dry-run missed the classifier profile"
printf '%s\n' "$dry_out" | grep -q "classifier model: the one in the classifier image" || fail "dry-run without --classifier-model did not name the model in the image"
override_out=$(bash "$BUNDLE" --version v0.0.0-test --output "$DRY_OUT" --dry-run --classifier-model "$TMP")
printf '%s\n' "$override_out" | grep -q "in place of the one in the classifier image" || fail "dry-run with --classifier-model did not call it an override"
printf '%s\n' "$dry_out" | grep -q "pull --ignore-buildable" || fail "dry-run missed pull --ignore-buildable"
printf '%s\n' "$dry_out" | grep -q "manifest.json" || fail "dry-run missed manifest.json"
ok "dry-run"

# --- happy path ---
HAPPY_LOG="$TMP/happy-docker.log"
: > "$HAPPY_LOG"
export DOCKER_FAKE_LOG="$HAPPY_LOG"
MODEL="$TMP/model"
mkdir -p "$MODEL"
printf '%s\n' '{"pads":false}' > "$MODEL/tokenizer.json"
SBOM="$TMP/fake.spdx.json"
SIG="$TMP/fake.sigstore.json"
printf '%s\n' '{"bom":"fake"}' > "$SBOM"
printf '%s\n' '{"bundle":"fake"}' > "$SIG"
ARCHIVE="$TMP/happy.tar.gz"
bash "$BUNDLE" --version v0.0.0-test --output "$ARCHIVE" \
  --classifier-model "$MODEL" --sbom "$SBOM" --signature "$SIG"
[[ -f "$ARCHIVE" ]] || fail "bundle did not write the archive"
grep -q -- "--images" "$HAPPY_LOG" || fail "bundle did not ask compose for images"
tar -tzf "$ARCHIVE" > "$TMP/members.txt"
grep -q "deploy/docker-compose.yml" "$TMP/members.txt" || fail "archive has no compose file"
grep -q "deploy/migrations/001_init.up.sql" "$TMP/members.txt" || fail "archive has no migrations"
grep -q "proxy/tamga-policy.yaml" "$TMP/members.txt" || fail "archive has no policy"
grep -q "models/prompt-injection-guard-small/tokenizer.json" "$TMP/members.txt" || fail "archive has no classifier model"
grep -q "attestations/sbom/fake.spdx.json" "$TMP/members.txt" || fail "archive has no sbom"
grep -q "attestations/signatures/fake.sigstore.json" "$TMP/members.txt" || fail "archive has no signature"
grep -q "manifest.json" "$TMP/members.txt" || fail "archive has no manifest"
grep -q "SHA256SUMS" "$TMP/members.txt" || fail "archive has no SHA256SUMS"
for path in install.sh tarlib.py; do
  grep -q "^scripts/airgap/$path$" "$TMP/members.txt" || fail "archive has no scripts/airgap/$path"
done
if grep -E '(^|/)\.env$' "$TMP/members.txt"; then
  fail "archive contains a .env file"
fi

EXTRACT="$TMP/extract"
mkdir -p "$EXTRACT"
tar -xzf "$ARCHIVE" -C "$EXTRACT"
grep -q '@sha256:' "$ROOT/deploy/docker-compose.yml" || fail "the compose file pins nothing"
grep -E '^ *image:.*@sha256:' "$EXTRACT/deploy/docker-compose.yml" && fail "the packed compose file names a digest docker load does not bring back"
grep -q "^tag caddy:2.11.7-alpine@sha256:" "$HAPPY_LOG" || fail "the pinned image was not tagged"
(cd "$EXTRACT" && sha256sum -c --strict SHA256SUMS) > "$TMP/sumcheck.txt"
PY=$(command -v python3 || command -v python)
"$PY" - "$EXTRACT/manifest.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["version"] == "v0.0.0-test"
want = {
    "caddy:2.11.7-alpine": "2.11.7-alpine",
    "postgres:16-alpine": "16-alpine",
    "redis:7-alpine": "7-alpine",
    "tamga-proxy:airgap": "airgap",
    "tamga-analyzer:airgap": "airgap",
    "tamga-classifier:airgap": "airgap",
}
got = {item["image"]: item for item in data["images"]}
assert set(got) == set(want), sorted(got)
for image, tag in want.items():
    item = got[image]
    assert item["tag"] == tag, item
    assert item["size"] == 4096, item
    assert item["id"].startswith("sha256:") and len(item["id"]) == 7 + 64, item
    assert item["archive"].startswith("images/") and item["archive"].endswith(".tar")
PY

# A saved image is accepted under the id of either image store.
"$PY" - "$SCRIPT_DIR" "$TMP/ids.tar" <<'PY'
import io, json, sys, tarfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
sys.dont_write_bytecode = True
import tarlib
config, index = "a" * 64, "sha256:" + "b" * 64
with tarfile.open(sys.argv[2], "w") as tf:
    for name, data in {
        "manifest.json": [{"Config": f"blobs/sha256/{config}"}],
        "index.json": {"manifests": [{"digest": index}]},
    }.items():
        raw = json.dumps(data).encode()
        info = tarfile.TarInfo(name)
        info.size = len(raw)
        tf.addfile(info, io.BytesIO(raw))
got = tarlib._image_ids(index, Path(sys.argv[2]))
assert got == [index, "sha256:" + config], got
PY
ok "image ids of both stores"

verify_out=$(bash "$INSTALL" --verify-only "$ARCHIVE")
printf '%s\n' "$verify_out" | grep -q "SHA256SUMS match" || fail "verify-only did not confirm checksums"
grep -q "load " "$HAPPY_LOG" && fail "verify-only ran docker load" || true
# The log line is "load -i ...". grep load matches compose? Unlikely. Check the word.
if grep -q '^load ' "$HAPPY_LOG"; then
  fail "verify-only ran docker load"
fi

DRY_INSTALL_LOG="$TMP/dry-install-docker.log"
export DOCKER_FAKE_LOG="$DRY_INSTALL_LOG"
dry_install=$(bash "$INSTALL" --dry-run --registry registry.test:5000 "$ARCHIVE")
[[ ! -f "$DRY_INSTALL_LOG" ]] || fail "install --dry-run invoked docker"
printf '%s\n' "$dry_install" | grep -q -- "--pull never" || fail "dry-run install missed --pull never"
printf '%s\n' "$dry_install" | grep -q -- "--no-build" || fail "dry-run install missed --no-build"
export DOCKER_FAKE_LOG="$HAPPY_LOG"

DEST="$TMP/install"
install_out=$(bash "$INSTALL" --dest "$DEST" --registry registry.test:5000 "$ARCHIVE")
printf '%s\n' "$install_out" | grep -q -- "--pull never" || fail "install missed --pull never"
printf '%s\n' "$install_out" | grep -q -- "--no-build" || fail "install missed --no-build"
printf '%s\n' "$install_out" | grep -q -- "--project-name tamga" || fail "install missed the pinned project name"
printf '%s\n' "$install_out" | grep -q "pushed registry.test:5000/caddy:2.11.7-alpine" || fail "install did not push to the registry"
grep -q '^load ' "$HAPPY_LOG" || fail "install did not docker load"
[[ -f "$DEST/deploy/docker-compose.yml" ]] || fail "install missed compose file"
[[ -f "$DEST/deploy/migrations/001_init.up.sql" ]] || fail "install missed migrations"
[[ -f "$DEST/deploy/edge/Caddyfile" ]] || fail "install missed the Caddyfile"
cmp -s "$ROOT/proxy/tamga-policy.yaml" "$DEST/proxy/tamga-policy.yaml" || fail "policy bytes differ"
[[ -f "$DEST/models/prompt-injection-guard-small/tokenizer.json" ]] || fail "model was not installed"
[[ -f "$DEST/attestations/sbom/fake.spdx.json" ]] || fail "sbom was not installed"
[[ -f "$DEST/attestations/signatures/fake.sigstore.json" ]] || fail "signature was not installed"
[[ -f "$DEST/.env.example" ]] || fail ".env.example was not installed"
[[ ! -e "$DEST/.env" ]] || fail "install created a .env"
ok "happy path"

expect_fail() {
  local needle=$1
  shift
  local out rc
  set +e
  out=$("$@" 2>&1)
  rc=$?
  set -e
  [[ "$rc" -ne 0 ]] || fail "expected a non-zero status from: $*"
  printf '%s\n' "$out" | grep -q -- "$needle" || fail "output missing '$needle': $out"
  printf '%s\n' "$out"
}

# --- checksum mismatch: one listed hash is wrong, paths are safe ---
MISMATCH="$TMP/mismatch.tar.gz"
"$PY" - "$ARCHIVE" "$MISMATCH" <<'PY'
import io, sys, tarfile
src, dst = sys.argv[1:]
with tarfile.open(src, "r:gz") as incoming, tarfile.open(dst, "w:gz") as outgoing:
    flipped = False
    for member in incoming.getmembers():
        info = tarfile.TarInfo(name=member.name)
        info.mode = member.mode
        info.type = member.type
        info.linkname = member.linkname
        if member.isdir():
            info.type = tarfile.DIRTYPE
            outgoing.addfile(info)
            continue
        payload = incoming.extractfile(member).read()
        if member.name == "SHA256SUMS":
            lines = []
            for line in payload.decode("utf-8").splitlines():
                digest, name = line.split("  ", 1)
                if not flipped and name == "manifest.json":
                    digest = ("0" if digest[0] != "0" else "1") + digest[1:]
                    flipped = True
                lines.append(f"{digest}  {name}")
            if not flipped:
                raise SystemExit("manifest.json was not in SHA256SUMS")
            payload = ("\n".join(lines) + "\n").encode("utf-8")
        info.type = tarfile.REGTYPE
        info.size = len(payload)
        outgoing.addfile(info, io.BytesIO(payload))
PY
MIS_LOG="$TMP/mismatch-docker.log"
export DOCKER_FAKE_LOG="$MIS_LOG"
expect_fail "SHA256SUMS mismatch" bash "$INSTALL" --dest "$TMP/mismatch-dest" "$MISMATCH"
[[ ! -f "$MIS_LOG" ]] || fail "checksum mismatch still ran docker"
[[ ! -e "$TMP/mismatch-dest" ]] || fail "checksum mismatch wrote the install directory"
ok "checksum mismatch"

# --- path traversal and a link that leaves the archive ---
EVIL="$TMP/evil.tar.gz"
CANARY_NAME="../outside-airgap-test"
"$PY" - "$EVIL" "$CANARY_NAME" <<'PY'
import hashlib, io, sys, tarfile
dest, outside = sys.argv[1:]
ok = b"ok\n"
evil = b"pwned\n"

def line(name, data):
    return hashlib.sha256(data).hexdigest() + "  " + name + "\n"

sums = (line("ok.txt", ok) + line(outside, evil)).encode("utf-8")
with tarfile.open(dest, "w:gz") as bundle:
    def add(name, data):
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        bundle.addfile(info, io.BytesIO(data))
    add("ok.txt", ok)
    add(outside, evil)
    add("SHA256SUMS", sums)
    link = tarfile.TarInfo(name="link-out")
    link.type = tarfile.SYMTYPE
    link.linkname = "/tmp/airgap-escape-target"
    bundle.addfile(link)
PY
EVIL_LOG="$TMP/evil-docker.log"
export DOCKER_FAKE_LOG="$EVIL_LOG"
evil_out=$(expect_fail "refusing path traversal" bash "$INSTALL" --dest "$TMP/evil-dest" "$EVIL")
printf '%s\n' "$evil_out" | grep -q "refusing link that leaves the archive" || fail "traversal case did not report the escaping link: $evil_out"
[[ ! -f "$EVIL_LOG" ]] || fail "traversal archive still ran docker"
[[ ! -e "$TMP/outside-airgap-test" ]] || fail "traversal member was written next to the work directory"
[[ ! -e "$TMP/evil-dest" ]] || fail "traversal archive wrote the install directory"
[[ ! -e /tmp/airgap-escape-target ]] || fail "escaping link target was created"
ok "traversal"

# --- an existing .env is kept, even when the archive also carries one ---
ENV_ARCHIVE="$TMP/with-env.tar.gz"
"$PY" - "$ARCHIVE" "$ENV_ARCHIVE" <<'PY'
import hashlib, io, sys, tarfile
src, dst = sys.argv[1:]
env = b"REPLACE\n"
with tarfile.open(src, "r:gz") as incoming:
    files = []
    for member in incoming.getmembers():
        if not member.isreg() or member.name == "SHA256SUMS":
            continue
        files.append((member.name, incoming.extractfile(member).read()))
files.append((".env", env))
lines = []
for name, data in sorted(files, key=lambda item: item[0]):
    lines.append(hashlib.sha256(data).hexdigest() + "  " + name)
sums = ("\n".join(lines) + "\n").encode("utf-8")
with tarfile.open(dst, "w:gz") as outgoing:
    for name, data in files + [("SHA256SUMS", sums)]:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        outgoing.addfile(info, io.BytesIO(data))
PY
ENV_DEST="$TMP/env-dest"
mkdir -p "$ENV_DEST"
printf '%s\n' "KEEP" > "$ENV_DEST/.env"
ENV_LOG="$TMP/env-docker.log"
: > "$ENV_LOG"
export DOCKER_FAKE_LOG="$ENV_LOG"
unset DOCKER_FAKE_BAD_ID
bash "$INSTALL" --dest "$ENV_DEST" "$ENV_ARCHIVE" > "$TMP/env-install.txt"
[[ "$(cat "$ENV_DEST/.env")" == "KEEP" ]] || fail "existing .env was overwritten: $(cat "$ENV_DEST/.env")"
grep -q REPLACE "$ENV_DEST/.env" && fail "archive .env was installed" || true
[[ -f "$ENV_DEST/deploy/docker-compose.yml" ]] || fail "env case did not install the stack"
ok "existing .env"

# --- loaded image id does not match the manifest ---
BAD_DEST="$TMP/bad-id-dest"
BAD_LOG="$TMP/bad-id-docker.log"
: > "$BAD_LOG"
export DOCKER_FAKE_LOG="$BAD_LOG"
export DOCKER_FAKE_BAD_ID=1
expect_fail "image id mismatch" bash "$INSTALL" --dest "$BAD_DEST" "$ARCHIVE"
unset DOCKER_FAKE_BAD_ID
[[ ! -e "$BAD_DEST/deploy/docker-compose.yml" ]] || fail "image id mismatch still installed files"
ok "image id mismatch"

echo "airgap tests passed"
