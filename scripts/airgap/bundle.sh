#!/usr/bin/env bash
# Pack a Tamga air-gap archive on a machine that can reach a registry.
#
# Image names come from `docker compose config --images` for the full and
# classifier profiles. There is no second list. Services Compose can build
# are built; the rest are pulled. --dry-run prints the plan and does not
# run docker.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
TARLIB="$SCRIPT_DIR/tarlib.py"
# Built image tags follow the Compose project name. Pin it so a bundle made
# in one directory loads under the command install.sh prints.
PROJECT_NAME="tamga"

usage() {
  cat <<'EOF'
usage: scripts/airgap/bundle.sh --version TAG [--output FILE] [--dry-run]
         [--compose FILE] [--policy FILE]
         [--classifier-model DIR] [--topics-model DIR] [--shadow-model DIR]
         [--sbom FILE] [--signature FILE]

Packs the images of the Compose full and classifier profiles, deploy/, the
policy, migrations, optional classifier model directories, and any SBOM or
signature files into one .tar.gz with manifest.json and SHA256SUMS.
The classifier image carries its injection model; --classifier-model packs
another one, which the installed stack uses in its place. --topics-model and
--shadow-model pack the optional models no image carries.
.env files are not packed (.env.example is). --dry-run does not run docker.
EOF
}

die() { echo "airgap: $*" >&2; exit 1; }
usage_err() { echo "airgap: $*" >&2; usage >&2; exit 2; }

pick_python() {
  local candidate
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

VERSION=""
OUTPUT=""
COMPOSE="$ROOT/deploy/docker-compose.yml"
POLICY="$ROOT/proxy/tamga-policy.yaml"
DRY=0
CLASSIFIER_MODEL=""
TOPICS_MODEL=""
SHADOW_MODEL=""
SBOMS=()
SIGNATURES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || usage_err "--version needs a tag"
      VERSION=$2
      shift 2
      ;;
    --output|-o)
      [[ $# -ge 2 ]] || usage_err "--output needs a path"
      OUTPUT=$2
      shift 2
      ;;
    --compose)
      [[ $# -ge 2 ]] || usage_err "--compose needs a path"
      COMPOSE=$2
      shift 2
      ;;
    --policy)
      [[ $# -ge 2 ]] || usage_err "--policy needs a path"
      POLICY=$2
      shift 2
      ;;
    --classifier-model)
      [[ $# -ge 2 ]] || usage_err "--classifier-model needs a directory"
      CLASSIFIER_MODEL=$2
      shift 2
      ;;
    --topics-model)
      [[ $# -ge 2 ]] || usage_err "--topics-model needs a directory"
      TOPICS_MODEL=$2
      shift 2
      ;;
    --shadow-model)
      [[ $# -ge 2 ]] || usage_err "--shadow-model needs a directory"
      SHADOW_MODEL=$2
      shift 2
      ;;
    --sbom)
      [[ $# -ge 2 ]] || usage_err "--sbom needs a file"
      SBOMS+=("$2")
      shift 2
      ;;
    --signature)
      [[ $# -ge 2 ]] || usage_err "--signature needs a file"
      SIGNATURES+=("$2")
      shift 2
      ;;
    --dry-run)
      DRY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      usage_err "unknown option: $1"
      ;;
    *)
      if [[ -z "$VERSION" ]]; then
        VERSION=$1
        shift
      else
        usage_err "unexpected argument: $1"
      fi
      ;;
  esac
done

[[ -n "$VERSION" ]] || usage_err "a version tag is required"
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || usage_err "version tag has characters that are not safe in a file name"
[[ -f "$COMPOSE" ]] || die "compose file not found: $COMPOSE"
[[ -f "$POLICY" ]] || die "policy not found: $POLICY"

if [[ -z "$OUTPUT" ]]; then
  OUTPUT="$PWD/tamga-airgap-${VERSION}.tar.gz"
fi

image_tag() {
  local ref=${1%@*} after
  if [[ "$ref" == *:* ]]; then
    after=${ref##*:}
    if [[ "$after" == */* ]]; then
      printf '%s\n' "latest"
    else
      printf '%s\n' "$after"
    fi
  else
    printf '%s\n' "latest"
  fi
}

plan() {
  cat <<EOF
airgap bundle $VERSION
output: $OUTPUT
compose file: $COMPOSE
project name: $PROJECT_NAME
profiles: full classifier
would run: docker compose --project-name $PROJECT_NAME --profile full --profile classifier -f $COMPOSE config --images
would run: docker compose --project-name $PROJECT_NAME --profile full --profile classifier -f $COMPOSE build
would run: docker compose --project-name $PROJECT_NAME --profile full --profile classifier -f $COMPOSE pull --ignore-buildable
would docker save each image that list prints
include: deploy/ (tracked files; no .env file)
include: scripts/airgap/install.sh and tarlib.py
include: migrations under deploy/migrations/
include: policy $POLICY -> proxy/tamga-policy.yaml
include: $ROOT/.env.example -> .env.example when that file exists
EOF
  if [[ -n "$CLASSIFIER_MODEL" ]]; then
    echo "include: classifier model $CLASSIFIER_MODEL -> models/prompt-injection-guard-small/ (used in place of the one in the classifier image)"
  else
    echo "classifier model: the one in the classifier image"
  fi
  if [[ -n "$TOPICS_MODEL" ]]; then
    echo "include: topics model $TOPICS_MODEL -> models/mdeberta-nli/"
  fi
  if [[ -n "$SHADOW_MODEL" ]]; then
    echo "include: shadow model $SHADOW_MODEL -> models/shadow/"
  fi
  local path
  for path in "${SBOMS[@]+"${SBOMS[@]}"}"; do
    echo "include: sbom $path -> attestations/sbom/"
  done
  for path in "${SIGNATURES[@]+"${SIGNATURES[@]}"}"; do
    echo "include: signature $path -> attestations/signatures/"
  done
  echo "write: manifest.json (image, tag, id, size)"
  echo "write: SHA256SUMS"
  echo "archive: $OUTPUT"
}

if [[ "$DRY" -eq 1 ]]; then
  plan
  exit 0
fi

command -v docker >/dev/null 2>&1 || die "docker is not on PATH"
PY=$(pick_python) || die "python 3.9 or later is required"
for path in "$CLASSIFIER_MODEL" "$TOPICS_MODEL" "$SHADOW_MODEL"; do
  [[ -z "$path" ]] && continue
  [[ -d "$path" ]] || die "model directory not found: $path"
done
for path in "${SBOMS[@]+"${SBOMS[@]}"}" "${SIGNATURES[@]+"${SIGNATURES[@]}"}"; do
  [[ -f "$path" ]] || die "file not found: $path"
done

# The built images are whatever this checkout holds, so a bundle named after a
# tag has to be made from that tag.
if tagged=$(git -C "$ROOT" rev-parse -q --verify "refs/tags/$VERSION^{commit}" 2>/dev/null); then
  [[ "$tagged" == "$(git -C "$ROOT" rev-parse HEAD)" ]] || die "$VERSION is a tag and not what is checked out: git checkout $VERSION"
  git -C "$ROOT" diff --quiet HEAD -- || die "the checkout has changes that $VERSION does not"
fi

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

compose() {
  docker compose --project-name "$PROJECT_NAME" \
    --profile full --profile classifier \
    -f "$COMPOSE" "$@"
}

raw=$(cd "$ROOT" && compose config --images) || die "docker compose config --images failed"

declare -A seen=() pinned=()
images=()
while IFS= read -r line; do
  line=${line//$'\r'/}
  [[ -z "$line" ]] && continue
  # Compose pins third-party images by digest. docker load brings back a tag
  # and no digest, so the archive names them by tag and its ids are the pin.
  if [[ "$line" == *@sha256:* ]]; then
    pinned[${line%@*}]=$line
    line=${line%@*}
  fi
  [[ -n "${seen[$line]:-}" ]] && continue
  seen[$line]=1
  images+=("$line")
done <<< "$raw"
[[ ${#images[@]} -gt 0 ]] || die "docker compose config --images printed no images"

(cd "$ROOT" && compose build) || die "docker compose build failed"
(cd "$ROOT" && compose pull --ignore-buildable) || die "docker compose pull failed"

mkdir -p "$STAGE/images"
TSV="$STAGE/images.tsv"
: > "$TSV"
declare -A used_names=()
for image in "${images[@]}"; do
  [[ "$image" != *$'\t'* ]] || die "image name contains a tab: $image"
  if [[ -n "${pinned[$image]:-}" ]]; then
    docker tag "${pinned[$image]}" "$image" || die "docker tag failed for $image"
  fi
  tag=$(image_tag "$image")
  id=$(docker image inspect --format '{{.Id}}' "$image") || die "docker image inspect failed for $image"
  size=$(docker image inspect --format '{{.Size}}' "$image") || die "docker image inspect failed for $image"
  id=${id//$'\r'/}
  id=${id//$'\n'/}
  size=${size//$'\r'/}
  size=${size//$'\n'/}
  [[ -n "$id" && -n "$size" ]] || die "docker image inspect returned an empty id or size for $image"
  base=$(printf '%s' "$image" | tr '/:' '__')
  safe=$base
  n=1
  while [[ -n "${used_names[$safe]:-}" ]]; do
    n=$((n + 1))
    safe="${base}_${n}"
  done
  used_names[$safe]=1
  archive_rel="images/${safe}.tar"
  docker save -o "$STAGE/$archive_rel" "$image" || die "docker save failed for $image"
  printf '%s\t%s\t%s\t%s\t%s\n' "$image" "$tag" "$id" "$size" "$archive_rel" >> "$TSV"
done

# In a git checkout only tracked files are packed: a certificate, a dump or a
# local override that lies in deploy/ is not for another machine.
if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git -C "$ROOT" ls-files -z deploy | while IFS= read -r -d '' path; do
    case "${path##*/}" in
      .env.example) ;;
      .env|.env.*) continue ;;
    esac
    [[ -f "$ROOT/$path" && ! -L "$ROOT/$path" ]] || continue
    mkdir -p "$STAGE/$(dirname "$path")"
    cp "$ROOT/$path" "$STAGE/$path"
  done
else
  "$PY" "$TARLIB" copy-tree "$ROOT/deploy" "$STAGE/deploy"
fi
[[ -f "$STAGE/deploy/docker-compose.yml" ]] || die "the archive has no deploy/docker-compose.yml"
sed -E 's/^([[:space:]]*image:[[:space:]]*[^[:space:]@]+)@sha256:[0-9a-f]{64}/\1/' \
  "$STAGE/deploy/docker-compose.yml" > "$STAGE/compose.tmp"
mv "$STAGE/compose.tmp" "$STAGE/deploy/docker-compose.yml"
for path in install.sh tarlib.py; do
  "$PY" "$TARLIB" copy-file "$SCRIPT_DIR/$path" "$STAGE/scripts/airgap/$path"
done
"$PY" "$TARLIB" copy-file "$POLICY" "$STAGE/proxy/tamga-policy.yaml"
if [[ -f "$ROOT/.env.example" ]]; then
  "$PY" "$TARLIB" copy-file "$ROOT/.env.example" "$STAGE/.env.example"
fi
if [[ -n "$CLASSIFIER_MODEL" ]]; then
  "$PY" "$TARLIB" copy-tree "$CLASSIFIER_MODEL" "$STAGE/models/prompt-injection-guard-small"
fi
if [[ -n "$TOPICS_MODEL" ]]; then
  "$PY" "$TARLIB" copy-tree "$TOPICS_MODEL" "$STAGE/models/mdeberta-nli"
fi
if [[ -n "$SHADOW_MODEL" ]]; then
  "$PY" "$TARLIB" copy-tree "$SHADOW_MODEL" "$STAGE/models/shadow"
fi

copy_named() {
  local kind=$1 dest_dir=$2
  shift 2
  local path base n=0
  for path in "$@"; do
    base=$(basename "$path")
    n=$((n + 1))
    if [[ -e "$STAGE/$dest_dir/$base" ]]; then
      base="${n}-${base}"
    fi
    "$PY" "$TARLIB" copy-file "$path" "$STAGE/$dest_dir/$base"
  done
}
if [[ ${#SBOMS[@]} -gt 0 ]]; then
  copy_named sbom "attestations/sbom" "${SBOMS[@]}"
fi
if [[ ${#SIGNATURES[@]} -gt 0 ]]; then
  copy_named signature "attestations/signatures" "${SIGNATURES[@]}"
fi

"$PY" "$TARLIB" manifest "$TSV" "$STAGE/manifest.json" "$VERSION"
rm -f "$TSV"
"$PY" "$TARLIB" seal "$STAGE" "$OUTPUT"
echo "wrote $OUTPUT"
