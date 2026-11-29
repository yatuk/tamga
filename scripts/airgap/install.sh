#!/usr/bin/env bash
# Install a Tamga air-gap archive on a machine with no registry access.
#
# SHA256SUMS is checked before the archive is unpacked, before docker load,
# and before the install directory is changed. A path that leaves the
# archive, or a link that does, is refused. An existing .env is not written.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TARLIB="$SCRIPT_DIR/tarlib.py"
PROJECT_NAME="tamga"

usage() {
  cat <<'EOF'
usage: scripts/airgap/install.sh ARCHIVE [--dest DIR]
         [--registry HOST] [--dry-run] [--verify-only]

Checks SHA256SUMS, refuses path traversal and links that leave the archive,
docker-loads the images, checks their ids against manifest.json, and prints
the compose command (--pull never --no-build). --registry retags and pushes
after the id check. --verify-only checks and stops. --dry-run checks and
prints the plan; it does not run docker or write the install directory.
An existing .env is never overwritten, and a .env inside the archive is not
installed.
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

ARCHIVE=""
DEST=""
REGISTRY=""
DRY=0
VERIFY_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest)
      [[ $# -ge 2 ]] || usage_err "--dest needs a directory"
      DEST=$2
      shift 2
      ;;
    --registry)
      [[ $# -ge 2 ]] || usage_err "--registry needs a registry host"
      REGISTRY=$2
      shift 2
      ;;
    --dry-run)
      DRY=1
      shift
      ;;
    --verify-only)
      VERIFY_ONLY=1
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
      if [[ -z "$ARCHIVE" ]]; then
        ARCHIVE=$1
        shift
      else
        usage_err "unexpected argument: $1"
      fi
      ;;
  esac
done

[[ -n "$ARCHIVE" ]] || usage_err "an archive path is required"
[[ -f "$ARCHIVE" ]] || die "archive not found: $ARCHIVE"
if [[ -n "$REGISTRY" ]]; then
  [[ "$REGISTRY" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*$ ]] || usage_err "registry host is not a host[:port][/path]"
  [[ "$REGISTRY" != *".."* ]] || usage_err "registry host must not contain .."
fi
if [[ "$DRY" -eq 0 && "$VERIFY_ONLY" -eq 0 && -z "$DEST" ]]; then
  usage_err "--dest is required unless --dry-run or --verify-only is set"
fi

PY=$(pick_python) || die "python 3.9 or later is required"

# Checksums, traversal, and escaping links. This is the first use of the
# archive. A failure stops before docker and before the install directory.
"$PY" "$TARLIB" verify "$ARCHIVE"

compose_line="docker compose --project-name $PROJECT_NAME --env-file .env -f deploy/docker-compose.yml --profile full --profile classifier up -d --pull never --no-build"

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  echo "verify-only: SHA256SUMS match; images were not loaded"
  exit 0
fi

if [[ "$DRY" -eq 1 ]]; then
  echo "dry-run: SHA256SUMS match"
  echo "would docker load each image in manifest.json and check its id"
  if [[ -n "$REGISTRY" ]]; then
    echo "would retag and push each image to $REGISTRY"
  fi
  if [[ -n "$DEST" ]]; then
    echo "would install files to $DEST without writing .env"
  fi
  echo "compose command (from the install directory):"
  echo "$compose_line"
  exit 0
fi

command -v docker >/dev/null 2>&1 || die "docker is not on PATH"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
"$PY" "$TARLIB" materialize "$ARCHIVE" "$WORK"

"$PY" "$TARLIB" list-images "$WORK/manifest.json" > "$WORK/images.tsv" || die "could not read manifest.json"
declare -a rows=()
while IFS= read -r line; do
  line=${line//$'\r'/}
  [[ -z "$line" ]] && continue
  rows+=("$line")
done < "$WORK/images.tsv"
[[ ${#rows[@]} -gt 0 ]] || die "manifest.json has no images"

loaded=0
for line in "${rows[@]}"; do
  IFS=$'\t' read -r image tag ids size archive_rel <<< "$line"
  [[ -n "$image" && -n "$ids" && -n "$archive_rel" ]] || die "manifest.json image record is incomplete"
  [[ -f "$WORK/$archive_rel" ]] || die "image archive missing from the bundle: $archive_rel"
  docker load -i "$WORK/$archive_rel" || die "docker load failed for $image"
  got=$(docker image inspect --format '{{.Id}}' "$image") || die "docker image inspect failed for $image"
  got=${got//$'\r'/}
  got=${got//$'\n'/}
  # Any of the ids this image can have: see _image_ids in tarlib.py.
  if [[ " $ids " != *" $got "* ]]; then
    echo "airgap: image id mismatch for $image: manifest $ids, docker $got" >&2
    exit 1
  fi
  loaded=$((loaded + 1))
  if [[ -n "$REGISTRY" ]]; then
    ref="${REGISTRY%/}/$image"
    docker tag "$image" "$ref" || die "docker tag failed for $image"
    docker push "$ref" || die "docker push failed for $ref"
    echo "pushed $ref"
  fi
done

# The images are in Docker now; the files stay in the archive.
rm -rf "$WORK/images" "$WORK/images.tsv"
"$PY" "$TARLIB" install-tree "$WORK" "$DEST"
echo "loaded $loaded images into docker; files are in $DEST"
echo "compose command (from the install directory):"
echo "$compose_line"
if [[ -f "$DEST/.env" ]]; then
  echo "left existing .env in place"
else
  echo "no .env was written; copy .env.example to .env and fill it in before the compose command"
fi
if [[ -n "$REGISTRY" ]]; then
  echo "loaded tags are the names Compose uses. Copies under $REGISTRY were pushed for other hosts."
  echo "On another host, docker pull and docker tag each copy back to the manifest image name, then run the compose command."
fi
