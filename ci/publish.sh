#!/usr/bin/env bash
# Publish dist/ from ci/release.sh to the xone.sh download bucket and to Docker Hub (#3031).
#
#   [XONE_UNSIGNED=1] ci/publish.sh v0.2.8 [--dry-run] [--skip-docker] [--skip-r2]
#   ci/publish.sh --probe-r2
#
# Adds raw installer binaries (xone-rs-v<ver>-linux-amd64, -linux-arm64, and
# -darwin-arm64 when that tarball is present), SHA256SUMS and latest.json,
# uploads them to r2://$R2_BUCKET/xone/v<ver>/ (served as https://dl.xone.sh/...),
# then builds and pushes docker.io/xonesh/xone:<ver> and :latest for
# linux/amd64,linux/arm64 and checks both platforms with imagetools inspect.
#
# Credentials are read from the environment, never from the repository:
#   R2_BUCKET  R2_ENDPOINT  R2_ACCESS_KEY_ID  R2_SECRET_ACCESS_KEY
#   DOCKERHUB_USERNAME  DOCKERHUB_TOKEN
# CLOUDFLARE_API_TOKEN is accepted only as a wrangler fallback when the R2 S3
# keys are unset (see docs/ops/release.md).
#
# Until the release signing key exists (#2680), set XONE_UNSIGNED=1: SHA256SUMS
# is written, SHA256SUMS.sig is not uploaded, and a warning is printed.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
die() { echo "publish: $*" >&2; exit 1; }
warn() { echo "publish: WARNING: $*" >&2; }

DRY=0
SKIP_DOCKER=0
SKIP_R2=0
PROBE=0
VERSION_ARG=""
IMAGE="${XONE_DOCKER_IMAGE:-docker.io/xonesh/xone}"
PLATFORMS="${XONE_DOCKER_PLATFORMS:-linux/amd64,linux/arm64}"
DIST="${XONE_DIST:-$root/dist}"

usage() {
  sed -n '2,22p' "$0" | sed 's/^# \?//'
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --skip-docker) SKIP_DOCKER=1; shift ;;
    --skip-r2) SKIP_R2=1; shift ;;
    --probe-r2) PROBE=1; shift ;;
    -h|--help) usage ;;
    --) shift; break ;;
    -*) die "unknown flag $1" ;;
    *)
      [ -z "$VERSION_ARG" ] || die "unexpected argument $1"
      VERSION_ARG=$1
      shift
      ;;
  esac
done

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "$1 is not on PATH"; }

r2_put() { # r2_put <key> <file>
  python3 -I "$root/ci/r2_object.py" put "$1" "$2"
}

r2_delete() { # r2_delete <key>
  python3 -I "$root/ci/r2_object.py" delete "$1"
}

if [ "$PROBE" = 1 ]; then
  [ -z "$VERSION_ARG" ] || die "--probe-r2 takes no version"
  need_cmd python3
  id=$(python3 -I -c 'import uuid;print(uuid.uuid4().hex[:12])')
  key="xone/_dryrun-${id}/ping.txt"
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  printf 'xone publish r2 probe %s\n' "$id" > "$tmp"
  r2_put "$key" "$tmp"
  r2_delete "$key"
  echo "publish: r2 probe ok (uploaded and deleted $key)"
  exit 0
fi

[ -n "$VERSION_ARG" ] || die "usage: ci/publish.sh vX.Y.Z [--dry-run] [--skip-docker] [--skip-r2]"
[[ "$VERSION_ARG" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "version $VERSION_ARG is not vMAJOR.MINOR.PATCH"
VERSION=${VERSION_ARG#v}
TAG=v$VERSION
PREFIX="xone/$TAG"

[ -d "$DIST" ] || die "dist directory $DIST is missing (run ci/release.sh first)"

# Map a musl/darwin tarball to the installer platform name.
raw_name_for() { # raw_name_for <tarball-basename>
  local base=$1
  case "$base" in
    "xone-$VERSION-linux-x86_64-musl.tar.gz") echo "xone-rs-$TAG-linux-amd64" ;;
    "xone-$VERSION-linux-aarch64-musl.tar.gz") echo "xone-rs-$TAG-linux-arm64" ;;
    "xone-$VERSION-darwin-arm64.tar.gz") echo "xone-rs-$TAG-darwin-arm64" ;;
    *) echo "" ;;
  esac
}

extract_raw() { # extract_raw <tarball> <out>
  local tarball=$1 out=$2 tmp bin
  tmp=$(mktemp -d)
  tar -xzf "$tarball" -C "$tmp"
  bin=$(find "$tmp" -type f -name xone | head -n 1)
  if [ -z "$bin" ] || [ ! -f "$bin" ]; then
    die "no xone binary in $tarball"
  fi
  install -m755 "$bin" "$out"
  rm -rf "$tmp"
}

UNSIGNED="${XONE_UNSIGNED:-}"
if [ -f "$DIST/SHA256SUMS.sig" ] && [ "$UNSIGNED" != 1 ]; then
  if [ -n "${XONE_RELEASE_KEY:-}" ]; then
    warn "will rewrite SHA256SUMS to include raw binaries and re-sign with XONE_RELEASE_KEY"
  else
    die "SHA256SUMS.sig is present; rewriting SHA256SUMS would stale it. Set XONE_UNSIGNED=1 until #2680, or set XONE_RELEASE_KEY to re-sign"
  fi
fi
if [ "$UNSIGNED" = 1 ]; then
  warn "XONE_UNSIGNED=1: SHA256SUMS will be published without SHA256SUMS.sig (#2680)"
fi

required=(
  "xone-$VERSION-linux-x86_64-musl.tar.gz"
  "xone-$VERSION-linux-aarch64-musl.tar.gz"
)
for f in "${required[@]}"; do
  [ -f "$DIST/$f" ] || die "missing $DIST/$f"
done

# Optional darwin tarball from ci/release-macos.sh.
optional=(
  "xone-$VERSION-darwin-arm64.tar.gz"
)

raw_files=()
for f in "${required[@]}" "${optional[@]}"; do
  [ -f "$DIST/$f" ] || continue
  raw=$(raw_name_for "$f")
  [ -n "$raw" ] || continue
  extract_raw "$DIST/$f" "$DIST/$raw"
  raw_files+=("$raw")
done
[ ${#raw_files[@]} -ge 2 ] || die "expected linux-amd64 and linux-arm64 raw binaries"

# Keep existing hashes honest, then rewrite SHA256SUMS to include the raw files.
if [ -f "$DIST/SHA256SUMS" ]; then
  # Only check rows whose files still exist; ignore rows we are about to add.
  (cd "$DIST" && awk '{print $2}' SHA256SUMS | while read -r name; do
    [ -n "$name" ] || continue
    [ -f "$name" ] || continue
    grep -E "  ${name}$" SHA256SUMS | sha256sum -c - >/dev/null
  done) || die "existing SHA256SUMS does not match the files in $DIST"
fi

# Files listed in SHA256SUMS: every regular file except latest.json, the
# signature, and buildx metadata.
mapfile -t sum_files < <(cd "$DIST" && find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort | grep -Ev '^(latest\.json|SHA256SUMS|SHA256SUMS\.sig|image-metadata\.json)$')
[ ${#sum_files[@]} -gt 0 ] || die "no files to checksum in $DIST"
(cd "$DIST" && sha256sum "${sum_files[@]}" > SHA256SUMS)

if [ "$UNSIGNED" = 1 ]; then
  rm -f "$DIST/SHA256SUMS.sig"
elif [ -n "${XONE_RELEASE_KEY:-}" ]; then
  need_cmd gpg
  gpg --batch --yes --local-user "$XONE_RELEASE_KEY" --detach-sign -o "$DIST/SHA256SUMS.sig" "$DIST/SHA256SUMS"
  gpg --batch --verify "$DIST/SHA256SUMS.sig" "$DIST/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS.sig does not verify"
fi

# latest.json: version, files and sha256. Built from SHA256SUMS.
python3 -I - "$DIST" "$VERSION" "$TAG" << 'PY'
import json, sys
from pathlib import Path
dist, version, tag = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
files = []
for line in (dist / "SHA256SUMS").read_text().splitlines():
    if not line.strip():
        continue
    digest, name = line.split(None, 1)
    files.append({"name": name, "sha256": digest})
payload = {
    "version": version,
    "tag": tag,
    "base": f"https://dl.xone.sh/xone/{tag}",
    "files": files,
}
(dist / "latest.json").write_text(json.dumps(payload, indent=2) + "\n")
PY

upload_list=("${sum_files[@]}" SHA256SUMS latest.json)
if [ -f "$DIST/SHA256SUMS.sig" ]; then
  upload_list+=(SHA256SUMS.sig)
fi

echo "publish: prepared ${#raw_files[@]} raw binaries and ${#upload_list[@]} objects under $PREFIX"
for f in "${upload_list[@]}"; do
  echo "  $PREFIX/$f"
done

if [ "$SKIP_R2" != 1 ]; then
  if [ "$DRY" = 1 ]; then
    echo "publish: dry-run: skip R2 upload to s3://\$R2_BUCKET/$PREFIX/"
  else
    [ -n "${R2_BUCKET:-}" ] || die "R2_BUCKET is not set"
    [ -n "${R2_ENDPOINT:-}" ] || die "R2_ENDPOINT is not set"
    [ -n "${R2_ACCESS_KEY_ID:-}" ] || die "R2_ACCESS_KEY_ID is not set"
    [ -n "${R2_SECRET_ACCESS_KEY:-}" ] || die "R2_SECRET_ACCESS_KEY is not set"
    need_cmd python3
    for f in "${upload_list[@]}"; do
      r2_put "$PREFIX/$f" "$DIST/$f"
    done
    echo "publish: uploaded ${#upload_list[@]} objects to s3://$R2_BUCKET/$PREFIX/"
  fi
fi

if [ "$SKIP_DOCKER" != 1 ]; then
  tags=(-t "$IMAGE:$VERSION")
  if [[ "$VERSION" != *-* ]]; then
    tags+=(-t "$IMAGE:latest")
  fi
  if [ "$DRY" = 1 ]; then
    echo "publish: dry-run: skip docker buildx build --platform $PLATFORMS -f Dockerfile --build-arg VERSION=$VERSION ${tags[*]} --push dist"
  else
    need_cmd docker
    if [ -n "${DOCKERHUB_TOKEN:-}" ]; then
      [ -n "${DOCKERHUB_USERNAME:-}" ] || die "DOCKERHUB_TOKEN is set but DOCKERHUB_USERNAME is not"
      # login from env; do not print the token
      printf '%s\n' "$DOCKERHUB_TOKEN" | docker login docker.io -u "$DOCKERHUB_USERNAME" --password-stdin >/dev/null
    fi
    docker buildx build --platform "$PLATFORMS" -f Dockerfile --build-arg VERSION="$VERSION" \
      "${tags[@]}" --metadata-file "$DIST/image-metadata.json" --push "$DIST"
    out=$(docker buildx imagetools inspect "$IMAGE:$VERSION")
    echo "$out"
    echo "$out" | grep -q "linux/amd64" || die "$IMAGE:$VERSION is missing linux/amd64"
    echo "$out" | grep -q "linux/arm64" || die "$IMAGE:$VERSION is missing linux/arm64"
    echo "publish: $IMAGE:$VERSION has linux/amd64 and linux/arm64"
  fi
fi

if [ "$DRY" = 1 ]; then
  echo "publish: dry-run complete for $TAG"
else
  echo "publish: complete for $TAG"
fi
