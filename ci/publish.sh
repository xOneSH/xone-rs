#!/usr/bin/env bash
# Publish dist/ from ci/release.sh to the xone.sh download bucket and to Docker Hub.
#
#   [XONE_MINISIGN_PUBKEY=<primary public key>] ci/publish.sh v0.2.11 [--dry-run] [--skip-docker] [--skip-r2]
#   ci/publish.sh --probe-r2
#
# Publishes dist/ exactly as ci/release.sh wrote and signed it; nothing in dist/ is written or
# changed. First it checks `sha256sum -c SHA256SUMS` and `minisign -V` of SHA256SUMS.minisig with
# the pinned primary public key (keys/xone-release.minisign.pub, or XONE_MINISIGN_PUBKEY until that
# file is published) and stops if either fails, or if dist/ is a ci/release.sh dry run
# (DRY-RUN-NOT-FOR-RELEASE). Then it uploads every file listed in SHA256SUMS (tarballs, packages,
# raw installer binaries, SBOM, provenance), SHA256SUMS, SHA256SUMS.minisig and a latest.json made
# from SHA256SUMS in a temp directory, to r2://$R2_BUCKET/xone/v<ver>/ (served as
# https://dl.xone.sh/...), then builds and pushes docker.io/xonesh/xone:<ver> and :latest (never a
# commit-SHA tag; the commit is the org.opencontainers.image.revision label) for
# linux/amd64,linux/arm64 and checks both platforms with imagetools inspect.
#
# Credentials are read from the environment, never from the repository:
#   R2_BUCKET  R2_ENDPOINT  R2_ACCESS_KEY_ID  R2_SECRET_ACCESS_KEY
#   DOCKERHUB_USERNAME  DOCKERHUB_TOKEN
# CLOUDFLARE_API_TOKEN is accepted only as a wrangler fallback when the R2 S3
# keys are unset (see docs/ops/release.md).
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

# A dry run of ci/release.sh is never published.
[ ! -e "$DIST/DRY-RUN-NOT-FOR-RELEASE" ] || die "$DIST is a ci/release.sh dry run (DRY-RUN-NOT-FOR-RELEASE): not a release"

# dist/ is published exactly as ci/release.sh wrote and signed it: this script writes nothing
# into it. SHA256SUMS must verify against the files, and SHA256SUMS.minisig against the pinned
# primary public key; anything else stops the publish.
[ -f "$DIST/SHA256SUMS" ] || die "SHA256SUMS does not verify: $DIST/SHA256SUMS is missing"
mapfile -t sum_files < <(awk 'NF {print $2}' "$DIST/SHA256SUMS")
[ ${#sum_files[@]} -gt 0 ] || die "SHA256SUMS does not verify: it lists no files"
for f in "${sum_files[@]}"; do
  [[ "$f" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || die "SHA256SUMS does not verify: '$f' is not a plain file name"
done
(cd "$DIST" && sha256sum --strict --quiet -c SHA256SUMS >/dev/null 2>&1) \
  || die "SHA256SUMS does not verify against the files in $DIST"
pinned=keys/xone-release.minisign.pub
if [ -f "$pinned" ]; then
  PUB=$(grep -v '^untrusted comment:' "$pinned" | head -n1 | tr -d '[:space:]')
  [ -z "${XONE_MINISIGN_PUBKEY:-}" ] || [ "$XONE_MINISIGN_PUBKEY" = "$PUB" ] \
    || die "SHA256SUMS.minisig does not verify: XONE_MINISIGN_PUBKEY differs from the pinned $pinned"
else
  PUB="${XONE_MINISIGN_PUBKEY:-}"
fi
[[ "$PUB" =~ ^[A-Za-z0-9+/]{56}$ ]] \
  || die "SHA256SUMS.minisig does not verify: no pinned primary public key ($pinned or XONE_MINISIGN_PUBKEY)"
[ -f "$DIST/SHA256SUMS.minisig" ] || die "SHA256SUMS.minisig does not verify: it is missing (an unsigned dist/ is not published)"
need_cmd minisign
minisign -V -q -P "$PUB" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" >/dev/null 2>&1 \
  || die "SHA256SUMS.minisig does not verify with the pinned primary public key"
echo "publish: SHA256SUMS and SHA256SUMS.minisig verify (${#sum_files[@]} files)"

# latest.json (derived from the signed SHA256SUMS) and the image metadata are written outside dist/.
meta=$(mktemp -d)
trap 'rm -rf "$meta"' EXIT
python3 -I - "$DIST/SHA256SUMS" "$VERSION" "$TAG" "$meta/latest.json" << 'PY'
import json, sys
sums, version, tag, out = sys.argv[1:]
files = []
for line in open(sums).read().splitlines():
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
open(out, "w").write(json.dumps(payload, indent=2) + "\n")
PY

# Upload order: the listed files, then SHA256SUMS and its signature, then latest.json last.
upload_list=("${sum_files[@]}" SHA256SUMS SHA256SUMS.minisig)
echo "publish: ${#upload_list[@]} objects from $DIST and latest.json under $PREFIX"
for f in "${upload_list[@]}" latest.json; do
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
    r2_put "$PREFIX/latest.json" "$meta/latest.json"
    echo "publish: uploaded $(( ${#upload_list[@]} + 1 )) objects to s3://$R2_BUCKET/$PREFIX/"
  fi
fi

if [ "$SKIP_DOCKER" != 1 ]; then
  # Version tag, plus latest for a non-pre-release. Never a commit-SHA tag: the commit is in the
  # org.opencontainers.image.revision label.
  tags=(-t "$IMAGE:$VERSION")
  if [[ "$VERSION" != *-* ]]; then
    tags+=(-t "$IMAGE:latest")
  fi
  REVISION=$(git rev-parse HEAD)
  if [ "$DRY" = 1 ]; then
    echo "publish: dry-run: skip docker buildx build --platform $PLATFORMS -f Dockerfile --build-arg VERSION=$VERSION --label org.opencontainers.image.revision=$REVISION ${tags[*]} --push dist"
  else
    need_cmd docker
    if [ -n "${DOCKERHUB_TOKEN:-}" ]; then
      [ -n "${DOCKERHUB_USERNAME:-}" ] || die "DOCKERHUB_TOKEN is set but DOCKERHUB_USERNAME is not"
      # login from env; do not print the token
      printf '%s\n' "$DOCKERHUB_TOKEN" | docker login docker.io -u "$DOCKERHUB_USERNAME" --password-stdin >/dev/null
    fi
    docker buildx build --platform "$PLATFORMS" -f Dockerfile --build-arg VERSION="$VERSION" \
      --label "org.opencontainers.image.revision=$REVISION" \
      "${tags[@]}" --metadata-file "$meta/image-metadata.json" --push "$DIST"
    echo "publish: image metadata (digest) in $meta/image-metadata.json:"
    cat "$meta/image-metadata.json"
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
