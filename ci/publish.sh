#!/usr/bin/env bash
# Publish dist/ from ci/release.sh to the xone.sh download bucket and to Docker Hub.
#
#   [XONE_PUBLISH_KEY_ID=<key id>] ci/publish.sh v0.2.11 [--dry-run] [--skip-docker] [--skip-r2]
#   ci/publish.sh --probe-r2
#
# Publishes dist/ exactly as ci/release.sh wrote and signed it; nothing in dist/ is written or
# changed. First it checks `sha256sum -c SHA256SUMS` and `minisign -V` of SHA256SUMS.minisig with
# the one pinned release key with the id XONE_PUBLISH_KEY_ID (default 0284F88EE0FDBA19, the key file is found
# under keys/ by its own id; never the backup key, and no second signature) and stops if either fails, or if
# the signed trusted comment and the provenance name different commits, or if the provenance commit is not on the
# public repository (a read-only git ls-remote; not made in a --dry-run), or if dist/ is a ci/release.sh dry run
# (DRY-RUN-NOT-FOR-RELEASE), or if SHA256SUMS does not list the CBOM xone-<ver>.cbom.json. Then it
# uploads every file listed in SHA256SUMS (tarballs, packages, raw installer binaries, SBOM, CBOM, provenance), SHA256SUMS, SHA256SUMS.minisig and a latest.json made
# from SHA256SUMS in a temp directory, to r2://$R2_BUCKET/xone/v<ver>/ (served as
# https://dl.xone.sh/...), then builds and pushes docker.io/xonesh/xone:<ver> (and :latest for a
# non-pre-release image that has both platforms; never a commit-SHA tag; the commit is the
# org.opencontainers.image.revision label, taken from the provenance in SHA256SUMS: the public commit) for XONE_DOCKER_PLATFORMS (default linux/amd64,linux/arm64)
# and checks every platform asked for with imagetools inspect. XONE_DOCKER_LATEST=0 never moves :latest.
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
case ",$PLATFORMS," in *,linux/amd64,*) ;; *) die "XONE_DOCKER_PLATFORMS must include linux/amd64";; esac
for pl in ${PLATFORMS//,/ }; do case "$pl" in linux/amd64|linux/arm64) ;; *) die "XONE_DOCKER_PLATFORMS: unknown platform $pl";; esac; done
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

# The output of a test-mode build (XONE_RELEASE_TEST_MODE, ci/test-release.sh) is never published.
[ ! -e "$DIST/TEST-MODE-NOT-FOR-RELEASE" ] || die "$DIST is the output of a test-mode build (TEST-MODE-NOT-FOR-RELEASE): not a release"

# dist/ is published exactly as ci/release.sh wrote and signed it: this script writes nothing
# into it. SHA256SUMS must verify against the files, and SHA256SUMS.minisig against the one
# pinned release key; anything else stops the publish.
[ -f "$DIST/SHA256SUMS" ] || die "SHA256SUMS does not verify: $DIST/SHA256SUMS is missing"
mapfile -t sum_files < <(awk 'NF {print $2}' "$DIST/SHA256SUMS")
[ ${#sum_files[@]} -gt 0 ] || die "SHA256SUMS does not verify: it lists no files"
for f in "${sum_files[@]}"; do
  [[ "$f" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || die "SHA256SUMS does not verify: '$f' is not a plain file name"
done
# Every release ships a CBOM; a dist/ whose SHA256SUMS does not cover it is not published.
printf '%s\n' "${sum_files[@]}" | grep -qxF "xone-$VERSION.cbom.json" \
  || die "SHA256SUMS does not list xone-$VERSION.cbom.json (the release CBOM from ci/release.sh)"
(cd "$DIST" && sha256sum --strict --quiet -c SHA256SUMS >/dev/null 2>&1) \
  || die "SHA256SUMS does not verify against the files in $DIST"
# One explicit signer per release, pinned by key id. XONE_PUBLISH_KEY_ID names the minisign key id that
# SHA256SUMS.minisig must verify against; the default is 0284F88EE0FDBA19, the key that signs v0.2.20. The key
# is read from the pinned release public keys under keys/ (xone-release-2026-v1.minisign.pub and
# xone-release.minisign.pub): the one file whose own key id equals XONE_PUBLISH_KEY_ID. The backup key
# (FBDFDB52E30E8421) is never accepted, exactly one key is checked, and a later release changes the id on
# purpose.
KEY_ID="${XONE_PUBLISH_KEY_ID:-0284F88EE0FDBA19}"
[[ "$KEY_ID" =~ ^[0-9A-F]{16}$ ]] || die "XONE_PUBLISH_KEY_ID must be 16 upper-case hex digits"
[ "$KEY_ID" != FBDFDB52E30E8421 ] || die "XONE_PUBLISH_KEY_ID is the backup key: the backup key never signs a release"
KEY_FILE=""
for cand in keys/xone-release-2026-v1.minisign.pub keys/xone-release.minisign.pub; do
  [ -f "$cand" ] || continue
  cid=$(python3 -I ci/key-id.py pub "$cand") || die "SHA256SUMS.minisig does not verify: $cand is not a minisign public key"
  [ "$cid" = FBDFDB52E30E8421 ] && continue
  if [ "$cid" = "$KEY_ID" ]; then KEY_FILE=$cand; break; fi
done
[ -n "$KEY_FILE" ] || die "SHA256SUMS.minisig does not verify: no pinned release key under keys/ has the key id $KEY_ID"
PUB=$(grep -v '^untrusted comment:' "$KEY_FILE" | head -n1 | tr -d '[:space:]')
if [ -f keys/xone-release.minisign.backup.pub ]; then
  backup=$(grep -v '^untrusted comment:' keys/xone-release.minisign.backup.pub | head -n1 | tr -d '[:space:]')
  [ "$PUB" != "$backup" ] || die "the pinned release key $KEY_FILE equals the backup key: the backup key never signs a release"
fi
[ -z "${XONE_MINISIGN_PUBKEY:-}" ] || [ "$XONE_MINISIGN_PUBKEY" = "$PUB" ] \
  || die "SHA256SUMS.minisig does not verify: XONE_MINISIGN_PUBKEY differs from the pinned key $KEY_ID"
[ -f "$DIST/SHA256SUMS.minisig" ] || die "SHA256SUMS.minisig does not verify: it is missing (an unsigned dist/ is not published)"
[ ! -e "$DIST/SHA256SUMS.v2.minisig" ] || die "$DIST has SHA256SUMS.v2.minisig: a release is signed by one pinned key only"
sig_id=$(python3 -I ci/key-id.py sig "$DIST/SHA256SUMS.minisig") || die "SHA256SUMS.minisig does not verify: it is not a minisign signature"
[ "$sig_id" = "$KEY_ID" ] || die "SHA256SUMS.minisig does not verify with the pinned release key: it is by key $sig_id, not $KEY_ID"
need_cmd minisign
minisign -V -q -p "$KEY_FILE" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" >/dev/null 2>&1 \
  || die "SHA256SUMS.minisig does not verify with the pinned release key ($KEY_ID)"
# The public commit: the image revision label is the commit in the provenance, which is listed in the
# verified SHA256SUMS. It is never the HEAD of the checkout this script runs in (that can be private).
prov="xone-$VERSION.provenance.json"
printf '%s\n' "${sum_files[@]}" | grep -qxF "$prov" || die "SHA256SUMS does not list $prov (the release provenance)"
REVISION=$(python3 -I - "$DIST/$prov" "$TAG" <<'PY'
import json, re, sys
try:
    p = json.load(open(sys.argv[1]))
    deps = p["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"]
    assert p["xone:tag"] == sys.argv[2] and p["xone:commit"] == deps and re.fullmatch(r"[0-9a-f]{40}", deps)
except Exception:
    sys.exit(1)
if "xone:testMode" in p:
    sys.exit(3)
print(deps)
PY
) || { rc=$?; [ "$rc" != 3 ] || die "$prov is from a test-mode build (xone:testMode): not a release"; die "$prov has no consistent 40-hex public commit (gitCommit, xone:commit, xone:tag)"; }
[ -z "${XONE_PUBLIC_SHA:-}" ] || [ "$XONE_PUBLIC_SHA" = "$REVISION" ] || die "XONE_PUBLIC_SHA differs from the commit in $prov"
# The signed trusted comment names the commit too (ci/release.sh writes "xone vX.Y.Z commit <sha> file:SHA256SUMS");
# the signature verified above covers it, so it must name the same public commit as the provenance.
tc=$(grep -m1 '^trusted comment:' "$DIST/SHA256SUMS.minisig" || true)
tc_commit=$(sed -n 's/.*[[:space:]]commit \([0-9a-f]\{40\}\)\([[:space:]].*\)\{0,1\}$/\1/p' <<<"$tc")
[ -n "$tc_commit" ] || die "the signed trusted comment of SHA256SUMS.minisig names no 40-hex commit"
[ "$tc_commit" = "$REVISION" ] || die "the signed trusted comment commit differs from the commit in $prov"
echo "publish: SHA256SUMS and SHA256SUMS.minisig verify with key $KEY_ID (${#sum_files[@]} files); public commit ${REVISION:0:8}"

# The commit must already be public. Read-only: git ls-remote of the public repository, never a push. It fails
# closed: a network error, an empty answer or a missing commit stops the publish. There is no override. A dry
# run does not touch the network, so it only says that the check was not made.
PUBLIC_REPO=https://github.com/xOneSH/xone-rs
# Self-test only: ci/test-release.sh points the public repository at a local bare repository or an unreachable URL
# to drive this real check. It is honoured only with XONE_PUBLISH_SELFTEST=1 and --skip-r2 --skip-docker, so a
# publish that uploads anything can never use it.
if [ -n "${XONE_PUBLIC_REPO_URL:-}" ]; then
  [ "${XONE_PUBLISH_SELFTEST:-}" = 1 ] && [ "$SKIP_R2" = 1 ] && [ "$SKIP_DOCKER" = 1 ] \
    || die "XONE_PUBLIC_REPO_URL is a self-test override: it needs XONE_PUBLISH_SELFTEST=1 with --skip-r2 --skip-docker, and is refused for a publish"
  PUBLIC_REPO=$XONE_PUBLIC_REPO_URL
  echo "publish: SELFTEST: the public repository is read from $PUBLIC_REPO; nothing is uploaded or pushed"
fi
if [ "$DRY" = 1 ]; then
  echo "publish: dry-run: the public-commit check (git ls-remote $PUBLIC_REPO) is not made in a dry run"
else
  need_cmd git
  # The read ignores every ambient git setting (global, system and environment config, and any repository config
  # of the checkout), so no insteadOf can redirect it to a repository that is not the public one.
  lsdir=$(mktemp -d)
  refs=$(cd "$lsdir" && env -u GIT_DIR -u GIT_WORK_TREE -u GIT_CONFIG -u GIT_CONFIG_PARAMETERS \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_COUNT=0 GIT_TERMINAL_PROMPT=0 \
      timeout 60 git ls-remote "$PUBLIC_REPO" 'refs/heads/*' 'refs/tags/*' 2>/dev/null) \
    || die "cannot read the public repository to check that commit ${REVISION:0:8} is public (network error): nothing is published"
  [ -n "$refs" ] || die "the public repository answered with no refs: nothing is published"
  awk -v c="$REVISION" '$1 == c { f = 1 } END { exit !f }' <<<"$refs" \
    || die "commit ${REVISION:0:8} is not a branch tip or tag on the public repository: push the public snapshot and tag first; nothing is published"
  echo "publish: commit ${REVISION:0:8} is on the public repository"
fi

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
  # XONE_DOCKER_LATEST=auto (default): latest for a non-pre-release whose image has both linux/amd64 and
  # linux/arm64, so an amd64-only image never replaces a multi-arch latest. 1 forces it, 0 never moves it.
  tags=(-t "$IMAGE:$VERSION")
  case "${XONE_DOCKER_LATEST:-auto}" in
    auto) case ",$PLATFORMS," in *,linux/arm64,*) want_latest=1;; *) want_latest=0;; esac;;   # amd64 is always in the list
    1) want_latest=1;;
    0) want_latest=0;;
    *) die "XONE_DOCKER_LATEST must be auto, 1 or 0";;
  esac
  if [[ "$VERSION" != *-* ]] && [ "$want_latest" = 1 ]; then
    tags+=(-t "$IMAGE:latest")
  else
    echo "publish: $IMAGE:latest is not moved (only $IMAGE:$VERSION is pushed)"
  fi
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
    # every platform asked for must be in the pushed index (XONE_DOCKER_PLATFORMS=linux/amd64 for an amd64-only image)
    IFS=, read -r -a want_platforms <<< "$PLATFORMS"
    for pl in "${want_platforms[@]}"; do
      echo "$out" | grep -q "$pl" || die "$IMAGE:$VERSION is missing $pl"
    done
    echo "publish: $IMAGE:$VERSION has $PLATFORMS"
  fi
fi

if [ "$DRY" = 1 ]; then
  echo "publish: dry-run complete for $TAG"
else
  echo "publish: complete for $TAG"
fi
