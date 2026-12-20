#!/usr/bin/env bash
# Build and check the release image from a dist/ directory. Nothing is pushed here: a push is
# ci/publish.sh (or .github/workflows/docker.yml) on the owner's go.
#
#   ci/build-image.sh [--dist DIR] [--version X.Y.Z] [--revision SHA] [--platforms LIST] [--out FILE] [--keep-builder]
#
#   --dist        directory with xone-<ver>-linux-<arch>-musl.tar.gz and SHA256SUMS (default dist/)
#   --version     release version (default: the workspace version in Cargo.toml)
#   --revision    public commit of the release tag, for the revision label (default: XONE_PUBLIC_SHA; one of them
#                 is required, a private HEAD is never the default)
#   --platforms   default: linux/amd64 and linux/arm64 for which DIST has a tarball
#   --out         OCI archive of the image index (default DIST/../xone-<ver>.oci.tar, outside DIST)
#
# 1. Each tarball for a platform must match SHA256SUMS (the Dockerfile checks it again).
# 2. docker buildx builds one OCI index for all platforms into --out, with the
#    org.opencontainers.image.revision label of the public commit; no QEMU is needed (the final stage only copies).
# 3. The index must list every platform, each image config and its /opt/xone/xone binary must
#    have that architecture, a non-root user, the xOneSH vendor, url and licence labels, and no source label.
# 4. The host platform's image is loaded as xone:<ver> and checked by ci/verify-image.sh
#    (--version stamp, non-root dev start that produces blocks).
# 5. The index digest is written to <out>.digest, and the push commands are printed, not run.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
die() { echo "build-image: $*" >&2; exit 1; }

DIST="$root/dist"
VERSION=$(python3 -I -c 'import tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
PLATFORMS=""
OUT=""
REVISION=""
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dist) DIST=$2; shift 2 ;;
    --version) VERSION=${2#v}; shift 2 ;;
    --revision) REVISION=$2; shift 2 ;;
    --platforms) PLATFORMS=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --keep-builder) KEEP=1; shift ;;
    --push) die "this script never pushes: use ci/publish.sh on the owner's go" ;;
    -h|--help) sed -n '2,21p' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "version $VERSION is not MAJOR.MINOR.PATCH"
DIST=$(realpath "$DIST")
[ -f "$DIST/SHA256SUMS" ] || die "$DIST/SHA256SUMS is missing"
OUT=${OUT:-$(dirname "$DIST")/xone-$VERSION.oci.tar}
case "$(realpath -m "$OUT")/" in "$DIST/"*) die "--out may not be inside $DIST (it is published unchanged)" ;; esac
{ command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; } || die "docker is not usable here"
docker buildx version >/dev/null 2>&1 || die "docker buildx is not installed"

arch_of() { case "$1" in linux/amd64) echo x86_64 ;; linux/arm64) echo aarch64 ;; *) return 1 ;; esac; }
if [ -z "$PLATFORMS" ]; then
  for p in linux/amd64 linux/arm64; do
    [ -f "$DIST/xone-$VERSION-linux-$(arch_of $p)-musl.tar.gz" ] && PLATFORMS="${PLATFORMS:+$PLATFORMS,}$p"
  done
  [ -n "$PLATFORMS" ] || die "$DIST has no xone-$VERSION-linux-*-musl.tar.gz"
fi
IFS=, read -ra plats <<< "$PLATFORMS"
for p in "${plats[@]}"; do
  a=$(arch_of "$p") || die "unsupported platform $p"
  t="xone-$VERSION-linux-$a-musl.tar.gz"
  [ -f "$DIST/$t" ] || die "$p: $DIST/$t is missing"
  (cd "$DIST" && grep " $t\$" SHA256SUMS | sha256sum --strict -c - >/dev/null) || die "$p: $t does not match SHA256SUMS"
done
echo "build-image: xone $VERSION for $PLATFORMS from $DIST"

# A docker-container builder can export a multi-platform index; the default docker driver cannot.
builder=xone-image-$$
docker buildx create --name "$builder" --driver docker-container >/dev/null
cleanup() { [ "$KEEP" = 1 ] || docker buildx rm "$builder" >/dev/null 2>&1 || true; }
trap cleanup EXIT

REVISION=${REVISION:-${XONE_PUBLIC_SHA:-}}
[ -n "$REVISION" ] || die "no revision: pass --revision <public commit> or set XONE_PUBLIC_SHA (the label is never taken from a checkout HEAD, which can be private)"
[[ "$REVISION" =~ ^[0-9a-f]{40}$ ]] || die "revision $REVISION is not a 40-hex commit"
meta="$OUT.metadata.json"
docker buildx build --builder "$builder" --platform "$PLATFORMS" -f Dockerfile \
  --build-arg VERSION="$VERSION" --build-arg REVISION="$REVISION" \
  -t "xone:$VERSION" --metadata-file "$meta" --output "type=oci,dest=$OUT" "$DIST"
digest=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$meta")
echo "$digest  xone-$VERSION.oci.tar" > "$OUT.digest"

# Check the index and every image config in the archive.
python3 -I - "$OUT" "$PLATFORMS" "$VERSION" << 'PY'
import json, sys, tarfile
path, plats, version = sys.argv[1], sys.argv[2].split(","), sys.argv[3]
tf = tarfile.open(path)
blob = lambda d: json.load(tf.extractfile("blobs/" + d.replace(":", "/")))
index = json.load(tf.extractfile("index.json"))
top = index["manifests"][0]
inner = blob(top["digest"]) if top["mediaType"].endswith("index.v1+json") or "manifest.list" in top["mediaType"] else {"manifests": [top]}
seen = {}
for m in inner["manifests"]:
    p = m.get("platform")
    if not p or p.get("architecture") == "unknown":
        continue  # attestation manifests
    seen[f'{p["os"]}/{p["architecture"]}'] = m
want_labels = {
    "org.opencontainers.image.vendor": "xOneSH",
    "org.opencontainers.image.url": "https://xone.sh",
    "org.opencontainers.image.licenses": "AGPL-3.0-or-later AND LGPL-3.0-or-later",
    "org.opencontainers.image.version": version,
}
err = []
for p in plats:
    before = len(err)
    if p not in seen:
        err.append(f"index has no {p}")
        continue
    cfg = blob(blob(seen[p]["digest"])["config"]["digest"])
    c = cfg.get("config", {})
    labels = c.get("Labels") or {}
    if f'{cfg["os"]}/{cfg["architecture"]}' != p:
        err.append(f"{p}: config says {cfg['os']}/{cfg['architecture']}")
    if c.get("User", "") in ("", "0", "root", "0:0"):
        err.append(f"{p}: runs as root")
    for k, v in want_labels.items():
        if labels.get(k) != v:
            err.append(f"{p}: label {k}={labels.get(k)!r}, want {v!r}")
    if "org.opencontainers.image.source" in labels:
        err.append(f"{p}: has a source label")
    # the binary in the image must be built for the platform it is listed under (ELF e_machine)
    want_machine = {"linux/amd64": 0x3E, "linux/arm64": 0xB7}[p]
    machine = None
    for layer in blob(seen[p]["digest"])["layers"]:
        lt = tarfile.open(fileobj=tf.extractfile("blobs/" + layer["digest"].replace(":", "/")))
        for name in ("opt/xone/xone", "./opt/xone/xone"):
            try:
                head = lt.extractfile(name).read(20)
            except KeyError:
                continue
            machine = int.from_bytes(head[18:20], "little")
    if machine != want_machine:
        err.append(f"{p}: /opt/xone/xone is ELF machine {machine!r}, want {want_machine:#x}")
    size = sum(l["size"] for l in blob(seen[p]["digest"])["layers"])
    if len(err) == before:
        print(f"build-image: {p} ok: user {c['User']}, {size/1e6:.1f} MB compressed, {seen[p]['digest']}")
if err:
    sys.exit("build-image: " + "; ".join(err))
PY

host=linux/$(docker info --format '{{.Architecture}}' | sed 's/x86_64/amd64/;s/aarch64/arm64/')
if [[ ",$PLATFORMS," == *",$host,"* ]]; then
  docker buildx build --builder "$builder" --platform "$host" -f Dockerfile \
    --build-arg VERSION="$VERSION" --build-arg REVISION="$REVISION" -t "xone:$VERSION" --load "$DIST" >/dev/null
  echo "build-image: loaded $host as xone:$VERSION ($(docker image inspect "xone:$VERSION" --format '{{.Size}}' | awk '{printf "%.1f MB", $1/1e6}') unpacked)"
  ci/verify-image.sh "xone:$VERSION" "$VERSION"
else
  echo "build-image: WARNING: $host is not in $PLATFORMS, ci/verify-image.sh not run" >&2
fi

cat << MSG
build-image: index digest $digest (in $OUT.digest), archive $OUT
build-image: nothing was pushed. On the owner's go, the push is one of:
  ci/publish.sh v$VERSION --skip-r2          # docker.io/xonesh/xone:$VERSION and :latest (needs DOCKERHUB_*)
  skopeo copy --all oci-archive:$OUT docker://<registry>/xone:$VERSION   # this exact index, same digest
MSG
