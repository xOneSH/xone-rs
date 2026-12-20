#!/usr/bin/env bash
# Release build. Run from a clean checkout of a tag on main:
#
#   XONE_MINISIGN_SECRET=<tmpdir>/minisign.key ci/release.sh
#
# Dry run without a key (scratch output only, never a release):
#
#   XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_DIST=<scratch dir outside dist/> ci/release.sh
#
# Writes dist/ (override with XONE_DIST):
#   xone-<version>-linux-<arch>-musl.tar.gz   one per target (default x86_64 and aarch64): static xone, run-xone.sh, xone@.service, bootnodes/, LICENSE, LICENSING.md, NOTICE, licenses/, completions/, xone.1
#   xone-<version>.cdx.json              SBOM (CycloneDX 1.5); cargo tree manifest if cargo-cyclonedx is missing
#   xone-<version>.cbom.json             CBOM (CycloneDX 1.7, ci/gen-cbom.py) for the cargo tree of every target in
#                                        XONE_TARGETS; refused on drift from ci/crypto-assets.toml; checked with
#                                        ci/validate-cbom.py when fastjsonschema is installed (PYTHON), else a warning
#   xone-<version>.provenance.json       in-toto statement, SLSA provenance v1 shaped
#   xone_<version>_<arch>.deb, xone-<version>.<arch>.rpm, repo/{apt,yum}   OS packages (ci/package.sh); the rpm needs nfpm
#   xone-rs-v<version>-linux-<amd64|arm64>   raw static binary per target (the same file as in its tarball), for the installer
#   xone-rs-v<version>-linux-<amd64|arm64>-pq   raw static binary per target built with --features pq-devnet,rlpx-pq
#                                        (XDC QNet, chain 5051; target/pq), same checks; no tarball, package or image
#   SHA256SUMS                           over every file above: the final list; ci/publish.sh uploads dist/ unchanged
#   SHA256SUMS.minisig                   minisign signature of SHA256SUMS by the pinned release key (XONE_PUBLISH_KEY_ID)
# Then xone:<version> is built from dist/ with docker (ci/build-image.sh: linux/amd64 + linux/arm64 index when buildx is
# installed) and checked by ci/verify-image.sh (XONE_BUILD_IMAGE=auto|1|0, see below).
#
# Signing (XONE_SIGN, default and only value `minisign`): SHA256SUMS is signed with the minisign secret key at
# XONE_MINISIGN_SECRET. The signing key is pinned by key id: XONE_PUBLISH_KEY_ID, default 0284F88EE0FDBA19, the
# key that signs v0.2.20. The pinned public key is the file under keys/ (xone-release-2026-v1.minisign.pub or
# xone-release.minisign.pub) whose own key id is that id, or XONE_MINISIGN_PUBKEY when its id is that id. The
# signature is written to a temporary file, its key id must equal XONE_PUBLISH_KEY_ID and it must verify with the
# pinned public key; only then is it moved to SHA256SUMS.minisig. The backup key (FBDFDB52E30E8421,
# keys/xone-release.minisign.backup.pub or XONE_MINISIGN_BACKUP_PUBKEY) never signs: the script refuses its id and
# any pinned key equal to it. The secret is never in this repository: the
# caller places it in its own temp directory (mode 0700, file mode 0600 or 0400, owned by the
# caller), outside the checkout and outside XONE_DIST, and wipes it afterwards. The script does not
# copy, print or trace it and takes no passphrase argument (minisign asks on the terminal).
# Packager GPG signatures (SHA256SUMS.sig, an .asc for distros) are deferred; there is no GPG step.
#
# XONE_UNSIGNED=1 without XONE_DRY_RUN=1 is an unsigned stage build: it writes the real artifacts and
# SHA256SUMS, no SHA256SUMS.minisig and no marker file, and prints an UNSIGNED STAGE line. The owner
# signs SHA256SUMS afterwards on the build box. Nothing unsigned is published: ci/publish.sh refuses
# a dist/ without a SHA256SUMS.minisig that verifies against the one release key it pins.
# A dry run (XONE_DRY_RUN=1) needs XONE_DIST outside <checkout>/dist, writes the marker file
# DRY-RUN-NOT-FOR-RELEASE there, and ci/publish.sh refuses a directory that has it.
# ci/publish.sh writes nothing into dist/: it checks SHA256SUMS and SHA256SUMS.minisig and uploads.
#
# XONE_RELEASE_TEST_MODE=1 (used only by ci/test-release.sh, never for a release): a single dry-run build
# (XONE_DRY_RUN=1 and XONE_UNSIGNED=1 are required, no signing secret may be set) that builds into the caller's
# CARGO_TARGET_DIR (an absolute path; the -pq binary into its pq subdirectory) instead of <checkout>/target and
# <checkout>/target/pq. Its output is marked: the file TEST-MODE-NOT-FOR-RELEASE in XONE_DIST and "xone:testMode":
# true in the provenance. ci/publish.sh refuses such a directory or provenance, and ci/release.sh refuses to
# reuse a directory that has the marker (a normal or signing run with XONE_DIST pointing at it).
#
# Public commit: every commit shown in a public output (the provenance gitCommit, xone:commit and invocation
# id, the minisign trusted comment, the engine client version, the image revision label) is the public
# snapshot commit, never a private one. A non-dry run needs XONE_PUBLIC_SHA=<40 lowercase hex>: the
# snapshot commit that is checked out and tagged here. It must equal HEAD (the version stamp is built from
# HEAD), and the only remote of the checkout is the public repository (every fetch and push URL resolves to
# github.com/xOneSH/xone-rs after insteadOf; no remote, or any other remote, is refused). Without XONE_PUBLIC_SHA a
# non-dry run is refused; a dry run falls back to HEAD with a warning and its output is never published.
# XONE_GIT_SHA, when set, must equal XONE_PUBLIC_SHA in a non-dry run.
#
# Targets: XONE_TARGETS (default "x86_64-unknown-linux-musl aarch64-unknown-linux-musl"), built with `cargo zigbuild`
# (aarch64 needs cargo-zigbuild 0.23.0 or newer to filter `--fix-cortex-a53-843419`).
# Zig is the cross linker (`pip install ziglang` and put a `zig` wrapper on PATH). Each binary must be static (no
# GLIBC symbols, `ldd` says not a dynamic executable) and at most XONE_SIZE_BUDGET bytes (default 60937733, the 58035936-byte audited x86_64 musl build plus 5 percent).
# The -pq binary has its own budget, XONE_PQ_SIZE_BUDGET (default 62925551, the 59929096-byte x86_64 musl -pq dry-run build of this change plus 5 percent).
# Refuses: a dirty tree, HEAD that is not exactly a tag, a tag that differs from v<workspace version>,
# a stamp that says `unknown` or `-dirty`, (outside a dry run) a missing XONE_PUBLIC_SHA or a private
# remote, and (outside a dry run and an unsigned stage) a missing or loosely held signing key. The release keys are never in this repository; the owner holds them (docs/ops/release.md).
# Tools: cargo-auditable 0.7.7 and cargo-cyclonedx 0.5.10 are installed with `--locked` when missing.
# If an install fails the build goes on without it and the gap is recorded under
# `xone:warnings` in the provenance file.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
die() { echo "release: $*" >&2; exit 1; }
warns=()
warn() { echo "release: WARNING: $*" >&2; warns+=("$*"); }

# Signing mode, checked before anything is built.
IMAGE_MODE="${XONE_BUILD_IMAGE:-auto}"
case "$IMAGE_MODE" in auto|0|1) ;; *) die "XONE_BUILD_IMAGE must be auto, 1 or 0" ;; esac
DRY="${XONE_DRY_RUN:-}"; UNSIGNED="${XONE_UNSIGNED:-}"
case "$DRY" in ""|0) DRY=0 ;; 1) ;; *) die "XONE_DRY_RUN must be 1 or unset" ;; esac
case "$UNSIGNED" in ""|0) UNSIGNED=0 ;; 1) ;; *) die "XONE_UNSIGNED must be 1 or unset" ;; esac
TESTMODE="${XONE_RELEASE_TEST_MODE:-}"
case "$TESTMODE" in ""|0) TESTMODE=0 ;; 1) ;; *) die "XONE_RELEASE_TEST_MODE must be 1 or unset" ;; esac
if [ "$TESTMODE" = 1 ]; then
  [ "$DRY" = 1 ] && [ "$UNSIGNED" = 1 ] || die "XONE_RELEASE_TEST_MODE=1 needs XONE_DRY_RUN=1 and XONE_UNSIGNED=1: a test-mode build is never signed or released"
  [ -z "${XONE_MINISIGN_SECRET:-}" ] || die "XONE_RELEASE_TEST_MODE=1 and XONE_MINISIGN_SECRET are both set: a test-mode build is never signed"
  [[ "${CARGO_TARGET_DIR:-}" == /* ]] || die "XONE_RELEASE_TEST_MODE=1 builds into the caller's CARGO_TARGET_DIR: set it to an absolute path"
  TROOT=${CARGO_TARGET_DIR%/}
else
  TROOT=target
fi
# XONE_UNSIGNED=1 without XONE_DRY_RUN=1 is an unsigned stage build (see the header): the "a release must be
# signed" rule is kept at publish time, where ci/publish.sh refuses a dist/ without a verifying signature.
# An unsigned stage build never holds a signing secret: set XONE_MINISIGN_SECRET only for a signed run.
[ "$UNSIGNED" = 0 ] || [ "$DRY" = 1 ] || [ -z "${XONE_MINISIGN_SECRET:-}" ] || die "XONE_UNSIGNED=1 (unsigned stage) and XONE_MINISIGN_SECRET are both set: unset XONE_MINISIGN_SECRET; the stage build writes no signature, SHA256SUMS is signed afterwards"
SIGN="${XONE_SIGN:-minisign}"
[ "$SIGN" = minisign ] || die "XONE_SIGN=$SIGN is not supported (only minisign; packager GPG is deferred)"
[ -z "${XONE_RELEASE_KEY:-}" ] || warn "XONE_RELEASE_KEY is set: release.sh no longer makes a GPG SHA256SUMS.sig (ci/package.sh may still use it for the apt Release file)"
[ -z "$(git status --porcelain)" ] || die "dirty tree"
TAG=$(git describe --exact-match --tags HEAD 2>/dev/null) || die "HEAD is not at a tag"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "tag $TAG is not vMAJOR.MINOR.PATCH"
VERSION=${TAG#v}
ws=$(python3 -I -c 'import sys,tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
[ "$ws" = "$VERSION" ] || die "tag $TAG but the workspace version is $ws (bump it in a PR before tagging)"
HEAD_SHA=$(git rev-parse HEAD)
SDE=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH=$SDE
DIST="${XONE_DIST:-$root/dist}"
# A directory written by a test-mode build is never reused, published or signed.
if [ "$TESTMODE" = 0 ]; then
  [ ! -e "$DIST/TEST-MODE-NOT-FOR-RELEASE" ] || die "$DIST is the output of a test-mode build (TEST-MODE-NOT-FOR-RELEASE): refusing to reuse or sign it"
  ! grep -qs '"xone:testMode": true' "$DIST"/xone-*.provenance.json || die "$DIST has a test-mode provenance: refusing to reuse or sign it"
fi
if [ "$DRY" = 1 ]; then
  [ -n "${XONE_DIST:-}" ] || die "a dry run needs XONE_DIST set to a scratch directory (it never writes dist/)"
  case "$(realpath -m "$DIST")/" in "$(realpath -m "$root/dist")/"*) die "a dry run may not write $root/dist: set XONE_DIST to a scratch directory" ;; esac
fi
MS_SECRET=""; MS_PUB=""
if [ "$UNSIGNED" = 0 ]; then
  MS_SECRET="${XONE_MINISIGN_SECRET:-}"
  [ -n "$MS_SECRET" ] || die "set XONE_MINISIGN_SECRET to the minisign secret key of the release key id in a caller-managed temp directory (no key in the repo; or XONE_UNSIGNED=1 for an unsigned stage build or a dry run)"
  [ -f "$MS_SECRET" ] && [ ! -L "$MS_SECRET" ] || die "XONE_MINISIGN_SECRET is not a regular file (symlinks are refused)"
  [ "$(stat -c %u "$MS_SECRET")" = "$(id -u)" ] || die "XONE_MINISIGN_SECRET is not owned by the user running the release"
  case "$(stat -c %a "$MS_SECRET")" in 600|400) ;; *) die "XONE_MINISIGN_SECRET must be mode 0600 or 0400" ;; esac
  sdir=$(dirname "$(realpath "$MS_SECRET")")
  [ "$(stat -c %a "$sdir")" = 700 ] || die "the directory of XONE_MINISIGN_SECRET must be mode 0700 (a caller-managed temp directory)"
  for inside in "$root" "$(realpath -m "$DIST")"; do
    case "$sdir/" in "$inside/"*) die "XONE_MINISIGN_SECRET may not be inside $inside" ;; esac
  done
  KEY_ID="${XONE_PUBLISH_KEY_ID:-0284F88EE0FDBA19}"
  [[ "$KEY_ID" =~ ^[0-9A-F]{16}$ ]] || die "XONE_PUBLISH_KEY_ID must be 16 upper-case hex digits"
  [ "$KEY_ID" != FBDFDB52E30E8421 ] || die "XONE_PUBLISH_KEY_ID is the backup key: the backup key never signs a release"
  for cand in keys/xone-release-2026-v1.minisign.pub keys/xone-release.minisign.pub; do
    [ -f "$cand" ] || continue
    [ "$(python3 -I ci/key-id.py pub "$cand" 2>/dev/null || true)" = "$KEY_ID" ] || continue
    MS_PUB=$(grep -v '^untrusted comment:' "$cand" | head -n1 | tr -d '[:space:]')
    break
  done
  if [ -n "$MS_PUB" ]; then
    [ -z "${XONE_MINISIGN_PUBKEY:-}" ] || [ "$XONE_MINISIGN_PUBKEY" = "$MS_PUB" ] || die "XONE_MINISIGN_PUBKEY differs from the pinned key $KEY_ID"
  elif [ -n "${XONE_MINISIGN_PUBKEY:-}" ] && [ "$(python3 -I ci/key-id.py pub "$XONE_MINISIGN_PUBKEY" 2>/dev/null || true)" = "$KEY_ID" ]; then
    MS_PUB="$XONE_MINISIGN_PUBKEY"
  else
    die "no pinned release key with the key id $KEY_ID: keys/ has none and XONE_MINISIGN_PUBKEY is not set to it"
  fi
  [[ "$MS_PUB" =~ ^[A-Za-z0-9+/]{56}$ ]] || die "the pinned release key is not a minisign public key string"
  backup=""
  if [ -f keys/xone-release.minisign.backup.pub ]; then
    backup=$(grep -v '^untrusted comment:' keys/xone-release.minisign.backup.pub | head -n1 | tr -d '[:space:]')
  fi
  backup="${XONE_MINISIGN_BACKUP_PUBKEY:-$backup}"
  [ -z "$backup" ] || [ "$backup" != "$MS_PUB" ] || die "the pinned release key equals the pinned backup key: the backup key never signs"
  command -v minisign >/dev/null 2>&1 || die "minisign is not on PATH (minisign 0.12 signs SHA256SUMS)"
fi
# The public commit. Every public output names XONE_PUBLIC_SHA, the public snapshot commit, never the
# private HEAD, and nothing falls back to HEAD silently. The stamp (build.rs) is built from HEAD, so the
# public snapshot must be the commit that is checked out and tagged here.
PUBLIC_SHA="${XONE_PUBLIC_SHA:-}"
if [ -n "$PUBLIC_SHA" ]; then
  [[ "$PUBLIC_SHA" =~ ^[0-9a-f]{40}$ ]] || die "XONE_PUBLIC_SHA is not 40 lowercase hex"
  [ "$PUBLIC_SHA" = "$HEAD_SHA" ] || die "XONE_PUBLIC_SHA ${PUBLIC_SHA:0:8} is not the checked-out commit ${HEAD_SHA:0:8}: build from a checkout of the public snapshot commit (the stamp and the provenance both name the commit that is built)"
  COMMIT=$PUBLIC_SHA
elif [ "$DRY" = 1 ]; then
  warn "XONE_PUBLIC_SHA is not set: this dry run names the HEAD of this checkout as the commit; the output is for a dry run only and is never published"
  COMMIT=$HEAD_SHA
else
  die "XONE_PUBLIC_SHA is not set: a release names the public snapshot commit, never the private HEAD (set XONE_PUBLIC_SHA to the 40-hex commit of the public snapshot that is checked out and tagged $TAG)"
fi
if [ "$DRY" = 0 ]; then
  # Fails closed: a non-dry build has exactly the public repository as origin, and nothing else. Every fetch and
  # push URL of every remote is resolved (url.<base>.insteadOf and pushInsteadOf included), normalised (lower
  # case, no scheme, user or port, scp-style and ssh.github.com handled, .git and a trailing slash dropped) and
  # must equal github.com/xonesh/xone-rs. No remote at all, a file:// or mirror URL, a host alias or any other
  # repository is refused: such a checkout cannot be shown to be the public snapshot.
  norm_url() {
    local u=${1,,} host path
    # a value with no scheme and no scp-style host:path is a local path, never the public repository
    if [[ "$u" != *://* && "$u" != *:* ]]; then printf 'local-path/%s\n' "$u"; return; fi
    if [[ "$u" == *://* ]]; then u=${u#*://}; else u=${u/://}; fi
    host=${u%%/*}; path=""; [[ "$u" == */* ]] && path=${u#*/}
    host=${host##*@}; host=${host%%:*}
    [ "$host" != ssh.github.com ] || host=github.com
    path=${path%/}; path=${path%.git}
    printf '%s/%s\n' "$host" "$path"
  }
  mapfile -t remotes < <(git remote)
  [ "${#remotes[@]}" -gt 0 ] || die "this checkout has no remote: a release build needs origin set to the public repository (git remote add origin https://github.com/xOneSH/xone-rs.git)"
  for r in "${remotes[@]}"; do
    for mode in fetch push; do
      if [ "$mode" = push ]; then urls=$(git remote get-url --push --all "$r" 2>/dev/null) || urls=""; else urls=$(git remote get-url --all "$r" 2>/dev/null) || urls=""; fi
      [ -n "$urls" ] || die "remote $r has no readable $mode URL: a release build needs only the public repository"
      while IFS= read -r u; do
        [ "$(norm_url "$u")" = github.com/xonesh/xone-rs ] || die "remote $r ($mode) does not resolve to the public repository github.com/xOneSH/xone-rs: build from a checkout of the public snapshot whose only remote is that repository"
      done <<<"$urls"
    done
  done
fi
# engine_getClientVersionV1 reads option_env!("XONE_GIT_SHA") in crates/xone-rpc/src/engine.rs. It is the same
# public commit. A value the caller already set is kept in a dry run; a non-dry run needs it equal or unset.
if [ -z "${XONE_GIT_SHA:-}" ]; then
  XONE_GIT_SHA=$COMMIT
fi
[[ "$XONE_GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || die "XONE_GIT_SHA is not 40 lowercase hex"
[ "$DRY" = 1 ] || [ "$XONE_GIT_SHA" = "$COMMIT" ] || die "XONE_GIT_SHA differs from XONE_PUBLIC_SHA: a release stamps the public snapshot commit only (unset XONE_GIT_SHA)"
export XONE_GIT_SHA
if [ "$UNSIGNED" = 1 ] && [ "$DRY" = 0 ]; then
  echo "release: UNSIGNED STAGE: $TAG at public commit ${COMMIT:0:8} is built without SHA256SUMS.minisig; sign SHA256SUMS on the build box; ci/publish.sh refuses it until the pinned release key verifies it" >&2
fi
rm -rf "$DIST"; mkdir -p "$DIST"
STARTED=$(date -u -d "@$(date +%s)" +%Y-%m-%dT%H:%M:%SZ)

# tools: pinned, installed with --locked, failure is recorded not fatal
need() { # need <binary> <crate> <version>
  command -v "$1" >/dev/null 2>&1 && return 0
  cargo install "$2" --locked --version "$3" >/dev/null 2>&1 && return 0
  return 1
}
TARGETS="${XONE_TARGETS:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}"
zigbuild_min=0.23.0
need cargo-zigbuild cargo-zigbuild "$zigbuild_min" || die "install cargo-zigbuild: cargo install cargo-zigbuild --locked --version $zigbuild_min"
if [[ "$TARGETS" =~ (^|[[:space:]])aarch64-unknown-linux-musl([[:space:]]|$) ]]; then
  zigbuild_version=$(cargo-zigbuild --version)
  if ! [[ "$zigbuild_version" =~ ^cargo-zigbuild[[:space:]]([0-9]+\.[0-9]+\.[0-9]+)$ ]] ||
     ! printf '%s\n' "$zigbuild_min" "${BASH_REMATCH[1]}" | sort -VC; then
    die "aarch64-unknown-linux-musl needs cargo-zigbuild $zigbuild_min or newer for --fix-cortex-a53-843419; found $zigbuild_version. Run: cargo install cargo-zigbuild --locked --version $zigbuild_min"
  fi
fi
command -v zig >/dev/null 2>&1 || die "zig is not on PATH (pip install ziglang; add a wrapper script named zig)"

auditable=1; need cargo-auditable cargo-auditable 0.7.7 || { auditable=0; warn "cargo-auditable not installable: plain 'cargo build --release --locked'; the binary has no embedded dependency list"; }
cyclone=1;   need cargo-cyclonedx cargo-cyclonedx 0.5.10 || { cyclone=0; warn "cargo-cyclonedx not installable: SBOM is a 'cargo tree --locked' text manifest, not CycloneDX"; }

# Same bytes from any checkout path or home directory: strip build paths and the build id.
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sysroot=$(rustc --print sysroot)
export RUSTFLAGS="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc -C link-arg=-Wl,--build-id=none"
# libmdbx uses __DATE__; zig clang rejects it under -Werror. SOURCE_DATE_EPOCH is set, so the value is fixed.
export CFLAGS="${CFLAGS:-} -Wno-error=date-time"
BUDGET="${XONE_SIZE_BUDGET:-60937733}"
PQ_FEATURES=pq-devnet,rlpx-pq
PQ_BUDGET="${XONE_PQ_SIZE_BUDGET:-62925551}"
host_arch=$(uname -m)
want="xone/v$VERSION-${COMMIT:0:8}-$(date -u -d "@$SDE" +%d%m%Y)"
tarballs=(); raws=(); sizes=(); has_dep=no
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
cli_art=""
for target in $TARGETS; do
  arch=${target%%-*}
  [[ "$target" = *-linux-musl ]] || die "target $target is not <arch>-unknown-linux-musl"
  if [ "$auditable" = 1 ]; then
    cargo auditable zigbuild --release --locked -p xone --target "$target"
  else
    cargo zigbuild --release --locked -p xone --target "$target"
  fi
  bin=$TROOT/$target/release/xone

  # stamp: run it when the host can; a foreign arch is read from the binary strings
  want_stamp="$want/linux-$arch/rustc$(rustc --version | cut -d' ' -f2)"
  if [ "$arch" = "$host_arch" ]; then
    stamp=$("$bin" --version)
    [[ "$stamp" != *unknown* ]] || die "stamp contains 'unknown': $stamp"
    [[ "$stamp" != *-dirty* ]] || die "stamp says -dirty: $stamp"
    [ "$stamp" = "$want_stamp" ] || die "stamp mismatch: binary says '$stamp', tag and commit say '$want_stamp'"
  else
    # the stamp is not NUL-terminated (the next string literal follows it), so match it as a substring
    grep -qaF -e "$want_stamp" "$bin" || die "$target: stamp '$want_stamp' is not in the binary"
    stamp=$want_stamp
  fi
  [ "$arch" != "$host_arch" ] || host_stamp=$stamp
  # static, no glibc, size budget
  file "$bin" | grep -qE 'statically linked|static-pie linked' || die "$target: binary is not static: $(file "$bin")"
  ! objdump -T "$bin" 2>/dev/null | grep -q GLIBC || die "$target: binary needs GLIBC symbols"
  size=$(stat -c %s "$bin")
  [ "$size" -le "$BUDGET" ] || die "$target: stripped binary is $size bytes, budget is $BUDGET"
  sizes+=("$target=$size")
  d=no; objdump -h "$bin" | grep -q '\.dep-v0' && d=yes
  [ "$auditable" = 0 ] || [ "$d" = yes ] || die "built with cargo-auditable but the $target binary has no .dep-v0 section"
  has_dep=$d

  # tarball: fixed order, owner, mtime and gzip header
  name=xone-$VERSION-linux-$arch-musl
  mkdir -p "$stage/$name"
  install -m755 "$bin" "$stage/$name/xone"
  install -m755 ops/run-xone.sh "$stage/$name/run-xone.sh"
  install -m644 ops/xone@.service "$stage/$name/xone@.service"
  cp -r ops/bootnodes "$stage/$name/bootnodes"
  # operator tools (xone-ops dispatcher and the xone-*.py / .sh helpers), modes fixed here, no __pycache__
  install -d "$stage/$name/tools"
  for t in ops/tools/xone-*; do [ -f "$t" ] && install -m755 "$t" "$stage/$name/tools/"; done
  install -m644 LICENSE "$stage/$name/LICENSE"
  install -m644 LICENSING.md "$stage/$name/LICENSING.md"
  install -m644 NOTICE "$stage/$name/NOTICE"
  # the LGPL-3.0-or-later component linked into xone (crates/xone-xdcx-precompiles/NOTICE)
  install -d "$stage/$name/licenses/xone-xdcx-precompiles"
  for f in NOTICE COPYING.LESSER COPYING; do install -m644 "crates/xone-xdcx-precompiles/$f" "$stage/$name/licenses/xone-xdcx-precompiles/$f"; done
  # completions and man page, generated once from the clap tree (same bytes for every target):
  # from this build when the host can run it, else from a host debug build
  if [ -z "$cli_art" ]; then
    cli_art=$stage/cli-art
    if [ "$arch" = "$host_arch" ]; then
      ci/cli-artifacts.sh "$bin" "$cli_art"
    else
      cargo build --locked -p xone --bin xone
      ci/cli-artifacts.sh "$TROOT/debug/xone" "$cli_art"
    fi
  fi
  cp -r "$cli_art/completions" "$stage/$name/completions"
  install -m644 "$cli_art/xone.1" "$stage/$name/xone.1"
  tar -C "$stage" --sort=name --mtime="@$SDE" --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -n -9 > "$DIST/$name.tar.gz"
  tarballs+=("$name.tar.gz")
  # raw installer binary, byte-identical to the one in the tarball (ci/publish.sh used to extract it)
  case $arch in x86_64) raw_arch=amd64 ;; aarch64) raw_arch=arm64 ;; *) die "no installer name for $arch" ;; esac
  raw=xone-rs-v$VERSION-linux-$raw_arch
  install -m755 "$bin" "$DIST/$raw"
  raws+=("$raw")

  # the -pq variant: same source and flags plus the PQ features, in its own target dir so the default
  # binary above is untouched; raw binary only
  if [ "$auditable" = 1 ]; then
    cargo auditable zigbuild --release --locked -p xone --target "$target" --features "$PQ_FEATURES" --target-dir "$TROOT/pq"
  else
    cargo zigbuild --release --locked -p xone --target "$target" --features "$PQ_FEATURES" --target-dir "$TROOT/pq"
  fi
  pq_bin=$TROOT/pq/$target/release/xone
  grep -qaF -e "$want_stamp" "$pq_bin" || die "$target -pq: stamp '$want_stamp' is not in the binary"
  file "$pq_bin" | grep -qE 'statically linked|static-pie linked' || die "$target -pq: binary is not static: $(file "$pq_bin")"
  ! objdump -T "$pq_bin" 2>/dev/null | grep -q GLIBC || die "$target -pq: binary needs GLIBC symbols"
  size=$(stat -c %s "$pq_bin")
  [ "$size" -le "$PQ_BUDGET" ] || die "$target -pq: stripped binary is $size bytes, budget is $PQ_BUDGET"
  sizes+=("$target-pq=$size")
  [ "$auditable" = 0 ] || objdump -h "$pq_bin" | grep -q '\.dep-v0' || die "built with cargo-auditable but the $target -pq binary has no .dep-v0 section"
  install -m755 "$pq_bin" "$DIST/$raw-pq"
  raws+=("$raw-pq")
done
stamp=${host_stamp:-$stamp}
# OS packages from the tarballs: .deb, .rpm (when nfpm is installed), and repo/ (apt, yum) signed with the release key
XONE_DIST="$DIST" SOURCE_DATE_EPOCH=$SDE ci/package.sh
for f in "$DIST"/*.deb "$DIST"/*.rpm; do [ ! -e "$f" ] || tarballs+=("$(basename "$f")"); done
echo "release: sizes (budget $BUDGET): ${sizes[*]}"

# SBOM
# cargo-cyclonedx 0.5.10 defaults to the host triple (x86_64-unknown-linux-gnu here).
# Prefer the host-arch musl target from TARGETS, the platform this builder actually
# produced; otherwise the first target in the list.
sbom_target=""
for target in $TARGETS; do
  if [ "$target" = "${host_arch}-unknown-linux-musl" ]; then
    sbom_target=$target
    break
  fi
done
[ -n "$sbom_target" ] || sbom_target=${TARGETS%% *}
[ -n "$sbom_target" ] || die "no build target for the SBOM"
sbom=xone-$VERSION.cdx.json
if [ "$cyclone" = 1 ]; then
  cargo cyclonedx --manifest-path bin/xone/Cargo.toml --format json --spec-version 1.5 --override-filename "xone-sbom" --target "$sbom_target" >/dev/null
  # workspace members are path+file://<checkout>/...: write them as /build, the same name the binaries use
  python3 -I - "bin/xone/xone-sbom.json" "$DIST/$sbom" "$root" <<'PY'
import sys
src, dst, root = sys.argv[1:4]
t = open(src, encoding="utf-8").read().replace("file://" + root.rstrip("/") + "/", "file:///build/")
open(dst, "w", encoding="utf-8").write(t)
PY
  rm -f bin/xone/xone-sbom.json
  git ls-files -o --exclude-standard | grep -E 'xone-sbom|\.cdx\.json$' | xargs -r rm -f
else
  sbom=xone-$VERSION.cargo-tree.txt
  cargo tree --locked -p xone -e normal --prefix none --target "$sbom_target" | sort -u > "$DIST/$sbom"
fi

# CBOM (CycloneDX 1.7): ci/crypto-assets.toml against the cargo tree of the targets this release builds
cbom=xone-$VERSION.cbom.json
tflags=(); for target in $TARGETS; do tflags+=(--target "$target"); done
{ cargo tree --locked -p xone -e normal --prefix none "${tflags[@]}"
  cargo tree --locked -p xone -e normal --prefix none "${tflags[@]}" --features "$PQ_FEATURES"; } | sort -u > "$stage/cbom-tree.txt"
python3 -I ci/gen-cbom.py --tree "$stage/cbom-tree.txt" --check || die "CBOM drift: ci/crypto-assets.toml does not match this release's cargo tree (see ci/check-cbom.sh)"
python3 -I ci/gen-cbom.py --tree "$stage/cbom-tree.txt" "${tflags[@]}" --pq-features "$PQ_FEATURES" > "$DIST/$cbom"
# the schema check needs fastjsonschema; without it the check is skipped with a warning, as in ci/check-cbom.sh
if "${PYTHON:-python3}" -c 'import fastjsonschema' 2>/dev/null; then
  "${PYTHON:-python3}" ci/validate-cbom.py "$DIST/$cbom" || die "$cbom is not valid CycloneDX 1.7"
else
  warn "fastjsonschema is not installed for ${PYTHON:-python3}: $cbom is not checked against the CycloneDX 1.7 schema (pip install fastjsonschema==2.22.3, or set PYTHON)"
fi
[ -z "$(git status --porcelain)" ] || die "the build dirtied the tree: $(git status --porcelain | head -3)"

# provenance (in-toto Statement v1, SLSA provenance v1 predicate shape)
FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
export TARBALLS="${tarballs[*]}" RAWS="${raws[*]}" SIZES="${sizes[*]}" TARGETS
export TAG COMMIT SDE STARTED FINISHED VERSION sbom cbom stamp has_dep RUSTFLAGS PQ_FEATURES
export TESTMODE DIST BUILDER="${XONE_BUILDER_ID:-local:ci/release.sh}"
# Public text only: the provenance names the public repository, never the remote of this checkout (which
# may be a private clone), and records RUSTFLAGS with the builder's paths replaced by their remap targets.
REPO_URI=${XONE_SOURCE_URI:-https://github.com/xOneSH/xone-rs}
case "$REPO_URI" in https://github.com/xOneSH/xone-rs|https://github.com/xOneSH/xone-rs.git) ;; *) die "XONE_SOURCE_URI must be the public repository URL";; esac
RUSTFLAGS_PUBLIC="--remap-path-prefix=/build=/build --remap-path-prefix=/cargo=/cargo --remap-path-prefix=/rustc=/rustc -C link-arg=-Wl,--build-id=none"
[ "$RUSTFLAGS" = "--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc -C link-arg=-Wl,--build-id=none" ] \
  || die "RUSTFLAGS changed since the build step; the provenance would not describe the build"
RUSTC_VV=$(rustc -vV); CARGO_V=$(cargo --version); AUDITABLE_V=$(cargo auditable --version 2>/dev/null || echo none)
# Two-builder reproducibility is claimed only when XONE_SECOND_BUILDER_SHA256 (the other builder's sha256 of
# the x86_64 musl binary) equals the binary built here; otherwise the statement says single-builder.
# repro-note: begin (ci/tests/test_repro_note.py runs this block)
repro_bin=-; [ ! -f "$DIST/xone-rs-v$VERSION-linux-amd64" ] || repro_bin=$DIST/xone-rs-v$VERSION-linux-amd64
repro_rc=0
REPRO_NOTE=$(python3 -I ci/repro-note.py "$repro_bin" "${XONE_SECOND_BUILDER_SHA256:-}") || repro_rc=$?
case $repro_rc in
  0) ;;
  3) warn "the second builder's x86_64 musl sha256 does not match this build";;
  *) die "XONE_SECOND_BUILDER_SHA256 cannot be checked (see ci/repro-note.py)";;
esac
# repro-note: end
WARNINGS=$(printf '%s\n' "${warns[@]:-}")
CARGO_LOCK_SHA=$(sha256sum Cargo.lock | cut -d' ' -f1); TOOLCHAIN_SHA=$(sha256sum rust-toolchain.toml | cut -d' ' -f1)
BUILD_SCRIPT_SHA=$(sha256sum ci/release.sh | cut -d' ' -f1)
export RUSTFLAGS_PUBLIC REPO_URI RUSTC_VV CARGO_V AUDITABLE_V WARNINGS CARGO_LOCK_SHA TOOLCHAIN_SHA BUILD_SCRIPT_SHA REPRO_NOTE
python3 -I - <<'PY' > "$DIST/xone-$VERSION.provenance.json"
import hashlib, json, os
e = os.environ
def sha(f): return hashlib.sha256(open(os.path.join(e["DIST"], f), "rb").read()).hexdigest()
subjects = [{"name": f, "digest": {"sha256": sha(f)}} for f in (*e["TARBALLS"].split(), *e["RAWS"].split(), e["sbom"], e["cbom"])]
print(json.dumps({
  "_type": "https://in-toto.io/Statement/v1",
  "subject": subjects,
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/xOneSH/xone-rs/blob/main/ci/release.sh",
      "externalParameters": {"source": e["REPO_URI"], "ref": "refs/tags/" + e["TAG"], "targets": e["TARGETS"].split()},
      "internalParameters": {"RUSTFLAGS": e["RUSTFLAGS_PUBLIC"], "SOURCE_DATE_EPOCH": e["SDE"],
                             "command": ("cargo auditable zigbuild" if e["has_dep"] == "yes" else "cargo zigbuild") + " --release --locked -p xone --target <target>",
                             "pqCommand": ("cargo auditable zigbuild" if e["has_dep"] == "yes" else "cargo zigbuild") + " --release --locked -p xone --target <target> --features " + e["PQ_FEATURES"] + " --target-dir target/pq"},
      "resolvedDependencies": [
        {"uri": "git+" + e["REPO_URI"] + "@" + e["TAG"], "digest": {"gitCommit": e["COMMIT"]}},
        {"uri": "Cargo.lock", "digest": {"sha256": e["CARGO_LOCK_SHA"]}},
        {"uri": "rust-toolchain.toml", "digest": {"sha256": e["TOOLCHAIN_SHA"]}},
        {"uri": "ci/release.sh", "digest": {"sha256": e["BUILD_SCRIPT_SHA"]}}]},
    "runDetails": {
      "builder": {"id": e["BUILDER"], "version": {"rustc": e["RUSTC_VV"].splitlines()[0], "cargo": e["CARGO_V"], "cargo-auditable": e["AUDITABLE_V"]}},
      "metadata": {"invocationId": e["COMMIT"][:12] + "-" + e["SDE"], "startedOn": e["STARTED"], "finishedOn": e["FINISHED"]},
      "byproducts": [{"name": "stamp", "content": e["stamp"]}]}},
  "xone:toolchain": e["RUSTC_VV"],
  "xone:stamp": e["stamp"],
  "xone:commit": e["COMMIT"],
  "xone:tag": e["TAG"],
  "xone:binarySizes": e["SIZES"].split(),
  "xone:embeddedDependencyList": e["has_dep"] == "yes",
  "xone:reproducible": e["REPRO_NOTE"],
  "xone:warnings": [w for w in e["WARNINGS"].splitlines() if w],
  **({"xone:testMode": True} if e["TESTMODE"] == "1" else {}),
}, indent=2, sort_keys=True))
PY

# Public text gate: the SBOM, CBOM and provenance name no builder path and no private repository.
leak_re='github\.com[/:][A-Za-z0-9_.-]+/xOneRS|XDCIndia|/mnt/|/root/|/home/|/var/tmp/|/workspace/|/tmp/'
for f in "$sbom" "$cbom" "xone-$VERSION.provenance.json"; do
  n=$(grep -cE "$leak_re" "$DIST/$f" || true)
  [ "$n" = 0 ] || die "$f names a builder path or a private repository ($n lines): $(grep -nE "$leak_re" "$DIST/$f" | head -3 | cut -c1-160)"
done
case "$root" in /build) ;; *) grep -qF "$root" "$DIST/$sbom" "$DIST/xone-$VERSION.provenance.json" && die "the checkout path $root is in the SBOM or provenance";; esac
# The final SHA256SUMS: tarballs, packages, raw binaries, SBOM, CBOM and provenance. Nothing changes it after this.
(cd "$DIST" && sha256sum "${tarballs[@]}" "${raws[@]}" "$sbom" "$cbom" "xone-$VERSION.provenance.json" > SHA256SUMS && sha256sum -c SHA256SUMS >/dev/null)
# Packager GPG (SHA256SUMS.sig, a distro .asc) is deferred; SHA256SUMS is signed with minisign only.
if [ "$UNSIGNED" = 1 ] && [ "$DRY" = 1 ]; then
  warn "XONE_UNSIGNED=1 (dry run): SHA256SUMS is not signed"
elif [ "$UNSIGNED" = 1 ]; then
  warn "XONE_UNSIGNED=1 (unsigned stage build, not a dry run): SHA256SUMS is not signed and no SHA256SUMS.minisig is written; sign it with the key ci/publish.sh pins before publishing"
else
  # No tracing around the secret; minisign reads any passphrase from the terminal itself.
  { set +x; } 2>/dev/null
  sigtmp="$DIST/SHA256SUMS.minisig.new"
  minisign -S -s "$MS_SECRET" -m "$DIST/SHA256SUMS" -x "$sigtmp" \
    -t "xone v$VERSION commit $COMMIT file:SHA256SUMS" \
    || { rm -f "$sigtmp"; die "minisign could not sign SHA256SUMS"; }
  # The signature must be by the pinned key id, whatever secret key was given, and must verify with the pinned public key.
  sig_id=$(python3 -I ci/key-id.py sig "$sigtmp") || { rm -f "$sigtmp"; die "the signature file is not a minisign signature"; }
  [ "$sig_id" = "$KEY_ID" ] || { rm -f "$sigtmp"; die "XONE_MINISIGN_SECRET signed with key $sig_id, not the release key $KEY_ID: no SHA256SUMS.minisig is written"; }
  minisign -V -q -P "$MS_PUB" -m "$DIST/SHA256SUMS" -x "$sigtmp" >/dev/null \
    || { rm -f "$sigtmp"; die "SHA256SUMS.minisig does not verify with the pinned release key $KEY_ID"; }
  mv "$sigtmp" "$DIST/SHA256SUMS.minisig"
fi
if [ "$TESTMODE" = 1 ]; then
  printf 'test-mode build of ci/release.sh at %s: output of ci/test-release.sh only; ci/publish.sh and ci/release.sh refuse this directory\n' "$COMMIT" > "$DIST/TEST-MODE-NOT-FOR-RELEASE"
fi
if [ "$DRY" = 1 ]; then
  printf 'dry run of ci/release.sh at %s (%s): not a release; ci/publish.sh refuses this directory\n' "$COMMIT" "$( [ "$UNSIGNED" = 1 ] && echo unsigned || echo signed)" > "$DIST/DRY-RUN-NOT-FOR-RELEASE"
fi
# Container image of the signed artifact (Dockerfile reads dist/), checked by ci/verify-image.sh. Local only: it
# is never pushed here (ci/publish.sh does that). XONE_BUILD_IMAGE: auto (default: build when docker works; a dry
# run skips), 1 (required, fail without docker), 0 (skip). A release without an image is loud, not silent.
if [ "$IMAGE_MODE" = 0 ] || { [ "$IMAGE_MODE" = auto ] && { [ "$DRY" = 1 ] || [ "$UNSIGNED" = 1 ]; }; }; then
  echo "release: container image skipped (XONE_BUILD_IMAGE=$IMAGE_MODE, dry run=$DRY, unsigned=$UNSIGNED)" >&2
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && ! [ -s "$DIST/xone-$VERSION-linux-$(docker info --format '{{.Architecture}}')-musl.tar.gz" ]; then
  [ "$IMAGE_MODE" != 1 ] || die "XONE_BUILD_IMAGE=1 but dist/ has no tarball for the docker host architecture (XONE_TARGETS)"
  warn "NO CONTAINER IMAGE: dist/ has no tarball for the docker host architecture (XONE_TARGETS); build it elsewhere: make docker && ci/verify-image.sh"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  if docker buildx version >/dev/null 2>&1; then
    # every platform dist/ has a tarball for, as one OCI index archive next to dist/; the host one is verified
    ci/build-image.sh --dist "$DIST" --version "$VERSION" --revision "$COMMIT" || die "ci/build-image.sh of xone:$VERSION failed"
  else
    docker build -f Dockerfile --build-arg VERSION="$VERSION" --build-arg REVISION="$COMMIT" -t "xone:$VERSION" "$DIST" >/dev/null || die "docker build of xone:$VERSION failed"
    ci/verify-image.sh "xone:$VERSION" "$VERSION" || die "image xone:$VERSION did not verify"
    warn "docker buildx is missing: only the host-architecture image xone:$VERSION was built (no linux/arm64)"
  fi
  echo "release: image xone:$VERSION built and verified (not pushed; ci/publish.sh on the owner's go)"
elif [ "$IMAGE_MODE" = 1 ]; then
  die "XONE_BUILD_IMAGE=1 but docker is not usable on this machine"
else
  warn "NO CONTAINER IMAGE: docker is not usable here; build it on a machine with docker: make docker && ci/verify-image.sh (the installer's --docker path needs an image)"
fi
echo "release: $stamp"
echo "release: $DIST"; ls -l "$DIST"
[ "$DRY" = 0 ] || echo "release: DRY RUN: $DIST is not a releasable dist/ (marker DRY-RUN-NOT-FOR-RELEASE)"
[ "$UNSIGNED" = 0 ] || [ "$DRY" = 1 ] || echo "release: UNSIGNED STAGE: $DIST has no SHA256SUMS.minisig; sign SHA256SUMS with the release key whose id ci/publish.sh pins (XONE_PUBLISH_KEY_ID, default 0284F88EE0FDBA19), then ci/publish.sh"
[ "${#warns[@]}" = 0 ] || { echo "release: WARNINGS (repeated):" >&2; printf 'release:   %s\n' "${warns[@]}" >&2; }
