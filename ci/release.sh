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
#   xone-<version>.provenance.json       in-toto statement, SLSA provenance v1 shaped
#   xone_<version>_<arch>.deb, xone-<version>.<arch>.rpm, repo/{apt,yum}   OS packages (ci/package.sh); the rpm needs nfpm
#   xone-rs-v<version>-linux-<amd64|arm64>   raw static binary per target (the same file as in its tarball), for the installer
#   SHA256SUMS                           over every file above: the final list; ci/publish.sh uploads dist/ unchanged
#   SHA256SUMS.minisig                   minisign signature of SHA256SUMS by the primary release key
#
# Signing (XONE_SIGN, default and only value `minisign`): SHA256SUMS is signed with the primary
# minisign secret key at XONE_MINISIGN_SECRET, then verified with the pinned primary public key:
# keys/xone-release.minisign.pub when that file exists, otherwise XONE_MINISIGN_PUBKEY (the public
# key string). The backup public key (keys/xone-release.minisign.backup.pub or
# XONE_MINISIGN_BACKUP_PUBKEY) is pinned for rotation only: it never signs and is not a verify gate;
# the script only refuses a primary key equal to it. The secret is never in this repository: the
# caller places it in its own temp directory (mode 0700, file mode 0600 or 0400, owned by the
# caller), outside the checkout and outside XONE_DIST, and wipes it afterwards. The script does not
# copy, print or trace it and takes no passphrase argument (minisign asks on the terminal).
# Packager GPG signatures (SHA256SUMS.sig, an .asc for distros) are deferred; there is no GPG step.
#
# XONE_UNSIGNED=1 is accepted only with XONE_DRY_RUN=1; a non-dry run that would leave SHA256SUMS
# unsigned is refused. A dry run needs XONE_DIST outside <checkout>/dist, writes the marker file
# DRY-RUN-NOT-FOR-RELEASE there, and ci/publish.sh refuses a directory that has it.
# ci/publish.sh writes nothing into dist/: it checks SHA256SUMS and SHA256SUMS.minisig and uploads.
#
# Targets: XONE_TARGETS (default "x86_64-unknown-linux-musl aarch64-unknown-linux-musl"), built with `cargo zigbuild`
# (zig is the cross linker; `pip install ziglang` and put a `zig` wrapper on PATH). Each binary must be static (no
# GLIBC symbols, `ldd` says not a dynamic executable) and at most XONE_SIZE_BUDGET bytes (default 52570056, the 47790960-byte default-features glibc release of v0.2.7 plus 10 percent).
# Refuses: a dirty tree, HEAD that is not exactly a tag, a tag that differs from v<workspace version>,
# a stamp that says `unknown` or `-dirty`, or (outside a dry run) a missing or loosely held signing
# key. The release keys are never in this repository; the owner holds them (docs/ops/release.md).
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
DRY="${XONE_DRY_RUN:-}"; UNSIGNED="${XONE_UNSIGNED:-}"
case "$DRY" in ""|0) DRY=0 ;; 1) ;; *) die "XONE_DRY_RUN must be 1 or unset" ;; esac
case "$UNSIGNED" in ""|0) UNSIGNED=0 ;; 1) ;; *) die "XONE_UNSIGNED must be 1 or unset" ;; esac
[ "$UNSIGNED" = 0 ] || [ "$DRY" = 1 ] || die "unsigned non-dry-run refused: XONE_UNSIGNED=1 needs XONE_DRY_RUN=1, and a release must be signed"
SIGN="${XONE_SIGN:-minisign}"
[ "$SIGN" = minisign ] || die "XONE_SIGN=$SIGN is not supported (only minisign; packager GPG is deferred)"
[ -z "${XONE_RELEASE_KEY:-}" ] || warn "XONE_RELEASE_KEY is set: release.sh no longer makes a GPG SHA256SUMS.sig (ci/package.sh may still use it for the apt Release file)"
[ -z "$(git status --porcelain)" ] || die "dirty tree"
TAG=$(git describe --exact-match --tags HEAD 2>/dev/null) || die "HEAD is not at a tag"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "tag $TAG is not vMAJOR.MINOR.PATCH"
VERSION=${TAG#v}
ws=$(python3 -I -c 'import sys,tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
[ "$ws" = "$VERSION" ] || die "tag $TAG but the workspace version is $ws (bump it in a PR before tagging)"
COMMIT=$(git rev-parse HEAD)
SDE=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH=$SDE
# engine_getClientVersionV1 reads option_env!("XONE_GIT_SHA") in crates/xone-rpc/src/engine.rs.
# Leave a value the caller already set (for example a public-snapshot SHA); otherwise use HEAD.
if [ -z "${XONE_GIT_SHA:-}" ]; then
  XONE_GIT_SHA=$COMMIT
fi
[[ "$XONE_GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || die "XONE_GIT_SHA is not 40 lowercase hex"
export XONE_GIT_SHA
DIST="${XONE_DIST:-$root/dist}"
if [ "$DRY" = 1 ]; then
  [ -n "${XONE_DIST:-}" ] || die "a dry run needs XONE_DIST set to a scratch directory (it never writes dist/)"
  case "$(realpath -m "$DIST")/" in "$(realpath -m "$root/dist")/"*) die "a dry run may not write $root/dist: set XONE_DIST to a scratch directory" ;; esac
fi
MS_SECRET=""; MS_PUB=""
if [ "$UNSIGNED" = 0 ]; then
  MS_SECRET="${XONE_MINISIGN_SECRET:-}"
  [ -n "$MS_SECRET" ] || die "set XONE_MINISIGN_SECRET to the primary minisign secret key in a caller-managed temp directory (no key in the repo; XONE_UNSIGNED=1 only with XONE_DRY_RUN=1)"
  [ -f "$MS_SECRET" ] && [ ! -L "$MS_SECRET" ] || die "XONE_MINISIGN_SECRET is not a regular file (symlinks are refused)"
  [ "$(stat -c %u "$MS_SECRET")" = "$(id -u)" ] || die "XONE_MINISIGN_SECRET is not owned by the user running the release"
  case "$(stat -c %a "$MS_SECRET")" in 600|400) ;; *) die "XONE_MINISIGN_SECRET must be mode 0600 or 0400" ;; esac
  sdir=$(dirname "$(realpath "$MS_SECRET")")
  [ "$(stat -c %a "$sdir")" = 700 ] || die "the directory of XONE_MINISIGN_SECRET must be mode 0700 (a caller-managed temp directory)"
  for inside in "$root" "$(realpath -m "$DIST")"; do
    case "$sdir/" in "$inside/"*) die "XONE_MINISIGN_SECRET may not be inside $inside" ;; esac
  done
  pinned=keys/xone-release.minisign.pub
  if [ -f "$pinned" ]; then
    MS_PUB=$(grep -v '^untrusted comment:' "$pinned" | head -n1 | tr -d '[:space:]')
    [ -z "${XONE_MINISIGN_PUBKEY:-}" ] || [ "$XONE_MINISIGN_PUBKEY" = "$MS_PUB" ] || die "XONE_MINISIGN_PUBKEY differs from the pinned $pinned"
  else
    MS_PUB="${XONE_MINISIGN_PUBKEY:-}"
    [ -n "$MS_PUB" ] || die "no pinned primary public key: $pinned is missing and XONE_MINISIGN_PUBKEY is not set"
  fi
  [[ "$MS_PUB" =~ ^[A-Za-z0-9+/]{56}$ ]] || die "the primary minisign public key is not a minisign public key string"
  backup=""
  if [ -f keys/xone-release.minisign.backup.pub ]; then
    backup=$(grep -v '^untrusted comment:' keys/xone-release.minisign.backup.pub | head -n1 | tr -d '[:space:]')
  fi
  backup="${XONE_MINISIGN_BACKUP_PUBKEY:-$backup}"
  [ -z "$backup" ] || [ "$backup" != "$MS_PUB" ] || die "the primary public key equals the pinned backup key: only the primary signs"
  command -v minisign >/dev/null 2>&1 || die "minisign is not on PATH (minisign 0.12 signs SHA256SUMS)"
fi
rm -rf "$DIST"; mkdir -p "$DIST"
STARTED=$(date -u -d "@$(date +%s)" +%Y-%m-%dT%H:%M:%SZ)

# tools: pinned, installed with --locked, failure is recorded not fatal
need() { # need <binary> <crate> <version>
  command -v "$1" >/dev/null 2>&1 && return 0
  cargo install "$2" --locked --version "$3" >/dev/null 2>&1 && return 0
  return 1
}
auditable=1; need cargo-auditable cargo-auditable 0.7.7 || { auditable=0; warn "cargo-auditable not installable: plain 'cargo build --release --locked'; the binary has no embedded dependency list"; }
cyclone=1;   need cargo-cyclonedx cargo-cyclonedx 0.5.10 || { cyclone=0; warn "cargo-cyclonedx not installable: SBOM is a 'cargo tree --locked' text manifest, not CycloneDX"; }

# Same bytes from any checkout path or home directory: strip build paths and the build id.
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sysroot=$(rustc --print sysroot)
export RUSTFLAGS="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc -C link-arg=-Wl,--build-id=none"
command -v cargo-zigbuild >/dev/null 2>&1 || need cargo-zigbuild cargo-zigbuild 0.20.1 || die "cargo-zigbuild is missing (cargo install cargo-zigbuild --locked) and zig is needed as the linker"
command -v zig >/dev/null 2>&1 || die "zig is not on PATH (pip install ziglang; add a wrapper script named zig)"
# libmdbx uses __DATE__; zig clang rejects it under -Werror. SOURCE_DATE_EPOCH is set, so the value is fixed.
export CFLAGS="${CFLAGS:-} -Wno-error=date-time"
TARGETS="${XONE_TARGETS:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}"
BUDGET="${XONE_SIZE_BUDGET:-52570056}"
host_arch=$(uname -m)
want="xone/v$VERSION-${COMMIT:0:8}-$(date -u -d "@$SDE" +%d%m%Y)"
tarballs=(); raws=(); sizes=(); has_dep=no
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
for target in $TARGETS; do
  arch=${target%%-*}
  [[ "$target" = *-linux-musl ]] || die "target $target is not <arch>-unknown-linux-musl"
  if [ "$auditable" = 1 ]; then
    cargo auditable zigbuild --release --locked -p xone --target "$target"
  else
    cargo zigbuild --release --locked -p xone --target "$target"
  fi
  bin=target/$target/release/xone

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
  # generated from the clap tree and kept current by a test
  cp -r docs/cli/completions "$stage/$name/completions"
  install -m644 docs/cli/xone.1 "$stage/$name/xone.1"
  tar -C "$stage" --sort=name --mtime="@$SDE" --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -n -9 > "$DIST/$name.tar.gz"
  tarballs+=("$name.tar.gz")
  # raw installer binary, byte-identical to the one in the tarball (ci/publish.sh used to extract it)
  case $arch in x86_64) raw_arch=amd64 ;; aarch64) raw_arch=arm64 ;; *) die "no installer name for $arch" ;; esac
  raw=xone-rs-v$VERSION-linux-$raw_arch
  install -m755 "$bin" "$DIST/$raw"
  raws+=("$raw")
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
  mv bin/xone/xone-sbom.json "$DIST/$sbom"
  git ls-files -o --exclude-standard | grep -E 'xone-sbom|\.cdx\.json$' | xargs -r rm -f
else
  sbom=xone-$VERSION.cargo-tree.txt
  cargo tree --locked -p xone -e normal --prefix none --target "$sbom_target" | sort -u > "$DIST/$sbom"
fi
[ -z "$(git status --porcelain)" ] || die "the build dirtied the tree: $(git status --porcelain | head -3)"

# provenance (in-toto Statement v1, SLSA provenance v1 predicate shape)
FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
export TARBALLS="${tarballs[*]}" RAWS="${raws[*]}" SIZES="${sizes[*]}" TARGETS
export TAG COMMIT SDE STARTED FINISHED VERSION sbom stamp has_dep RUSTFLAGS
export DIST BUILDER="${XONE_BUILDER_ID:-local:ci/release.sh}"
REPO_URI=$(git remote get-url origin 2>/dev/null | sed -E 's#//[^/@]*@#//#' || true)
RUSTC_VV=$(rustc -vV); CARGO_V=$(cargo --version); AUDITABLE_V=$(cargo auditable --version 2>/dev/null || echo none)
WARNINGS=$(printf '%s\n' "${warns[@]:-}")
CARGO_LOCK_SHA=$(sha256sum Cargo.lock | cut -d' ' -f1); TOOLCHAIN_SHA=$(sha256sum rust-toolchain.toml | cut -d' ' -f1)
BUILD_SCRIPT_SHA=$(sha256sum ci/release.sh | cut -d' ' -f1)
export REPO_URI RUSTC_VV CARGO_V AUDITABLE_V WARNINGS CARGO_LOCK_SHA TOOLCHAIN_SHA BUILD_SCRIPT_SHA
python3 -I - <<'PY' > "$DIST/xone-$VERSION.provenance.json"
import hashlib, json, os
e = os.environ
def sha(f): return hashlib.sha256(open(os.path.join(e["DIST"], f), "rb").read()).hexdigest()
subjects = [{"name": f, "digest": {"sha256": sha(f)}} for f in (*e["TARBALLS"].split(), *e["RAWS"].split(), e["sbom"])]
print(json.dumps({
  "_type": "https://in-toto.io/Statement/v1",
  "subject": subjects,
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/xOneSH/xone-rs/blob/main/ci/release.sh",
      "externalParameters": {"source": e["REPO_URI"], "ref": "refs/tags/" + e["TAG"], "targets": e["TARGETS"].split()},
      "internalParameters": {"RUSTFLAGS": e["RUSTFLAGS"], "SOURCE_DATE_EPOCH": e["SDE"],
                             "command": ("cargo auditable zigbuild" if e["has_dep"] == "yes" else "cargo zigbuild") + " --release --locked -p xone --target <target>"},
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
  "xone:reproducible": "SOURCE_DATE_EPOCH, path remap and no build id; two builders produced the same x86_64 musl sha256 (docs/ops/release.md)",
  "xone:warnings": [w for w in e["WARNINGS"].splitlines() if w],
}, indent=2, sort_keys=True))
PY

# The final SHA256SUMS: tarballs, packages, raw binaries, SBOM and provenance. Nothing changes it after this.
(cd "$DIST" && sha256sum "${tarballs[@]}" "${raws[@]}" "$sbom" "xone-$VERSION.provenance.json" > SHA256SUMS && sha256sum -c SHA256SUMS >/dev/null)
# Packager GPG (SHA256SUMS.sig, a distro .asc) is deferred; SHA256SUMS is signed with minisign only.
if [ "$UNSIGNED" = 1 ]; then
  warn "XONE_UNSIGNED=1 (dry run): SHA256SUMS is not signed"
else
  # No tracing around the secret; minisign reads any passphrase from the terminal itself.
  { set +x; } 2>/dev/null
  minisign -S -s "$MS_SECRET" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" \
    -t "xone v$VERSION commit $COMMIT file:SHA256SUMS" \
    || { rm -f "$DIST/SHA256SUMS.minisig"; die "minisign could not sign SHA256SUMS"; }
  # Verify with the pinned primary public key only (no backup-key gate).
  minisign -V -q -P "$MS_PUB" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" >/dev/null \
    || { rm -f "$DIST/SHA256SUMS.minisig"; die "SHA256SUMS.minisig does not verify with the pinned primary public key"; }
fi
if [ "$DRY" = 1 ]; then
  printf 'dry run of ci/release.sh at %s (%s): not a release; ci/publish.sh refuses this directory\n' "$COMMIT" "$( [ "$UNSIGNED" = 1 ] && echo unsigned || echo signed)" > "$DIST/DRY-RUN-NOT-FOR-RELEASE"
fi
echo "release: $stamp"
echo "release: $DIST"; ls -l "$DIST"
[ "$DRY" = 0 ] || echo "release: DRY RUN: $DIST is not a releasable dist/ (marker DRY-RUN-NOT-FOR-RELEASE)"
