#!/usr/bin/env bash
# Local developer build of the linux/arm64 xone binary, and optionally an image of it.
# Nothing is signed, tagged, uploaded or pushed here. A release is ci/release.sh (a tag, the
# owner's signature); this is the same toolchain without those gates, so an arm64 build can be
# tried, size-checked and run on arm64 hardware from any commit:
#
#   ci/build-arm64.sh [--image]           (make arm64 | make arm64-image)
#
# 1. cargo zigbuild --release --locked -p xone --target aarch64-unknown-linux-musl, with the flags
#    ci/release.sh uses (build paths remapped, no build id, SOURCE_DATE_EPOCH = HEAD commit time),
#    so the same commit gives the same bytes from any checkout path.
# 2. The binary must be an aarch64 ELF (e_machine 0xB7), statically linked, with no GLIBC symbols.
#    Its path, size and sha256 are printed, and are also written to <target dir>/arm64-build.txt.
# 3. --image: wraps that one binary in a scratch dist (tarball with the layout the Dockerfile
#    unpacks, plus SHA256SUMS) and runs ci/build-image.sh --platforms linux/arm64 on it. The image is
#    version <workspace version>-dev.<short commit>, written as an OCI archive next to the scratch
#    dist and never pushed. It is not a release artifact: ci/publish.sh refuses it.
#
# Environment: CARGO_TARGET_DIR (default: target), ARM64_DIST (scratch dist for --image,
# default: <target dir>/arm64-dist). Needs rustup target aarch64-unknown-linux-musl, cargo-zigbuild
# 0.23.0 or newer (cargo install cargo-zigbuild --locked --version 0.23.0) and zig on PATH
# (pip install ziglang, plus a wrapper script named zig). --image also needs docker with buildx.
# The target is the musl one on purpose: it is what ci/release.sh ships and what the image holds.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
die() { echo "build-arm64: $*" >&2; exit 1; }

target=aarch64-unknown-linux-musl
image=0
while [ $# -gt 0 ]; do
  case "$1" in
    --image) image=1; shift ;;
    --push) die "this script never pushes" ;;
    -h|--help) sed -n '2,23p' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done

zigbuild_min=0.23.0
command -v cargo-zigbuild >/dev/null 2>&1 || die "cargo-zigbuild is not installed: cargo install cargo-zigbuild --locked --version $zigbuild_min"
zigbuild_version=$(cargo-zigbuild --version)
if ! [[ "$zigbuild_version" =~ ^cargo-zigbuild[[:space:]]([0-9]+\.[0-9]+\.[0-9]+)$ ]] ||
   ! printf '%s\n' "$zigbuild_min" "${BASH_REMATCH[1]}" | sort -VC; then
  die "$target needs cargo-zigbuild $zigbuild_min or newer for --fix-cortex-a53-843419; found $zigbuild_version"
fi
command -v zig >/dev/null 2>&1 || die "zig is not on PATH (pip install ziglang; add a wrapper script named zig)"
if command -v rustup >/dev/null 2>&1; then
  rustup target list --installed | grep -qx "$target" || die "rust target is missing: rustup target add $target"
fi

target_dir=$(realpath -m "${CARGO_TARGET_DIR:-$root/target}")
export CARGO_TARGET_DIR=$target_dir
sde=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH=$sde
commit=$(git rev-parse HEAD)
export XONE_GIT_SHA=${XONE_GIT_SHA:-$commit}
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sysroot=$(rustc --print sysroot)
export RUSTFLAGS="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc -C link-arg=-Wl,--build-id=none"
# libmdbx uses __DATE__; zig clang rejects it under -Werror. SOURCE_DATE_EPOCH is set, so the value is fixed.
export CFLAGS="${CFLAGS:-} -Wno-error=date-time"

cargo zigbuild --release --locked -p xone --target "$target"
bin=$target_dir/$target/release/xone
[ -f "$bin" ] || die "$bin was not built"

desc=$(file -b "$bin")
echo "build-arm64: $desc"
[[ "$desc" == ELF\ 64-bit\ LSB*ARM\ aarch64* ]] || die "not an aarch64 ELF: $desc"
machine=$(od -An -tu2 -j18 -N2 "$bin" | tr -d '[:space:]')
[ "$machine" = 183 ] || die "ELF e_machine is $machine, want 183 (0xB7, EM_AARCH64)"
[[ "$desc" == *"statically linked"* || "$desc" == *"static-pie linked"* ]] || die "binary is not static: $desc"
if command -v objdump >/dev/null 2>&1; then
  ! objdump -T "$bin" 2>/dev/null | grep -q GLIBC || die "binary needs GLIBC symbols"
fi
size=$(stat -c %s "$bin")
sum=$(sha256sum "$bin" | cut -d' ' -f1)
{
  echo "binary  $bin"
  echo "commit  $commit"
  echo "file    $desc"
  echo "bytes   $size"
  echo "sha256  $sum"
} | tee "$target_dir/arm64-build.txt"

[ "$image" = 1 ] || exit 0

ws=$(python3 -I -c 'import tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
version=$ws-dev.${commit:0:7}
dist=$(realpath -m "${ARM64_DIST:-$target_dir/arm64-dist}")
case "$dist/" in "$root/dist/"*) die "ARM64_DIST may not be $root/dist (that is the release set)" ;; esac
name=xone-$version-linux-aarch64-musl
rm -rf "$dist"; mkdir -p "$dist/stage/$name"
install -m755 "$bin" "$dist/stage/$name/xone"
tar -C "$dist/stage" --sort=name --mtime="@$sde" --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -n -9 > "$dist/$name.tar.gz"
rm -rf "$dist/stage"
(cd "$dist" && sha256sum "$name.tar.gz" > SHA256SUMS)
echo "build-arm64: scratch dist $dist"
ci/build-image.sh --dist "$dist" --version "$version" --revision "$commit" --platforms linux/arm64 --out "$dist.oci.tar"
