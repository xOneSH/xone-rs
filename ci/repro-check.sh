#!/usr/bin/env bash
# Build the same commit from two checkouts at different paths and compare the sha256 of `xone`.
# Same flags as ci/release.sh (path remap, no build id, SOURCE_DATE_EPOCH, cargo auditable), but the
# host target (glibc), not the musl zigbuild release. Local, no network after the first fetch.
# usage: ci/repro-check.sh [commit]      (default HEAD)   env: XONE_REPRO_DIR (default a temp dir)
set -euo pipefail
root=$(git rev-parse --show-toplevel)
commit=$(git -C "$root" rev-parse "${1:-HEAD}")
work=${XONE_REPRO_DIR:-$(mktemp -d)}
command -v cargo-auditable >/dev/null 2>&1 || { echo "repro-check: cargo-auditable is missing (cargo install cargo-auditable --locked)" >&2; exit 2; }
sde=$(git -C "$root" log -1 --format=%ct "$commit")
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sysroot=$(rustc --print sysroot)
sums=()
for i in one two; do
  # different depth on purpose: a path that leaks into the binary shows up as a different hash
  src=$work/$i/src
  [ "$i" = two ] && src=$work/$i/deeper/src

  mkdir -p "$(dirname "$src")"
  git clone -q --no-checkout "$root" "$src"
  git -C "$src" checkout -q --detach "$commit"
  (
    cd "$src"
    export SOURCE_DATE_EPOCH=$sde CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$work/$i/target
    export RUSTFLAGS="--remap-path-prefix=$src=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc -C link-arg=-Wl,--build-id=none"
    cargo auditable build --release --locked -p xone >"$work/$i.log" 2>&1
  )
  sums+=("$(sha256sum "$work/$i/target/release/xone" | cut -d' ' -f1)")
  echo "repro-check: build $i  ${sums[-1]}"
done
if [ "${sums[0]}" = "${sums[1]}" ]; then
  echo "repro-check: PASS ($commit)"
  [ -n "${XONE_REPRO_DIR:-}" ] || rm -rf "$work"
else
  echo "repro-check: FAIL, hashes differ ($commit); trees kept in $work" >&2
  exit 1
fi
