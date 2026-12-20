#!/usr/bin/env bash
# Devnet build manifest and per-node known-fix check. Nothing here uploads or releases.
#
#   ci/devnet-manifest.sh build <xone binary> <outdir>
#       Splits debuginfo: <outdir>/xone (stripped, debuglink), <outdir>/xone.debug, and
#       <outdir>/manifest.json {commit, stamp, sha256 of both}. Build the input with
#       `cargo build --profile devnet -p xone`; the release profile stays stripped.
#   ci/devnet-manifest.sh check <nodes file>
#       One "<node> <commit>" per line (# comments allowed; the commit is the 8 hex digits of
#       `xone --version`). Prints each node, its commit and the ci/known-fixes.txt entries
#       it lacks. Exit 1 if any node lacks one. Without ci/known-fixes.txt (a tree that does not
#       carry it) it says so and checks only that each commit is known.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
die() { echo "devnet-manifest: $*" >&2; exit 2; }
case "${1:-}" in
build)
  bin=${2:?binary} out=${3:?outdir}; [ -x "$bin" ] || die "no binary $bin"
  mkdir -p "$out"; cp "$bin" "$out/xone"
  objcopy --only-keep-debug "$out/xone" "$out/xone.debug"
  strip --strip-debug --strip-unneeded "$out/xone"
  (cd "$out" && objcopy --add-gnu-debuglink=xone.debug xone)
  stamp=$("$out/xone" --version)
  commit=$(sed -En 's|^xone/v[^-]*-([0-9a-f]{8})(-dirty)?-.*|\1|p' <<<"$stamp")
  [ -n "$commit" ] || die "no commit in stamp: $stamp"
  printf '{"commit":"%s","stamp":"%s","binary_sha256":"%s","debug_sha256":"%s"}\n' "$commit" "$stamp" \
    "$(sha256sum "$out/xone" | cut -d' ' -f1)" "$(sha256sum "$out/xone.debug" | cut -d' ' -f1)" >"$out/manifest.json"
  cat "$out/manifest.json" ;;
check)
  nodes=${2:?nodes file}; rc=0
  fixes="$here/ci/known-fixes.txt"
  [ -f "$fixes" ] || { echo "devnet-manifest: ci/known-fixes.txt is not in this tree; checking only that each commit is known" >&2; fixes=/dev/null; }
  while read -r node commit _; do
    case "$node" in ''|'#'*) continue ;; esac
    missing=""
    full=$(git -C "$here" rev-parse -q --verify "$commit^{commit}" 2>/dev/null) || { echo "$node $commit UNKNOWN-COMMIT"; rc=1; continue; }
    while read -r fix issue _; do
      case "$fix" in ''|'#'*) continue ;; esac
      git -C "$here" merge-base --is-ancestor "$fix" "$full" || missing="$missing $issue"
    done <"$fixes"
    [ -z "$missing" ] && echo "$node $commit ok" || { echo "$node $commit missing:$missing"; rc=1; }
  done <"$nodes"
  exit $rc ;;
*) die "usage: build <binary> <outdir> | check <nodes file>" ;;
esac
