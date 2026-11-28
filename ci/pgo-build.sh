#!/usr/bin/env bash
# Profile-guided release build with recorded compiler and profile provenance (#537).
# Does not invent a speedup. After the build, run t8n / fixture parity against a
# non-PGO binary of the same commit; a mismatch is a failure.
set -euo pipefail
cd "$(dirname "$0")/.."
out="${XONE_PGO_OUT:-dist/pgo}"
prof="${XONE_PGO_PROFDIR:-$out/profraw}"
mkdir -p "$out" "$prof"
rustc_v=$(rustc --version)
llvm=$(rustc --print target-libdir)
commit=$(git rev-parse HEAD)
echo "pgo-build: rustc=$rustc_v commit=$commit"
# Instrumented build
export RUSTFLAGS="-Cprofile-generate=$prof ${RUSTFLAGS:-}"
cargo build --release --locked -p xone --no-default-features
igen=target/release/xone
# Optional workload: default is `xone evm t8n` when a corpus is provided, else `xone version`.
if [ -n "${XONE_PGO_WORKLOAD:-}" ]; then
  eval "$XONE_PGO_WORKLOAD"
elif [ -n "${XONE_CORPUS:-}" ]; then
  # one corpus case if present; otherwise just stamp the binary
  echo "pgo-build: no default corpus runner hooked; running version"
  "$igen" version || true
else
  "$igen" version || true
fi
# Merge profiles when llvm-profdata is on PATH.
if command -v llvm-profdata >/dev/null 2>&1 && ls "$prof"/*.profraw >/dev/null 2>&1; then
  llvm-profdata merge -o "$out/merged.profdata" "$prof"/*.profraw
  unset RUSTFLAGS
  export RUSTFLAGS="-Cprofile-use=$out/merged.profdata ${XONE_PGO_USE_FLAGS:-}"
  cargo build --release --locked -p xone --no-default-features
  cp -f target/release/xone "$out/xone-pgo"
else
  echo "pgo-build: no llvm-profdata or no .profraw; leaving an instrumented binary only" >&2
  cp -f "$igen" "$out/xone-instrumented"
fi
{
  echo "commit=$commit"
  echo "rustc=$rustc_v"
  echo "profile_dir=$prof"
  echo "workload=${XONE_PGO_WORKLOAD:-version}"
  echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out/provenance.txt"
echo "wrote $out/provenance.txt"
echo "next: compare t8n output of the PGO binary to a non-PGO binary of $commit; do not ship on a mismatch."
