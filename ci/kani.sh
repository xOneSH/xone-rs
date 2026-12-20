#!/usr/bin/env bash
# Bounded proofs of the PROVABLE invariants. Harnesses live in `#[cfg(kani)] mod proofs`
# next to each function; the pinned build never sees them. GitHub Actions is on billing hold: run locally.
# Setup once, no root: cargo install --locked kani-verifier && cargo kani setup
# Each harness stops after KANI_TIMEOUT (default 10m) and is reported as a failure.
# Usage: ci/kani.sh [crate ...] [-- extra cargo-kani args, e.g. --harness NAME]
set -u
crates=()
while [ $# -gt 0 ] && [ "$1" != "--" ]; do crates+=("$1"); shift; done
[ "${1:-}" = "--" ] && shift
[ ${#crates[@]} -eq 0 ] && crates=(xone-primitives xone-db xone-state xone-consensus)
rc=0
for c in "${crates[@]}"; do
  echo "== $c"
  log=$(mktemp)
  # -Z stubbing: the codec proofs replace keccak256 with a constant.
  cargo kani -p "$c" -Z stubbing -Z unstable-options --harness-timeout "${KANI_TIMEOUT:-10m}" "$@" >"$log" 2>&1 || rc=1
  grep -E '^Checking harness|^VERIFICATION|[Tt]ime ?out|^Verification Time|^Failed Checks|^Complete|^error|^CBMC failed' "$log"
  rm -f "$log"
done
exit $rc
