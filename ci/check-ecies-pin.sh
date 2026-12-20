#!/usr/bin/env bash
# The vendored reth-ecies copy (crates/xone-net/src/ecies_pq) names the reth revision it follows on
# line 1 of mod.rs. Fail when that differs from the reth-ecies rev in the root Cargo.toml.
# A label check only: it does not compare the vendored source with upstream.
# Usage: ci/check-ecies-pin.sh [root]
set -euo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$root"
pin=$(sed -nE 's/^reth-ecies[[:space:]]*=.*rev[[:space:]]*=[[:space:]]*"([0-9a-f]+)".*/\1/p' Cargo.toml | head -1)
copy=$(sed -nE '1s/.*rev ([0-9a-f]{7,40}).*/\1/p' crates/xone-net/src/ecies_pq/mod.rs)
[ -n "$pin" ] && [ -n "$copy" ] || { echo "check-ecies-pin: FAIL (rev not found: Cargo.toml='$pin' mod.rs='$copy')" >&2; exit 1; }
if [ "${pin:0:8}" != "${copy:0:8}" ]; then
  echo "check-ecies-pin: FAIL (Cargo.toml pins $pin, ecies_pq/mod.rs line 1 names $copy)" >&2
  exit 1
fi
echo "check-ecies-pin: PASS ($copy)"
