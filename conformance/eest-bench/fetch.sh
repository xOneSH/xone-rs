#!/bin/bash
# Fetch the pinned EEST benchmark fixtures (#2670).
# Usage: conformance/eest-bench/fetch.sh [gas...]   (default gas: 0060M; e.g. 0030M 0150M)
# Downloads fixtures_benchmark.tar.gz next to this script, checks the PIN sha256 and extracts
# fixtures/blockchain_tests/for_<fork>_at_<gas> for each gas value given.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TAG=$(awk -F': ' '/^tag:/{print $2}' "$ROOT/PIN")
WANT=$(awk -F': ' '/^sha256:/{print $2}' "$ROOT/PIN")
A="$ROOT/fixtures_benchmark.tar.gz"
URL="https://github.com/ethereum/execution-specs/releases/download/${TAG//@/%40}/fixtures_benchmark.tar.gz"
if [[ ! -f "$A" || "$(sha256sum "$A" | awk '{print $1}')" != "$WANT" ]]; then
  curl -L --fail --retry 3 -o "$A" "$URL"
fi
GOT=$(sha256sum "$A" | awk '{print $1}')
[[ "$GOT" == "$WANT" ]] || { echo "sha256 mismatch: got $GOT, PIN wants $WANT"; exit 1; }
echo "sha256 ok: $TAG"
gas=("$@"); [[ ${#gas[@]} -gt 0 ]] || gas=(0060M)
pat=(); for g in "${gas[@]}"; do pat+=("fixtures/blockchain_tests/for_*_at_$g/*"); done
tar xzf "$A" -C "$ROOT" --wildcards "${pat[@]}"
echo "done: $ROOT/fixtures/blockchain_tests"
