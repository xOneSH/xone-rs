#!/bin/bash
# Fetch the pinned ethereum/tests suites (#2668). Usage: conformance/ethtests/fetch.sh
# Downloads the two tarballs of PIN next to this script, checks their sha256 and extracts
#   fixtures/BlockchainTests                          (ValidBlocks, InvalidBlocks)
#   fixtures/LegacyTests/Constantinople/BlockchainTests
#   fixtures/LegacyTests/Cancun/BlockchainTests
#   fixtures/LegacyTests/Constantinople/GeneralStateTests
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
pin() { awk -F': ' "/^$1:/{print \$2}" "$ROOT/PIN"; }
get() { # name repo commit sha256
  local a="$ROOT/$1.tar.gz"
  if [[ ! -f "$a" || "$(sha256sum "$a" | awk '{print $1}')" != "$4" ]]; then
    curl -L --fail --retry 3 -o "$a" "https://codeload.github.com/ethereum/$2/tar.gz/$3"
  fi
  local got; got=$(sha256sum "$a" | awk '{print $1}')
  [[ "$got" == "$4" ]] || { echo "sha256 mismatch for $1: got $got, PIN wants $4"; exit 1; }
  echo "sha256 ok: $1 $got"
}
T=$(pin tests_commit); L=$(pin legacy_commit)
get tests tests "$T" "$(pin tests_sha256)"
get legacy legacytests "$L" "$(pin legacy_sha256)"
F="$ROOT/fixtures"; mkdir -p "$F/LegacyTests"
tar xzf "$ROOT/tests.tar.gz" -C "$F" --strip-components=1 "tests-$T/BlockchainTests"
tar xzf "$ROOT/legacy.tar.gz" -C "$F/LegacyTests" --strip-components=1 \
  "legacytests-$L/Constantinople/BlockchainTests" "legacytests-$L/Cancun/BlockchainTests" \
  "legacytests-$L/Constantinople/GeneralStateTests"
echo "done: $F"
