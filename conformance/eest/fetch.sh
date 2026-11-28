#!/bin/bash
# Fetch the pinned execution-spec fixtures (#10). Does not mark a gate green.
# Usage: conformance/eest/fetch.sh [dest-dir]
# Downloads fixtures.tar.gz next to this script, verifies the PIN sha256, and
# extracts fixtures/state_tests into dest-dir (default: conformance/eest/fixtures).
# Set FETCH_BLOCKCHAIN=1 to also extract fixtures/blockchain_tests (~6.4 GB).
# Set FETCH_BLOCKCHAIN_FORKS="for_paris for_cancun" to extract only those directories (#1497).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$ROOT/fixtures}"
TAG=$(awk -F': ' '/^tag:/{print $2}' "$ROOT/PIN")
WANT=$(awk -F': ' '/^sha256:/{print $2}' "$ROOT/PIN")
ARCHIVE="$ROOT/fixtures.tar.gz"
# Release asset of the PIN tag.
TAG_ENC=${TAG//@/%40}
URL="https://github.com/ethereum/execution-specs/releases/download/${TAG_ENC}/fixtures.tar.gz"

echo "pinned tag: $TAG"
echo "pin file: $ROOT/PIN"
echo "destination: $DEST"

if [[ -z "$WANT" || "$WANT" == "unfetched" ]]; then
  echo "sha256 is unfetched: record the archive hash in PIN before fetching."
  exit 2
fi

need_download=0
if [[ ! -f "$ARCHIVE" ]]; then
  need_download=1
else
  GOT=$(sha256sum "$ARCHIVE" | awk '{print $1}')
  if [[ "$GOT" != "$WANT" ]]; then
    echo "existing archive hash $GOT != PIN $WANT; re-downloading"
    need_download=1
  fi
fi

if [[ "$need_download" -eq 1 ]]; then
  echo "downloading $URL"
  curl -L --fail --retry 3 -o "$ARCHIVE" "$URL"
fi

GOT=$(sha256sum "$ARCHIVE" | awk '{print $1}')
if [[ "$GOT" != "$WANT" ]]; then
  echo "sha256 mismatch: got $GOT, PIN wants $WANT"
  exit 1
fi
echo "sha256 ok: $GOT"

mkdir -p "$DEST"
# The archive members are fixtures/state_tests/... and fixtures/blockchain_tests/...
# Engine fixtures stay unextracted (#214 / blobs / size).
echo "extracting fixtures/state_tests into $ROOT (visible as $DEST/state_tests when DEST is $ROOT/fixtures)"
tar xzf "$ARCHIVE" -C "$ROOT" fixtures/state_tests
echo "done: $DEST/state_tests"
# #2632: the transaction fixtures are small (about 200 files); `xone evm t9n` runs them
tar xzf "$ARCHIVE" -C "$ROOT" fixtures/transaction_tests
echo "done: $DEST/transaction_tests"
if [[ "${FETCH_BLOCKCHAIN:-}" == "1" ]]; then
  echo "extracting fixtures/blockchain_tests (FETCH_BLOCKCHAIN=1, ~6.4 GB uncompressed)"
  tar xzf "$ARCHIVE" -C "$ROOT" fixtures/blockchain_tests
  echo "done: $DEST/blockchain_tests"
fi
if [[ -n "${FETCH_BLOCKCHAIN_FORKS:-}" ]]; then
  for f in $FETCH_BLOCKCHAIN_FORKS; do
    tar xzf "$ARCHIVE" -C "$ROOT" "fixtures/blockchain_tests/$f"
  done
  echo "done: $DEST/blockchain_tests ($FETCH_BLOCKCHAIN_FORKS)"
fi
