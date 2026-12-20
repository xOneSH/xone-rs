#!/bin/bash
# Fetch the pinned execution-spec fixtures. Does not mark a gate green.
# Usage: conformance/eest/fetch.sh [dest-dir]
# Downloads the release archive next to this script, verifies the pin sha256 (and size when the
# pin records one), and extracts fixtures/state_tests into dest-dir (default: conformance/eest/fixtures).
# Set FETCH_BLOCKCHAIN=1 to also extract fixtures/blockchain_tests (~6.4 GB).
# Set FETCH_BLOCKCHAIN_FORKS="for_paris for_cancun" to extract only those directories.
# EEST_PIN names the pin: unset or "PIN" reads PIN (tests@v21.0.3, extracted under this directory);
# EEST_PIN=hegota reads PIN-hegota and extracts under conformance/eest/hegota/, so the two
# releases never share a fixtures tree (the gate is ci.py --fixtures conformance/eest/hegota/fixtures).
# FETCH_FORKS="bogota amsterdamtobogotaattime15k" extracts only those for_* directories of
# state_tests, transaction_tests and blockchain_tests (a directory the release lacks is skipped).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PIN_NAME="${EEST_PIN:-PIN}"
case "$PIN_NAME" in
  PIN) PIN="$ROOT/PIN"; XROOT="$ROOT" ;;
  *[!a-z0-9-]*) echo "EEST_PIN must be PIN or a lower-case name (PIN-<name>): $PIN_NAME"; exit 2 ;;
  *) PIN="$ROOT/PIN-$PIN_NAME"; XROOT="$ROOT/$PIN_NAME" ;;
esac
[[ -f "$PIN" ]] || { echo "no pin file: $PIN"; exit 2; }
DEST="${1:-$XROOT/fixtures}"
TAG=$(awk -F': ' '/^tag:/{print $2}' "$PIN")
WANT=$(awk -F': ' '/^sha256:/{print $2}' "$PIN")
SIZE=$(awk -F': ' '/^size:/{print $2}' "$PIN")
ASSET=$(awk -F': ' '/^archive:/{print $2}' "$PIN")
ASSET="${ASSET:-fixtures.tar.gz}"
ARCHIVE="$ROOT/$ASSET"
# Release asset of the PIN tag.
TAG_ENC=${TAG//@/%40}
URL="https://github.com/ethereum/execution-specs/releases/download/${TAG_ENC}/${ASSET}"

echo "pinned tag: $TAG"
echo "pin file: $PIN"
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

if [[ -n "$SIZE" ]]; then
  HAVE=$(stat -L -c %s "$ARCHIVE")
  if [[ "$HAVE" != "$SIZE" ]]; then
    echo "size mismatch: got $HAVE bytes, PIN wants $SIZE"
    exit 1
  fi
fi
GOT=$(sha256sum "$ARCHIVE" | awk '{print $1}')
if [[ "$GOT" != "$WANT" ]]; then
  echo "sha256 mismatch: got $GOT, PIN wants $WANT"
  exit 1
fi
echo "sha256 ok: $GOT"

mkdir -p "$DEST" "$XROOT"
if [[ -n "${FETCH_FORKS:-}" ]]; then
  # Only the named fork directories, from the members the archive lists.
  members=$(tar tzf "$ARCHIVE" | awk -F/ 'NF>=4 && $3 ~ /^for_/ {print $1"/"$2"/"$3}' | sort -u)
  want=()
  for f in $FETCH_FORKS; do
    for s in state_tests transaction_tests blockchain_tests; do
      if grep -qx "fixtures/$s/for_$f" <<<"$members"; then
        want+=("fixtures/$s/for_$f")
      else
        echo "skip: fixtures/$s/for_$f is not in $ASSET"
      fi
    done
  done
  [[ ${#want[@]} -gt 0 ]] || { echo "FETCH_FORKS matched no directory: $FETCH_FORKS"; exit 1; }
  tar xzf "$ARCHIVE" -C "$XROOT" "${want[@]}"
  printf 'done: %s\n' "${want[@]}"
  exit 0
fi
# The archive members are fixtures/state_tests/... and fixtures/blockchain_tests/...
# Engine fixtures stay unextracted (Engine API runs in Hive / blobs / size).
echo "extracting fixtures/state_tests into $XROOT (visible as $DEST/state_tests when DEST is $XROOT/fixtures)"
tar xzf "$ARCHIVE" -C "$XROOT" fixtures/state_tests
echo "done: $DEST/state_tests"
# the transaction fixtures are small (about 200 files); `xone evm t9n` runs them
tar xzf "$ARCHIVE" -C "$XROOT" fixtures/transaction_tests
echo "done: $DEST/transaction_tests"
if [[ "${FETCH_BLOCKCHAIN:-}" == "1" ]]; then
  echo "extracting fixtures/blockchain_tests (FETCH_BLOCKCHAIN=1, ~6.4 GB uncompressed)"
  tar xzf "$ARCHIVE" -C "$XROOT" fixtures/blockchain_tests
  echo "done: $DEST/blockchain_tests"
fi
if [[ -n "${FETCH_BLOCKCHAIN_FORKS:-}" ]]; then
  for f in $FETCH_BLOCKCHAIN_FORKS; do
    tar xzf "$ARCHIVE" -C "$XROOT" "fixtures/blockchain_tests/$f"
  done
  echo "done: $DEST/blockchain_tests ($FETCH_BLOCKCHAIN_FORKS)"
fi
