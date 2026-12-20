#!/usr/bin/env bash
# Release build with debug assertions on (profile `release-assert`). The executor receipt-root
# `debug_assert_eq` in crates/xone-sync/src/chain/insert.rs (check_receipts) runs only on the
# `xone import` steps (Chain::insert): Hoodi (Ethereum executor), Apothem and net2040 (XDC executor).
# The xone-replay steps do not reach it (xone-harness does not use xone-sync); they are a
# release-build sanity run of the executor only. A tripped assertion aborts the run and prints its
# block; do not patch consensus code, file the block and the assertion as an issue.
# Usage: ci/release-assert-replay.sh [hoodi.rlp [apothem.rlp [net2040.rlp]]]  (defaults below;
# a missing file skips that step). Not part of CI; needs CARGO_TARGET_DIR to be set or the default target/.
set -euo pipefail
cd "$(dirname "$0")/.."
rlp=${1:-/mnt/data/hoodi-10k/blocks-1-10000.rlp}
apo=${2:-/mnt/data/reth-apothem-import/blocks/apothem-1-1800.rlp}
n2040=${3:-/mnt/data/xone-era-test/net2040-0-20000.rlp}
tgt=${CARGO_TARGET_DIR:-target}
cargo build --profile release-assert -p xone-harness --bin xone-replay -p xone --bin xone
bin=$(mktemp -d); trap 'rm -rf "$bin"' EXIT
cp "$tgt/release-assert/xone-replay" "$tgt/release-assert/xone" "$bin/"
v=conformance/vectors/replay
"$bin/xone-replay" run --network apothem --to 1800 --source "$v/apothem-0-1800.jsonl.gz"
"$bin/xone-replay" run --network net2040 --to 899 --source "$v/net2040-0-899.jsonl.gz"
import() { # chain flag, block file
  if [ -f "$2" ]; then
    dd=$(mktemp -d)
    "$bin/xone" $1 --datadir "$dd" import "$2"
    rm -rf "$dd"
  else
    echo "skip: $2 not found"
  fi
}
import "--chain hoodi" "$rlp"
import --apothem "$apo"
import --net2040 "$n2040"
echo "release-assert-replay: done, no assertion fired"
