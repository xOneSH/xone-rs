#!/usr/bin/env bash
# Live follow test of the shipped follower (services/chain.rs `Follower`): the `xone` binary follows a loopback
# geth-XDC that mines a private chain (crates/xone-net/tests/local-geth/run.sh, MODE=prepare). xone is the
# "holder" the XDC miner waits for (a peer whose head is the genesis, eth/sync_xdc.go:812-838), so this
# script runs it as run.sh's HOLDER and checks the two heads while geth mines.
#
#   XONE_GETH_BIN  geth-XDC built from conformance/PIN
#   XONE_BIN       the xone binary (default: target/debug/xone; built if missing)
#   BLOCKS         geth stops mining at this height (default 20)
#   OUT            the result file (default: a new mktemp file); its last line is PASS or FAIL
#
# Pass: from 3 s after geth's first block, on every 1 s poll, xone's head is at most 2 blocks behind and its hash
# is geth's block at that height; the heads meet at least once at the same hash; at the end (BLOCKS-2, or geth's
# burst stopped for 15 s, after at least 10 checks) eth_syncing is false.
# Loopback only: no discovery, --netrestrict on the geth side, xone dials only the geth enode.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
: "${XONE_GETH_BIN:?set XONE_GETH_BIN to geth-XDC built from conformance/PIN}"
XONE_BIN=${XONE_BIN:-${CARGO_TARGET_DIR:-target}/debug/xone}
[ -x "$XONE_BIN" ] || cargo build --locked -p xone --bin xone
BLOCKS=${BLOCKS:-20}
OUT=${OUT:-$(mktemp)}
own_datadir=0; [ -n "${DATADIR:-}" ] || { DATADIR=$(mktemp -d); own_datadir=1; }
XDIR=$(mktemp -d)
XHTTP=${XHTTP:-12481}
export XONE_BIN BLOCKS OUT DATADIR XDIR XHTTP XONE_GETH_BIN
: > "$OUT"
HOLDER='bash crates/xone-node/tests/follow-live/holder.sh'
MODE=prepare BLOCKS="$BLOCKS" DATADIR="$DATADIR" HOLDER="$HOLDER" HOLDER_ENDS=1 bash crates/xone-net/tests/local-geth/run.sh
sleep 1
rm -rf "$XDIR"; [ "$own_datadir" = 0 ] || rm -rf "$DATADIR"
cat "$OUT"
tail -1 "$OUT" | grep -q '^PASS'
