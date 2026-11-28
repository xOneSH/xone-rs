#!/usr/bin/env bash
# Measure announce/receive time versus the local canonical head flip (#1015, #1224).
# Does not restate the earlier 0.28–0.58 s figure as a new result.
#
#   XONE_RPC=http://127.0.0.1:8545 ops/bench/measure-head-lag.sh
#   Optional: XONE_PEER_RPC for a second client on the same host, XONE_SAMPLES (default 16)
#
# dt_peer_minus_local_s is negative when the peer was already at or past the
# local block at the moment the local head flipped.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
rpc="${XONE_RPC:?set XONE_RPC to a local follower}"
peer="${XONE_PEER_RPC:-}"
n="${XONE_SAMPLES:-16}"
exec python3 -I "$here/measure_head_lag.py" "$rpc" "$peer" "$n"
