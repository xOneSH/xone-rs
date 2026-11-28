#!/bin/bash
# #2595: `xone invariants` at the genesis of each built-in XDC network (a node started on an empty
# datadir with no peers), and at the head of a live test network when XONE_INVARIANTS_RPC is set
# (an http:// RPC of an Apothem node). Usage: ci/invariants.sh <xone-binary>
set -euo pipefail
XONE="${1:?usage: ci/invariants.sh <xone-binary>}"
PORT="${XONE_INVARIANTS_PORT:-18647}"
fail=0
# net2040 and the --dev fixture are left out: their genesis 0x88 storage is hand-made and does not
# hold these rules (net2040: caps 50,000 XDC under minCandidateCap with voter caps of 10M; --dev:
# candidateCount 125 for one listed candidate, isCandidate unset). See docs/ops/invariants.md.
for net in mainnet apothem devnet; do
  dir=$(mktemp -d)
  "$XONE" --network "$net" --datadir "$dir" --http --http.port "$PORT" --authrpc.port $((PORT + 1)) \
    --nodiscover --maxpeers 0 >"$dir.log" 2>&1 &
  pid=$!
  for _ in $(seq 60); do
    curl -sf -o /dev/null -H 'content-type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "http://127.0.0.1:$PORT" && break
    sleep 1
  done
  echo "== $net genesis"
  "$XONE" invariants --rpc "http://127.0.0.1:$PORT" --block 0 || fail=1
  kill "$pid"; wait "$pid" 2>/dev/null || true
  rm -rf "$dir" "$dir.log"
done
if [[ -n "${XONE_INVARIANTS_RPC:-}" ]]; then
  echo "== live: latest"
  "$XONE" invariants --rpc "$XONE_INVARIANTS_RPC" --block latest || fail=1
fi
exit $fail
