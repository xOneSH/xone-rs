#!/usr/bin/env bash
# Sync the first 100,000 Ethereum mainnet blocks and check block 100,000's hash (#2671).
# Usage: ci/sync-100k.sh <xone-binary> [live|era1] [datadir]
#   live: full sync from mainnet peers to --synctarget (block 100,000), --exitwhensynced.
#   era1: download-era of the eras that hold 0..100,000 (checked against the mirror checksums) and
#         import-era, then the same check.
# Both then unwind 100 blocks with `xone db unwind` and reach the target again (live from peers,
# era1 by re-import). Time to target and the result go to stdout and $GITHUB_STEP_SUMMARY if set.
set -euo pipefail
xone=$(realpath "${1:?xone binary}"); mode=${2:-live}
dd=${3:-$(mktemp -d)/sync100k}
TARGET=0x91c90676cab257a59cd956d7cb0bceb9b1a71d79755c23c7277a0697ccfaf8c4
TARGET_N=100000
ERA_MIRROR=${ERA_MIRROR:-https://mainnet.era1.nimbus.team/}
TIMEOUT=${TIMEOUT:-3600}
port=$((20000 + RANDOM % 20000))

check_hash() {
  # Read block 100,000 through a short RPC start with no peers, on loopback only.
  "$xone" --chain mainnet --datadir "$dd" --maxpeers 0 --nodiscover --port 0 \
    --http --http.addr 127.0.0.1 --http.port "$port" >"$dd.rpc.log" 2>&1 &
  local pid=$! got=""; head=$TARGET_N
  for _ in $(seq 60); do
    got=$(curl -s -m 2 -H 'content-type: application/json' "http://127.0.0.1:$port" \
      -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x186a0",false]}' \
      | python3 -c 'import json,sys; print((json.load(sys.stdin).get("result") or {}).get("hash",""))' 2>/dev/null || true)
    [ -n "$got" ] && break
    sleep 1
  done
  head=$(curl -s -m 2 -H 'content-type: application/json' "http://127.0.0.1:$port" \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
    | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))' 2>/dev/null || echo "$TARGET_N")
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  [ "$got" = "$TARGET" ] || { echo "block $TARGET_N hash ${got:-<none>}, want $TARGET" >&2; return 1; }
  echo "block $TARGET_N hash matches $TARGET"
}

reach() {
  local t0=$SECONDS
  case "$mode" in
    live)
      timeout "$TIMEOUT" "$xone" --chain mainnet --datadir "$dd" --syncmode full \
        --synctarget "$TARGET" --exitwhensynced --http=false >"$dd.sync.log" 2>&1 || return 1 ;;
    era1)
      mkdir -p "$dd.era"
      # a dropped transfer resumes on the next run, so a mirror hiccup gets three tries
      local ok=""
      for _ in 1 2 3; do
        "$xone" download-era "$ERA_MIRROR" "$dd.era" --block "0..$TARGET_N" >>"$dd.dl.log" 2>&1 && { ok=1; break; }
        sleep 5
      done
      [ -n "$ok" ] || { echo "era1: download failed, see $dd.dl.log" >&2; return 1; }
      "$xone" --chain mainnet --datadir "$dd" import-era "$dd.era" >"$dd.import.log" 2>&1 || return 1 ;;
    *) echo "mode is live or era1" >&2; exit 2 ;;
  esac
  echo "$mode: reached the target in $((SECONDS - t0)) s"
}

mkdir -p "$dd"
summary() { [ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "$1" >>"$GITHUB_STEP_SUMMARY"; echo "$1"; }
reach || exit 1; check_hash || exit 1
summary "sync-100k $mode: first pass OK"
# era1 imports whole eras (past 100,000), and unwind reaches only the recent history window
"$xone" db unwind --datadir "$dd" --to $((head - 100)) >"$dd.unwind.log" 2>&1 \
  || { echo "unwind failed, see $dd.unwind.log" >&2; exit 1; }
reach || exit 1; check_hash || exit 1
summary "sync-100k $mode: unwind 100 and re-sync OK"
