#!/usr/bin/env bash
# Run by local-geth/run.sh as HOLDER (it sets XONE_GETH_ENODE and XONE_GETH_GENESIS): starts xone as geth's only
# peer and writes one line per poll, then PASS or FAIL, to $OUT, and exits (run.sh sets HOLDER_ENDS=1, so
# local-geth/run.sh then stops geth; it also stops it at BLOCKS).
set -u
IPC="$DATADIR/geth.ipc"
"$XONE_BIN" --datadir "$XDIR" --override.genesis "$DATADIR/genesis.json" --networkid 5551 --nodiscover \
  --nat extip:127.0.0.1 --port $((XHTTP + 1)) --bootnodes "$XONE_GETH_ENODE" \
  --http --http.addr 127.0.0.1 --http.port "$XHTTP" --http.api eth,net --ipcdisable > "$XDIR/xone.log" 2>&1 &
xpid=$!
trap 'kill $xpid 2>/dev/null; wait $xpid 2>/dev/null' EXIT
xr() { curl -s -m 3 -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "http://127.0.0.1:$XHTTP"; }
ghead() { "$XONE_GETH_BIN" attach --exec 'eth.blockNumber' "$IPC" 2>/dev/null | tail -1; }
ghash() { "$XONE_GETH_BIN" attach --exec "eth.getBlockByNumber($1).hash" "$IPC" 2>/dev/null | tr -d '"' | tail -1; }
xhead() { xr eth_getBlockByNumber '["latest",false]' | python3 -c 'import json,sys
try: b=json.load(sys.stdin)["result"]; print(int(b["number"],16), b["hash"])
except Exception: print(-1, "-")'; }
xsync() { xr eth_syncing | python3 -c 'import json,sys
try: print(json.dumps(json.load(sys.stdin)["result"]))
except Exception: print("?")'; }
echo "genesis $XONE_GETH_GENESIS geth $XONE_GETH_ENODE" >> "$OUT"
met=0; checked=0; worst=0; last=-1; still=0
for i in $(seq 1 900); do
  g=$(ghead); read -r xn xh < <(xhead)
  if ! { [ -n "$g" ] && [ "$g" -ge 0 ] 2>/dev/null; }; then sleep 1; continue; fi
  lag=$(( g - xn ))
  same=-
  if [ "$xn" -ge 0 ]; then
    if [ "$(ghash "$xn")" = "$xh" ]; then same=yes; else same=NO; fi
  fi
  [ "$xn" = "$g" ] && [ "$same" = yes ] && met=1
  echo "t=$i geth=$g xone=$xn lag=$lag hash_at_xone_head=$same" >> "$OUT"
  # from geth's first block on, every poll is checked; xone gets 3 s from that block to import it
  [ "$g" -ge 1 ] && [ -z "${first:-}" ] && first=$i
  if [ -n "${first:-}" ] && [ $(( i - first )) -ge 3 ]; then
    checked=$((checked + 1)); [ "$lag" -gt "$worst" ] && worst=$lag
    [ "$same" = NO ] && { echo "FAIL: xone's head $xn $xh is not geth's block $xn" >> "$OUT"; exit 1; }
    [ "$lag" -gt 2 ] && { echo "FAIL: lag $lag at geth head $g" >> "$OUT"; exit 1; }
  fi
  # geth mines in bursts (local-geth/run.sh): the run ends at BLOCKS-2 or when geth stops for 15 s
  if [ "$g" = "$last" ]; then still=$((still + 1)); else still=0; last=$g; fi
  if [ "$checked" -ge 10 ] && { [ "$g" -ge $(( BLOCKS - 2 )) ] || [ "$still" -ge 15 ]; }; then
    s=$(xsync)
    if [ "$met" = 1 ] && [ "$s" = false ]; then
      echo "PASS: at geth head $g xone is at $xn (lag $lag, worst $worst over $checked checks), head hash equal, eth_syncing false" >> "$OUT"
      exit 0
    fi
  fi
  sleep 1
done
echo "FAIL: no pass within the poll budget" >> "$OUT"
