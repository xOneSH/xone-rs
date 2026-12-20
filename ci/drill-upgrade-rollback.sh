#!/usr/bin/env bash
# Upgrade and rollback drill for a signing node, on a disposable local directory. No network, no fleet host.
#
#   REL_N=<xone binary of release N>  REL_N1=<xone binary of release N+1>  ci/drill-upgrade-rollback.sh
#
# A 4-masternode private XDPoS chain on loopback (`xone network init`; ADR-010 needs 3 peers before a key signs), every node
# mining from an encrypted keystore. node1 then walks ops/upgrade-rollback.md while the other three keep the chain going:
#   1. all four on N; node1 signs; record its head, block hashes, keystore, node key and safety record
#   2. upgrade (section A): SIGTERM, copy the datadir, start N+1; the stamp is N+1, the hashes below the stop height are
#      unchanged, the keystore and node key are byte-identical, the safety record is not lower, and node1 signs again
#   3. rollback, format unchanged (section B2): SIGTERM, start N; same checks against the N+1 run (the record never drops)
#   4. rollback by restore (section B3, ops/tools/xone-rollback-restore.sh): the pre-upgrade copy comes back with the
#      CURRENT safety record kept; node1 starts on N, its record is still the newest, it follows the chain and signs again
# Exit 0 only when every check passes. KEEP=1 keeps the work directory.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
N=${REL_N:?binary of release N}; N1=${REL_N1:?binary of release N+1}
W=$(mktemp -d "${TMPDIR:-/tmp}/xdrill.XXXXXX"); say() { echo "[drill $(date +%H:%M:%S)] $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
declare -A PID=()
cleanup() { for p in "${PID[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true
  [ "${KEEP:-0}" = 1 ] && echo "work dir kept: $W" || rm -rf "$W"; }
trap cleanup EXIT
free_port() { python3 -I -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1])"; }
rpc() { python3 -I "$here/crates/xone-node/tests/live/rpc.py" http "http://127.0.0.1:${HP[$1]}" "$2" "${3:-[]}"; }
head_of() { python3 -I -c "import sys;print(int(sys.argv[1],16))" "$(rpc "$1" eth_blockNumber | tr -d '"')"; }
hash_at() { rpc "$1" eth_getBlockByNumber "[\"0x$(printf '%x' "$2")\",false]" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["hash"])'; }

say "versions: N=$("$N" --version)  N+1=$("$N1" --version)"
umask 077; cd "$W"
# DRILL_V2=1 makes the chain start in XDPoS V2 (`network init --v2`, switchBlock 0), so node1's safety record carries V2
# votes, timeouts and QC rounds, as on Apothem and mainnet. Both binaries must have `--v2` support and the V2 genesis fix
# (the genesis block is the first epoch switch); an older release stalls at block 0 ("epoch switch of the parent of block 0
# is not available"). A V1 chain of more than one masternode stops at its first checkpoint (block 900, the M2 assignment is
# not wired into the producer), so a V2 run cannot use a V1 start. Default: the V1 seal record only.
V2=0
"$N" network init --out ./net --masternodes 4 --chain-id 1337 --upgrades devnet --treasury 0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e $([ "${DRILL_V2:-0}" = 1 ] && echo --v2) > init.txt
printf 'drill-only-password\n' > pw
# move the fixed p2p ports 30303..30306 of `network init` to free ones
declare -A PP=() HP=() AP=() ADDR=() KS=()
for i in 1 2 3 4; do PP[$i]=$(free_port); HP[$i]=$(free_port); AP[$i]=$(free_port); done
for i in 1 2 3 4; do
  find net \( -name static-nodes.json -o -name config.toml \) -exec sed -i "s/127.0.0.1:$((30302 + i))\"/127.0.0.1:${PP[$i]}\"/g" {} +
  sed -i "s/^port = $((30302 + i))$/port = ${PP[$i]}/" "net/node$i/config.toml"
  ADDR[$i]=$(sed -n "s/^node$i: masternode \(0x[0-9a-fA-F]*\),.*/\1/p" init.txt)
  "$N" account import --password pw --lightkdf --datadir "net/node$i/data" "net/node$i/validator.key" > /dev/null
  KS[$i]=$(ls "$W/net/node$i/data/keystore/"*)
done
start() { # start <i> <binary>
  local i=$1 b=$2
  "$b" --config "net/node$i/config.toml" --mine --keystore "${KS[$i]}" --password pw --miner.etherbase "${ADDR[$i]}" \
    --http.port "${HP[$i]}" --authrpc.port "${AP[$i]}" --ws.port "$(free_port)" >> "node$i.log" 2>&1 &
  PID[$i]=$!
  for _ in $(seq 1 60); do rpc "$i" web3_clientVersion > /dev/null 2>&1 && return 0; sleep 1; done
  tail -20 "node$i.log" >&2; fail "node$i did not serve RPC"
}
stop() { # SIGTERM and a clean exit within 30 s
  local i=$1 t0; t0=$(date +%s); kill -TERM "${PID[$i]}"
  for _ in $(seq 1 300); do kill -0 "${PID[$i]}" 2>/dev/null || break; sleep 0.1; done
  kill -0 "${PID[$i]}" 2>/dev/null && fail "node$i still running 30 s after SIGTERM"
  wait "${PID[$i]}" && c=0 || c=$?; PID[$i]=""
  say "node$i stopped in $(( $(date +%s) - t0 )) s, exit code $c"; [ "$c" = 0 ] || fail "node$i exit code $c"
}
reach() { # reach <i> <height> <secs>
  for _ in $(seq 1 "$3"); do [ "$(head_of "$1" 2>/dev/null || echo 0)" -ge "$2" ] && return 0; sleep 1; done
  fail "node$1 head $(head_of "$1") did not reach $2 in $3 s"
}
signed_since() { # signed_since <i> <from> : node i logged a seal above <from>, and node2 holds that very block
  local n h
  for n in $(sed -n 's/^producer: block \([0-9]*\) \(0x[0-9a-f]*\) sealed and sent.*/\1/p' "node$1.log"); do
    [ "$n" -gt "$2" ] || continue
    h=$(sed -n "s/^producer: block $n \(0x[0-9a-f]*\) sealed and sent.*/\1/p" "node$1.log" | tail -1)
    [ "$(head_of 2)" -ge "$n" ] && [ "$(hash_at 2 "$n")" = "$h" ] && { echo "$n"; return 0; }
  done; return 1
}
wait_signed() { local s; for _ in $(seq 1 120); do s=$(signed_since "$1" "$2") && { echo "$s"; return 0; }; sleep 1; done; fail "node$1 sealed no canonical block above $2 in 120 s"; }
fp() { # keystore, node key and safety files of node1
  sha256sum "${KS[1]}" "net/node1/data/nodekey" | awk '{print $1}' | paste -sd' '
}
safety() { # safety-export of node1 (node stopped): its watermarks as JSON (seq, highest voted round, QC/TC, top signed rounds)
  local f; f=$(mktemp "$W/safety.XXXX.json"); rm -f "$f"
  "$1" account safety-export --datadir net/node1/data --address "${ADDR[1]}" "$f" > /dev/null
  python3 -I - "$f" <<'PY'
import json, sys
(e,) = json.load(open(sys.argv[1]))["data"]
mx = lambda xs: max([x["round"] for x in xs], default=0)
print(json.dumps({
    "seq": e["seq"], "highest_voted_round": e["highest_voted_round"], "highest_tc": e["highest_tc"],
    "highest_qc_round": (e.get("highest_qc") or {}).get("round", 0),
    "v1_seal_round": mx(e["signed_seals_v1"]), "vote_round": mx(e["signed_votes"]),
    "timeout_round": mx(e["signed_timeouts"]), "proposal_round": mx(e["signed_proposals"]),
}, sort_keys=True))
PY
}
not_lower() { # not_lower <before-json> <after-json> <label>
  python3 -I - "$1" "$2" "$3" <<'PY' || exit 1
import json, sys
a, b, lab = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
low = {k: (a[k], b.get(k)) for k in a if b.get(k, -1) < a[k]}
if low: print(f"FAIL: safety record lower after {lab}: {low}", file=sys.stderr); sys.exit(1)
up = {k: (a[k], b[k]) for k in a if b.get(k) != a[k]}
print(f"[drill] safety record after {lab}: not lower ({len(a)} watermarks; raised: {up or 'none'})")
PY
}
stamp_is() { local cv; cv=$(rpc 1 web3_clientVersion | tr -d '"'); [ "$cv" = "$("$2" --version)" ] || fail "web3_clientVersion $cv, want $("$2" --version)"; say "node1 $1: web3_clientVersion = $cv"; }
hashes_same() { # hashes_same <file> : every recorded height still has the recorded hash on node1
  while read -r n h; do [ "$(hash_at 1 "$n")" = "$h" ] || fail "node1 hash at $n changed"; done < "$1"; say "node1 hashes at $(wc -l < "$1") recorded heights unchanged"
}
record_hashes() { : > "$2"; for n in $(seq 1 "$1"); do echo "$n $(hash_at 1 "$n")" >> "$2"; done; }

say "1. four masternodes on N, mining from keystores"
for i in 1 2 3 4; do start "$i" "$N"; done
reach 1 $(( V2 + 10 )) $(( V2 * 3 + 240 ))
s=$(wait_signed 1 "$V2"); say "node1 sealed block $s on N ($([ "${DRILL_V2:-0}" = 1 ] && echo V2 run || echo V1 run))"
stop 1; FP0=$(fp); SF0=$(safety "$N"); start 1 "$N"; H0=$(head_of 1)
say "node1 head $H0 on N; keystore/nodekey sha256 $FP0"
reach 1 $(( H0 + 2 )) 120; stop 1; H1=$(head_of 2)
SF1=$(safety "$N"); not_lower "$SF0" "$SF1" "a restart on N"
say "2. upgrade N -> N+1 (ops/upgrade-rollback.md section A)"
cp -a net/node1/data net/node1/data.pre-N1
start 1 "$N1"; stamp_is "after upgrade" "$N1"; HU=$(head_of 1); record_hashes "$HU" h-upgrade.txt
[ "$(fp)" = "$FP0" ] || fail "keystore or node key changed by the upgrade"
reach 1 $(( H1 + 3 )) 180; s=$(wait_signed 1 "$H1"); say "node1 sealed block $s on N+1"
stop 1; [ "$(fp)" = "$FP0" ] || fail "keystore or node key changed on N+1"
SF2=$(safety "$N1"); not_lower "$SF1" "$SF2" "the upgrade"
H2=$(head_of 2)
say "3. rollback N+1 -> N, format unchanged (section B2)"
start 1 "$N"; stamp_is "after rollback" "$N"; hashes_same h-upgrade.txt
reach 1 $(( H2 + 3 )) 180; s=$(wait_signed 1 "$H2"); say "node1 sealed block $s on N after rollback"
stop 1; [ "$(fp)" = "$FP0" ] || fail "keystore or node key changed by the rollback"
SF3=$(safety "$N"); not_lower "$SF2" "$SF3" "the rollback"
say "4. rollback by restoring the pre-upgrade copy (section B3); the current safety record is kept"
bash "$here/ops/tools/xone-rollback-restore.sh" "$W/net/node1/data" "$W/net/node1/data.pre-N1"
[ "$(fp)" = "$FP0" ] || fail "keystore or node key changed by the restore"
SF4=$(safety "$N"); not_lower "$SF3" "$SF4" "the restore (record must not drop to the backup's)"
H4=$(head_of 2); start 1 "$N"; stamp_is "after restore" "$N"; reach 1 "$H4" 240
say "node1 followed back to $(head_of 1) (chain at $(head_of 2))"
s=$(wait_signed 1 "$H4"); say "node1 sealed block $s on N after the restore"
stop 1; SF5=$(safety "$N"); not_lower "$SF4" "$SF5" "the restart after restore"
for i in 2 3 4; do stop "$i"; done
say "PASS"
