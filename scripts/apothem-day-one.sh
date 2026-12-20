#!/bin/bash
# Apothem day-one read-only runs (docs/ops/apothem-day-one.md). One step per call:
#   apothem-day-one.sh [options] 3728   live --follow --follow.derive-pool acceptance run (node running)
#   apothem-day-one.sh [options] 4224   state dump + ecrecover census (node STOPPED)
# Refuses before 2026-12-16 00:05 IST. Talks only to a loopback RPC. Never starts or stops a node, never stakes,
# registers or signs. --rehearse-devnet NETDIR swaps Apothem for a local dev chain (and skips the date gate).
set -eu
IST_START='2026-12-16 00:05'
RPC=http://127.0.0.1:8545 XONE=xone DATADIR= OUT=./apothem-day-one EPOCH=900 GAP= SWITCHES=3 MAXMIN=240 MAXGB=60 REHEARSE=
die() { echo "apothem-day-one: $*" >&2; exit 2; }
while [ $# -gt 1 ]; do case $1 in
  --rpc) RPC=$2;; --xone) XONE=$2;; --datadir) DATADIR=$2;; --out) OUT=$2;; --epoch) EPOCH=$2;; --gap) GAP=$2;;
  --switches) SWITCHES=$2;; --max-minutes) MAXMIN=$2;; --max-dump-gb) MAXGB=$2;; --rehearse-devnet) REHEARSE=$2;;
  *) die "unknown option $1";; esac; shift 2; done
GAP=${GAP:-$((EPOCH / 2))}
STEP=${1:-}; case $STEP in 3728|4224) ;; *) die "usage: $0 [options] 3728|4224";; esac
here=$(cd "$(dirname "$0")" && pwd)

# gate 1: the embargo (an IST wall-clock date, compared as an absolute time)
if [ -z "$REHEARSE" ]; then
  start=$(TZ=Asia/Kolkata date -d "$IST_START" +%s); now=$(date +%s)
  [ "$now" -ge "$start" ] || die "Apothem embargo: refusing before $IST_START IST ($(TZ=Asia/Kolkata date '+%F %T') IST now)"
fi
# gate 2: loopback only (this script never dials another host)
host=${RPC#*://}; host=${host%%[:/]*}
case $host in 127.0.0.1|localhost|\[::1\]) ;; *) die "--rpc must be loopback, got $host";; esac
rpc() { curl -fsS -m 30 -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$RPC"; }
res() { jq -r .result; }
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); REC=$OUT/$STEP-record.txt; : > "$REC"
note() { echo "$*" | tee -a "$REC"; }

if [ -n "$REHEARSE" ]; then
  NET=(--genesis "$REHEARSE/genesis.json" --chainspec "$REHEARSE/forks.json"); WANT=$(jq -r .config.chainId "$REHEARSE/genesis.json")
  [ "$WANT" != 50 ] && [ "$WANT" != 51 ] || die "--rehearse-devnet needs a private chain id, got $WANT"
else NET=(--network apothem); WANT=51; fi
# NODE_UP: 0 when the RPC answers. Step 3728 needs it up, step 4224 needs it down.
if cid=$(rpc eth_chainId 2>/dev/null); then up=1; cid=$(echo "$cid" | res); else up=0; fi
if [ "$STEP" = 3728 ]; then
  [ "$up" = 1 ] || die "no node answers at $RPC"
  [ $((cid)) = "$WANT" ] || die "chain id $((cid)) at $RPC, expected $WANT"
  for m in debug_getRawHeader eth_getProof; do
    case $m in debug_getRawHeader) p='["0x1"]';; *) p='["0x0000000000000000000000000000000000000088",[],"latest"]';; esac
    rpc $m "$p" | jq -e '.error.code != -32601' >/dev/null || die "$m is not served at $RPC (enable the debug and eth APIs)"
  done
  head=$(rpc eth_blockNumber | res); head=$((head))
  # V2 epochs are counted in rounds, so a switch block is NOT a multiple of EPOCH (Apothem: block%900 is often 760-795).
  # A switch is a block whose header carries validators. Its gap block is n - n%EPOCH - GAP, which on Apothem lies BEHIND
  # the previous switch. The verifier seeds the gap blocks at or below the anchor from the hash-linked walk back, so the
  # run may start anywhere: find the latest switch S1 (scan back from the head), anchor AT S1 and cross the switches after it.
  # The first of them has its gap block G = (S1 - S1%EPOCH + EPOCH) - GAP behind the anchor; the node keeps the
  # --history.state window (default 4096, minimum 3213 blocks), so G, at most ~1.5 epochs old, has state.
  is_switch() { rpc eth_getBlockByNumber "[\"$(printf '0x%x' "$1")\",false]" | jq -e '(.result.validators // "0x") | length > 2' >/dev/null; }
  S1=$head; while ! is_switch "$S1"; do
    S1=$((S1 - 1)); [ $((head - S1)) -le $((EPOCH * 2)) ] && [ "$S1" -gt "$EPOCH" ] || die "abort: no epoch switch in the last $((EPOCH * 2)) blocks below $head"
  done
  G=$((S1 - S1 % EPOCH + EPOCH - GAP)); S0=$S1
  [ "$G" -ge 1 ] && [ $((head - G)) -lt 3000 ] || die "abort: gap block $G of the switch after $S1 is too old for the state window (head $head)"
  sc=0 scanned=$S0 END=0
  anchor=$(rpc eth_getBlockByNumber "[\"$(printf '0x%x' "$S0")\",false]" | jq -r .result.hash)
  note "step 3728 start $(date -u +%FT%TZ) rpc $RPC head $head latest switch $S1 gap block of the next switch $G anchor (block $S0) $anchor, stop after $SWITCHES switches"
  note "anchor source: the node itself; compare it by hand with an independent source before you call the run accepted"
  D=$OUT/3728-data; rm -rf "$D"
  "$XONE" verify stateless "${NET[@]}" --rpc "$RPC" --anchor "$anchor" --from $((S0 + 1)) --follow --follow.derive-pool --workers 4 --rps 20 \
    --data-dir "$D" --report "$OUT/3728-report.jsonl" > "$OUT/3728.out" 2> "$OUT/3728.err" &
  pid=$!; t=0; done_=0
  while kill -0 "$pid" 2>/dev/null; do
    v=$(jq -r '.verified_through // 0' "$D/progress.json" 2>/dev/null || echo 0)
    # count the switches inside the verified range; the run is long enough once the SWITCHES-th one is verified
    while [ "$END" = 0 ] && [ "$scanned" -lt "$v" ]; do
      scanned=$((scanned + 1)); if is_switch "$scanned"; then sc=$((sc + 1)); [ "$sc" -lt "$SWITCHES" ] || END=$scanned; fi
    done
    if [ "$END" != 0 ]; then done_=1; break; fi
    [ $t -lt $((MAXMIN * 60)) ] || { kill "$pid"; wait "$pid" || true; die "abort: $MAXMIN minutes and only $sc of $SWITCHES switches verified (at $v)"; }
    sleep 10; t=$((t + 10))
  done
  if [ $done_ = 1 ]; then kill "$pid"; wait "$pid" || true; else wait "$pid" && rc=0 || rc=$?; die "abort: verifier exited $rc before $SWITCHES switches ($sc seen); see $OUT/3728.err"; fi
  grep -q 'penalties: header-trusted' "$OUT/3728.err" || die "abort: no 'penalties: header-trusted' line, derive-pool was not on"
  bad=$(jq -r 'select(.verdict != null and .verdict != "ok") | .block' "$OUT/3728-report.jsonl" | head -3 | tr '\n' ' ')
  [ -z "$bad" ] || die "abort: blocks not ok: $bad"
  jq -e '.seal_checked == true' "$D/progress.json" >/dev/null || die "abort: seal check was off"
  note "verified_through $(jq -r .verified_through "$D/progress.json") hash $(jq -r .hash "$D/progress.json") seal_checked true"
  note "blocks ok: $(jq -s '[.[]|select(.verdict=="ok")]|length' "$OUT/3728-report.jsonl"), switches crossed: $sc (first $S1, last $END), $(grep -c 'penalties: header-trusted' "$OUT/3728.err") penalties line(s)"
  note "PASS: the acceptance run of item 3728. Owner closes the issue."
else
  [ "$up" = 0 ] || die "a node answers at $RPC: stop it first (xone db dump reads in one transaction)"
  [ -n "$DATADIR" ] && [ -d "$DATADIR/xone" ] || die "--datadir DIR with a DIR/xone store is required"
  free=$(df -Pk "$OUT" | awk 'NR==2{print int($4/1048576)}')
  [ "$free" -ge $((MAXGB * 2)) ] || die "abort: $free GB free in $OUT, need 2 x --max-dump-gb ($MAXGB)"
  note "step 4224 start $(date -u +%FT%TZ) datadir $DATADIR host $(hostname -s) xone $("$XONE" --version | head -1)"
  md=$("$XONE" db metadata --datadir "$DATADIR" 2>&1)
  [ "$(echo "$md" | awk '/^chain_id:/{print $2}')" = "$WANT" ] || die "abort: datadir chain id is not $WANT"
  note "head $(echo "$md" | awk '/^head.number:/{print $2}') $(echo "$md" | awk '/^head.hash:/{print $2}')"
  ( ulimit -f $((MAXGB * 1024 * 1024)); /usr/bin/time -v -o "$OUT/dump.time" "$XONE" db dump --datadir "$DATADIR" --nostorage --out "$OUT/state.jsonl" 2> "$OUT/dump.err" ) \
    || die "abort: dump failed or passed ${MAXGB} GB; see $OUT/dump.err"
  note "dump: $(tail -1 "$OUT/dump.err"); $(wc -c < "$OUT/state.jsonl") bytes; peak RSS $(awk -F: '/Maximum resident/{print $2+0}' "$OUT/dump.time") kB; elapsed $(awk -F': ' '/Elapsed/{print $2}' "$OUT/dump.time") (m:ss)"
  rc=0; /usr/bin/time -v -o "$OUT/census.time" python3 "$here/../labs/pq/ecrecover_census.py" "$OUT/state.jsonl" --out "$OUT/census.json" || rc=$?
  [ $rc = 0 ] || [ $rc = 3 ] || die "abort: census exit $rc"
  note "census exit $rc (3 = code missing, incomplete); peak RSS $(awk -F: '/Maximum resident/{print $2+0}' "$OUT/census.time") kB"
  note "class counts: $(jq -c '.exposure | del(..|.top?)' "$OUT/census.json" 2>/dev/null | head -c 600)"
  note "DONE: the census run of item 4224. Keep $OUT internal; do not publish it."
fi
note "end $(date -u +%FT%TZ)"
