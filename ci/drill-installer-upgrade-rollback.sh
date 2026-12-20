#!/usr/bin/env bash
# Installer upgrade and rollback drill on a syncing Apothem follower. One disposable directory, binary
# runtime, no systemd, no fleet host. It drives the real installer (https://xone.sh/install.sh, or a file you pass),
# the way an operator does:
#
#   ci/drill-installer-upgrade-rollback.sh [--installer FILE|URL] [--old v0.2.12] [--new v0.2.13]
#                                          [--sync-blocks 20000] [--advance 150] [--record FILE] [--keep]
#
#   1. install OLD:        install.sh apothem --binary --version OLD --no-service --mode full  (node account, mining flag on)
#   2. sync from genesis until the head passes --sync-blocks; record the datadir, keys, safety record, marker and argv
#   3. upgrade:            one.sh update --version NEW
#   4. rollback:           one.sh rollback
#   5. restart:            one.sh restart  (must stay on OLD)
#   6. roll forward again: one.sh rollback  (rolling back twice undoes it) and one.sh restart
# After every step: the stamp is the expected release, the pin in .one-node is that release, the keystore, password
# file, node key and safety record are byte-identical, the marker keeps every other setting, the node runs with the same
# command line as before (so --mine and the account stay on), db metadata (chain id, genesis, schema) is unchanged, a
# block hash from before the first swap is unchanged, and the head advances by --advance blocks.
# Exit 0 only when every check passes. Timings and a table go to --record (default: stdout). Needs curl, python3,
# sha256sum and about 1 GB free in $TMPDIR. A node from genesis cannot be at the Apothem tip: "stays at the tip" is
# checked as "keeps following the chain, no restart from block 0, no hash change".
set -euo pipefail
INSTALLER=https://xone.sh/install.sh OLD=v0.2.12 NEW=v0.2.13 SYNC=20000 ADV=150 REC=/dev/stdout KEEP=${KEEP:-0}
while [ $# -gt 0 ]; do case $1 in
  --installer) INSTALLER=$2; shift 2 ;; --old) OLD=$2; shift 2 ;; --new) NEW=$2; shift 2 ;;
  --sync-blocks) SYNC=$2; shift 2 ;; --advance) ADV=$2; shift 2 ;; --record) REC=$2; shift 2 ;; --keep) KEEP=1; shift ;;
  *) echo "usage: $0 [--installer FILE|URL] [--old vX] [--new vY] [--sync-blocks N] [--advance N] [--record FILE] [--keep]" >&2; exit 2 ;;
esac; done
W=$(mktemp -d "${TMPDIR:-/tmp}/idrill.XXXXXX"); D=$W/node; export HOME=$W/home; mkdir -p "$HOME"
RECTMP=$W/record.md; : > "$RECTMP"
say() { echo "[drill $(date +%H:%M:%S)] $*" >&2; }
fail() { echo "DRILL FAIL: $*" >&2; { echo; echo "**FAIL:** $*"; } >> "$RECTMP"; exit 1; }
cleanup() { local rc=$?; [ ! -x "$D/one.sh" ] || (cd "$D" && ./one.sh stop >/dev/null 2>&1) || true
  [ "$REC" = /dev/stdout ] || cp "$RECTMP" "$REC" 2>/dev/null || true; [ "$REC" != /dev/stdout ] || cat "$RECTMP"
  if [ "$KEEP" = 1 ]; then echo "work dir kept: $W" >&2; else rm -rf "$W"; fi; exit "$rc"; }
trap cleanup EXIT
port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
P2P=$(port) HTTP=$(port) WS=$(port) AUTH=$(port) MET=$(port)
rpc() { curl -s -m 5 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "127.0.0.1:$HTTP"; }
jget() { python3 -c 'import json,sys;print(json.load(sys.stdin)["result"])' 2>/dev/null; }
head_of() { local h; h=$(rpc eth_blockNumber | jget) && python3 -c 'import sys;print(int(sys.argv[1],16))' "$h" 2>/dev/null || echo -1; }
hash_at() { rpc eth_getBlockByNumber "[\"$(printf 0x%x "$1")\",false]" | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"]["hash"])' 2>/dev/null || echo none; }
now() { date +%s.%N; }
marker() { sed -n "s/^$1=//p" "$D/.one-node" | head -1; }
other_marker() { grep -v -E '^(ONE_VERSION|ONE_ACCOUNT)=' "$D/.one-node" | sort | sha256sum; }   # every setting but the pin
argv() { tr '\0' ' ' < "/proc/$(cat "$D/node.pid")/cmdline"; }
files() { (cd "$D" && sha256sum data/nodekey validator/password.txt validator/keystore/* data/xone/safety/* 2>/dev/null) | sort; }
meta() { "$D/xone-rs" db metadata --datadir "$D/data" 2>/dev/null | grep -E '^(chain_id|genesis_hash|network|gcmode|schema|state_history):' ; }
wait_head() { # wait_head <min> <secs>: RPC up and head >= min
  local n=-1; for _ in $(seq 1 "$2"); do n=$(head_of); [ "$n" -ge "$1" ] && { echo "$n"; return 0; }; sleep 1; done; echo "$n"; return 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

ROWS=()
check() { # check <label> <expected tag> <expected binary file> : the assertions common to every state
  local label=$1 tag=$2 t0=$3 cv h0 h1 a
  local rpc_deadline=$((SECONDS + 30))
  until cv=$(rpc web3_clientVersion | jget) && [ -n "$cv" ]; do
    [ "$SECONDS" -lt "$rpc_deadline" ] || fail "$label: RPC did not answer web3_clientVersion after startup"
    sleep 1
  done
  case $cv in *"/$tag-"*) : ;; *) fail "$label: web3_clientVersion '$cv' is not $tag" ;; esac
  [ "$(marker ONE_VERSION)" = "$tag" ] || fail "$label: ONE_VERSION is '$(marker ONE_VERSION)', want $tag"
  [ "$(marker ONE_ACCOUNT)" = 1 ] || fail "$label: ONE_ACCOUNT is '$(marker ONE_ACCOUNT)': the node account setting was lost"
  [ "$(other_marker)" = "$MARK0" ] || fail "$label: a setting in .one-node changed"
  [ "$(files)" = "$FILES0" ] || fail "$label: keystore, password file, node key or safety record changed"
  [ "$(meta)" = "$META0" ] || fail "$label: db metadata changed: $(meta | tr '\n' ' ') (was $(echo "$META0" | tr '\n' ' '))"
  a=$(argv); [ "$a" = "$ARGV0" ] || fail "$label: the node runs with a different command line:\n  now:    $a\n  before: $ARGV0"
  case $a in *" --mine "*"--keystore "*) : ;; *) fail "$label: the node does not run with --mine and its keystore" ;; esac
  [ "$(sha_of "$D/xone-rs")" = "$(sha_of "$BINDIR/$tag")" ] || fail "$label: xone-rs is not the $tag binary"
  [ "$(hash_at "$B0")" = "$HASH0" ] || fail "$label: block $B0 hash is $(hash_at "$B0"), was $HASH0"
  h0=$(head_of); [ "$h0" -ge "${PREVH:-0}" ] || fail "$label: first head $h0 is below the head $PREVH before the step (progress lost)"
  h1=$(wait_head $((h0 + ADV)) 240) || fail "$label: head stopped at $h1 (was $h0, wanted +$ADV)"
  # a full node keeps about 5000 blocks, so each step is compared with a block anchored in the step before it
  PREVH=$h1; B0=$(( h1 - 50 )); HASH0=$(hash_at "$B0"); [ "$HASH0" != none ] || fail "$label: no block $B0 after the step"
  grep -aiE 'panic|fatal|incompatible|schema (mismatch|too new)|migrat.*(fail|error)' "$D/logs/node.log" | head -3 | grep . && fail "$label: node log has an error" || true
  local took; took=$(python3 -c "print(f'{$(now)-$t0:.1f}')")
  ROWS+=("| $label | $tag | ${took}s | $h0 -> $h1 | pass |")
  say "$label: ok ($tag, head $h0 -> $h1)"
}

BINDIR=$W/bin; mkdir -p "$BINDIR"
case $INSTALLER in http*) curl -fsSL "$INSTALLER" -o "$W/install.sh" ;; *) cp "$INSTALLER" "$W/install.sh" ;; esac
INST=$W/install.sh; ISHA=$(sha_of "$INST"); IVER=$(sed -n 's/^XONE_SH_VERSION="\(.*\)"/\1/p' "$INST" | head -1)
# `one.sh update` refreshes the node dir's copy of the installer from $XONESH_BASE_URL/install.sh (sha256-checked against
# install.sh.sha256). For an installer that is not published yet, serve it from a local proxy that answers those two paths
# itself and forwards every other path (seeds, bin) to https://xone.sh, so the refreshed copy is the file under test.
case $INSTALLER in http*) : ;; *)
  mkdir -p "$W/serve"; cp "$INST" "$W/serve/install.sh"; printf '%s  install.sh\n' "$ISHA" > "$W/serve/install.sh.sha256"
  PXPORT=$(port)
  python3 - "$W/serve" "$PXPORT" >"$W/proxy.log" 2>&1 <<'PY' &
import sys, os, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
root, port = sys.argv[1], int(sys.argv[2])
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        f = os.path.join(root, self.path.lstrip('/').split('?')[0])
        if os.path.isfile(f):
            body = open(f, 'rb').read(); code = 200
        else:
            try: body = urllib.request.urlopen(urllib.request.Request('https://xone.sh' + self.path, headers={'User-Agent': 'Mozilla/5.0'}), timeout=30).read(); code = 200
            except Exception: body = b''; code = 404
        self.send_response(code); self.send_header('content-length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
PY
  PROXY=$!; trap 'kill $PROXY 2>/dev/null || true; cleanup' EXIT
  export XONESH_BASE_URL=http://127.0.0.1:$PXPORT
  for _ in $(seq 1 20); do curl -sf "$XONESH_BASE_URL/install.sh.sha256" >/dev/null && break; sleep 0.25; done ;;
esac
say "installer $INSTALLER (version $IVER, sha256 ${ISHA:0:16}), $OLD -> $NEW -> $OLD, dir $D"
FLAGS=(--binary --no-service --mode full --no-telemetry --no-ethstats --no-wait --no-prompt --dir "$D"
       --port "$P2P" --rpcport "$HTTP" --wsport "$WS" --authrpc-port "$AUTH" --metrics-port "$MET")

T=$(now)
bash "$INST" apothem --version "$OLD" "${FLAGS[@]}" >"$W/install.out" 2>&1 || { tail -20 "$W/install.out" >&2; fail "install of $OLD failed"; }
install_s=$(python3 -c "print(f'{$(now)-$T:.1f}')")
cp "$D/xone-rs" "$BINDIR/$OLD"
[ "$(marker ONE_VERSION)" = "$OLD" ] || fail "install: ONE_VERSION is '$(marker ONE_VERSION)'"
n=$(wait_head "$SYNC" 900) || { tail -5 "$D/logs/node.log" >&2; fail "sync stopped at $n before block $SYNC"; }
say "synced to block $n"
# the baseline every later state is compared with
B0=$(( n - 200 )); HASH0=$(hash_at "$B0"); [ "$HASH0" != none ] || fail "no block $B0 on the node"
FILES0=$(files); META0=$(meta); MARK0=$(other_marker); ARGV0=$(argv)
[ -n "$FILES0" ] && [ -n "$META0" ] || fail "no baseline (keys, safety record or db metadata missing)"
case $ARGV0 in *" --mine "*) : ;; *) fail "the OLD install does not run with --mine" ;; esac
sync_s=$(python3 -c "print(f'{$(now)-$T-$install_s:.0f}')"); T=$(python3 -c "print($(now)-$install_s)")   # the install row times the install alone
check "install $OLD" "$OLD" "$T"

# the NEW binary must exist before the swap so the check can compare it; the installer's own download is what is under test
T=$(now); (cd "$D" && ./one.sh update --version "$NEW") >"$W/update.out" 2>&1 || { tail -20 "$W/update.out" >&2; fail "update to $NEW failed"; }
cp "$D/xone-rs" "$BINDIR/$NEW"
[ "$(sha_of "$D/xone-rs.prev")" = "$(sha_of "$BINDIR/$OLD")" ] || fail "update did not keep $OLD as xone-rs.prev"
check "update to $NEW" "$NEW" "$T"

T=$(now); (cd "$D" && ./one.sh rollback) >"$W/rollback.out" 2>&1 || { tail -20 "$W/rollback.out" >&2; fail "rollback failed"; }
[ "$(sha_of "$D/xone-rs.prev")" = "$(sha_of "$BINDIR/$NEW")" ] || fail "rollback did not keep $NEW as xone-rs.prev"
check "rollback to $OLD" "$OLD" "$T"

T=$(now); (cd "$D" && ./one.sh restart) >"$W/restart.out" 2>&1 || { tail -20 "$W/restart.out" >&2; fail "restart after rollback failed"; }
check "restart after rollback" "$OLD" "$T"

T=$(now); (cd "$D" && ./one.sh update --check) >"$W/check.out" 2>&1 || true   # prints what an update would do; must not change the pin
[ "$(marker ONE_VERSION)" = "$OLD" ] || fail "update --check changed the pin"

T=$(now); (cd "$D" && ./one.sh rollback) >"$W/rollback2.out" 2>&1 || fail "second rollback failed"
check "rollback again (back to $NEW)" "$NEW" "$T"
T=$(now); (cd "$D" && ./one.sh restart) >"$W/restart2.out" 2>&1 || fail "restart failed"
check "restart on $NEW" "$NEW" "$T"

{ echo "## Installer upgrade and rollback drill, $(date '+%Y-%m-%d %H:%M %Z')"; echo
  echo "- installer: \`$INSTALLER\` (XONE_SH_VERSION $IVER, sha256 \`$ISHA\`)"
  echo "- path: \`install.sh apothem --binary --version $OLD --no-service --mode full\`, then \`one.sh update --version $NEW\`, \`one.sh rollback\`, \`one.sh restart\`"
  echo "- datadir: Apothem full sync from genesis, node account on, baseline head $n; install took ${install_s}s, sync to the baseline ${sync_s}s"
  echo "- db metadata at baseline: $(echo "$META0" | tr '\n' ' ')"
  echo; echo "| step | binary | seconds (command + wait for +$ADV blocks) | head (first seen -> after) | result |"; echo "|---|---|---|---|---|"; printf '%s\n' "${ROWS[@]}"
  echo; echo "Checked after every step: release stamp, pin in .one-node, keystore + password + node key + safety record byte-identical, every other .one-node setting, node command line (so --mine and the account stay on), db metadata, hash of a block anchored in the step before, head advances by $ADV. **PASS**"; } >> "$RECTMP"
say "PASS"
