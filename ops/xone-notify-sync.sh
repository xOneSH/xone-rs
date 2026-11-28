#!/usr/bin/env bash
# xone-notify-sync.sh (#695): tell an operator once when a long first sync is ready, failed or
# was cancelled. Opt-in: nothing is sent unless --webhook-file names a file holding the URL.
#
#   ops/xone-notify-sync.sh --webhook-file /etc/xone/notify.url [--network apothem] \
#       [--rpc http://127.0.0.1:8545] [--timeout 86400] [--state /var/lib/xone/notify-sync.state]
#
# Waits with `xone wait-ready` (same readiness contract as the healthcheck). Exactly one event per
# attempt: `ready`, `failed` (deadline passed, wrong network or node unreachable) or `cancelled`
# (this watcher got SIGINT/SIGTERM). The state file records the delivered event; a second run
# with the same state file sends nothing (delete it to start a new attempt). Delivery: JSON POST,
# at most 5 tries with backoff, 10 s each. The URL is read from a file (mode 0600 or stricter
# recommended) and is never printed or logged.
set -euo pipefail

hook=""; net=""; rpc=http://127.0.0.1:8545; timeout=86400; state=""
XONE_BIN="${XONE_BIN:-xone}"
die() { echo "xone-notify-sync: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --webhook-file) hook=${2:?}; shift ;;
    --network) net=${2:?}; shift ;;
    --rpc) rpc=${2:?}; shift ;;
    --timeout) timeout=${2:?}; shift ;;
    --state) state=${2:?}; shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
  shift
done
[ -n "$hook" ] || die "no recipient: pass --webhook-file <file with the URL> (nothing is configured implicitly)"
[ -r "$hook" ] || die "$hook is not readable"
url=$(head -1 "$hook" | tr -d '[:space:]')
[[ "$url" =~ ^https?:// ]] || die "$hook does not hold an http(s) URL"
state=${state:-${XDG_STATE_HOME:-$HOME/.local/state}/xone-notify-sync.state}
mkdir -p "$(dirname "$state")"
if [ -s "$state" ]; then echo "already delivered: $(cat "$state") (remove $state for a new attempt)"; exit 0; fi

sent=0
deliver() {
  [ $sent = 0 ] || return 0
  sent=1
  local body
  body=$(printf '{"event":"%s","host":"%s","rpc":"%s","detail":"%s","at":"%s"}' \
    "$1" "$(hostname -s 2>/dev/null || echo node)" "$rpc" "$(printf '%s' "$2" | tr -d '"\\\n' | head -c 500)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)")
  for try in 1 2 3 4 5; do
    if curl -fsS -m 10 -o /dev/null -H 'content-type: application/json' -d "$body" "$url" 2>/dev/null; then
      echo "$1 $(date -u +%FT%TZ)" > "$state"; echo "delivered: $1"; return 0
    fi
    sleep $((try * try))
  done
  echo "xone-notify-sync: delivery of '$1' failed after 5 tries (URL not shown)" >&2; return 1
}
args=(wait-ready --rpc "$rpc" --timeout "$timeout" --interval 30 --json)
[ -z "$net" ] || args+=(--network "$net")
log=$(mktemp); "$XONE_BIN" "${args[@]}" >"$log" 2>&1 & w=$!
trap 'kill $w 2>/dev/null; deliver cancelled "watcher stopped before the node was ready"; rm -f "$log"; exit 130' INT TERM
rc=0; wait $w || rc=$?
out=$(cat "$log"); rm -f "$log"
case $rc in
  0) deliver ready "$out" ;;
  2) deliver failed "wrong network: $out" ;;
  *) deliver failed "not ready within ${timeout}s: $out" ;;
esac
