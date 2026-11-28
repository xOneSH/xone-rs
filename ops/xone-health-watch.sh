#!/usr/bin/env bash
# xone-health-watch.sh (#725): opt-in watcher that posts one webhook event per health transition
# (healthy -> unhealthy -> healthy), without a monitoring stack. It runs beside the node as its own
# process and only reads /readyz, so it can never slow block import.
#
#   ops/xone-health-watch.sh --webhook-file /etc/xone/health.url [--instance apothem] \
#       [--url http://127.0.0.1:6060/readyz] [--interval 15] [--debounce 3]
#
# A state change counts after --debounce consecutive probes agree (default 3). Each event is a
# JSON POST {"instance","event":"unhealthy"|"recovered","at","detail"}; delivery tries at most 4
# times with backoff (2, 4, 8 s), 10 s each, then the event is dropped and logged. Only the latest
# undelivered event is kept (no queue), so a dead endpoint cannot grow memory. The URL comes from
# a file and is never printed. SIGINT/SIGTERM stops the watcher and any pending retry. Set
# XONE_WATCH_ONCE=N to stop after N probes (tests).
set -euo pipefail

hook=""; inst=$(hostname -s 2>/dev/null || echo node); probe=http://127.0.0.1:6060/readyz; iv=15; db=3
die() { echo "xone-health-watch: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --webhook-file) hook=${2:?}; shift ;; --instance) inst=${2:?}; shift ;;
    --url) probe=${2:?}; shift ;; --interval) iv=${2:?}; shift ;; --debounce) db=${2:?}; shift ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
  shift
done
[ -n "$hook" ] || die "pass --webhook-file <file with the URL>; nothing is sent otherwise"
[ -r "$hook" ] || die "$hook is not readable"
url=$(head -1 "$hook" | tr -d '[:space:]')
[[ "$url" =~ ^https?:// ]] || die "$hook does not hold an http(s) URL"
[[ "$inst" =~ ^[A-Za-z0-9_.-]+$ ]] || die "bad --instance"
[[ "$iv$db" =~ ^[0-9]+$ ]] && [ "$db" -ge 1 ] || die "--interval and --debounce are whole numbers"
stop=0; trap 'stop=1' INT TERM
log() { echo "$(date -u +%FT%TZ) xone-health-watch[$inst]: $*"; }

deliver() { # deliver EVENT DETAIL -> 0 delivered
  local body d=2 i
  body=$(printf '{"instance":"%s","event":"%s","at":"%s","detail":"%s"}' "$inst" "$1" "$(date -u +%FT%TZ)" "${2//\"/}")
  for i in 1 2 3 4; do
    [ $stop = 0 ] || return 1
    curl -fsS -m 10 -o /dev/null -H 'Content-Type: application/json' --data "$body" "$url" 2>/dev/null && { log "delivered $1"; return 0; }
    [ $i = 4 ] || { sleep $d & wait $! || true; d=$((d * 2)); }
  done
  log "delivery of $1 failed after 4 tries; dropped"; return 1
}

state=unknown; run=0; cand=""; n=0
log "watching $probe every ${iv}s, debounce $db"
while [ $stop = 0 ]; do
  out=$(curl -s -m 5 -w ' %{http_code}' "$probe" 2>/dev/null || echo " 000")
  code=${out##* }; [ "$code" = 200 ] && now=healthy || now=unhealthy
  if [ "$now" = "$cand" ]; then run=$((run + 1)); else cand=$now; run=1; fi
  if [ "$run" -ge "$db" ] && [ "$cand" != "$state" ]; then
    prev=$state; state=$cand
    if [ "$prev" = unknown ]; then log "initial state $state"
    elif [ "$state" = unhealthy ]; then deliver unhealthy "readyz $code" || true
    else deliver recovered "readyz 200" || true; fi
  fi
  n=$((n + 1)); [ -z "${XONE_WATCH_ONCE:-}" ] || [ $n -lt "$XONE_WATCH_ONCE" ] || break
  [ $stop = 0 ] && { sleep "$iv" & wait $! || true; }
done
log "stopped"
