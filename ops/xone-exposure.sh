#!/usr/bin/env bash
# xone-exposure.sh (#697): which xone endpoints can other machines reach, as installed?
#
#   ops/xone-exposure.sh                 # every local xone process and xone container
#   ops/xone-exposure.sh --pid 1234
#
# Read-only and local: it reads this host's listening sockets (ss), the xone processes' command
# lines and the port publications of xone-labelled containers. Nothing is scanned remotely.
# Each listener is `loopback` (this host only) or `PUBLIC`; the P2P port is meant to be public,
# anything else public is flagged, and debug/admin/personal RPC namespaces on a public HTTP or
# WS listener are flagged as management exposure. Exit 0 clean, 1 when something is flagged.
set -euo pipefail

DOCKER="${DOCKER:-docker}"; SS="${SS:-ss}"; pids=()
while [ $# -gt 0 ]; do
  case "$1" in
    --pid) pids+=("${2:?}"); shift ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "xone-exposure: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[ ${#pids[@]} -gt 0 ] || mapfile -t pids < <(pgrep -x xone || true)
flag=0

public() { case "$1" in 127.*|"[::1]"|::1|localhost) return 1 ;; *) return 0 ;; esac; }
# --http.api / --ws.api value from a NUL-separated command line
opt() { tr '\0' '\n' <"/proc/$1/cmdline" 2>/dev/null | awk -v k="$2" '$0 == k { getline; print; exit } index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }'; }

for pid in "${pids[@]}"; do
  [ -d "/proc/$pid" ] || { echo "pid $pid: not running"; continue; }
  p2p=$(opt "$pid" --port); p2p=${p2p:-30303}
  http=$(opt "$pid" --http.port); http=${http:-8545}
  ws=$(opt "$pid" --ws.port); ws=${ws:-8546}
  apis="$(opt "$pid" --http.api) $(opt "$pid" --ws.api)"
  echo "xone pid $pid"
  while read -r addr port; do
    [ -n "$port" ] || continue
    if public "$addr"; then
      if [ "$port" = "$p2p" ]; then echo "  PUBLIC   $addr:$port  p2p (expected)"
      else
        what=port; [ "$port" = "$http" ] && what=http; [ "$port" = "$ws" ] && what=ws
        echo "  PUBLIC   $addr:$port  $what: reachable from other machines"; flag=1
        if [ "$what" != port ] && grep -qiE 'admin|debug|personal' <<<"$apis"; then
          echo "  MANAGE   $addr:$port  exposes management namespaces ($apis)"; flag=1
        fi
      fi
    else
      echo "  loopback $addr:$port"
    fi
  done < <("$SS" -Hlntup 2>/dev/null | awk -v p="pid=$pid," 'index($0, p) { n = split($5, a, ":"); port = a[n]; addr = substr($5, 1, length($5) - length(port) - 1); print addr, port }' | sort -u)
done

if command -v "$DOCKER" >/dev/null 2>&1; then
  while IFS='|' read -r name ports; do
    [ -n "$name" ] || continue
    echo "container $name"
    for m in ${ports//, / }; do
      host=${m%%->*}; [ "$host" != "$m" ] || continue
      addr=${host%:*}; cport=${m##*->}
      if public "$addr"; then
        case "$cport" in 30303/*) echo "  PUBLIC   $m  p2p (expected)" ;; *) echo "  PUBLIC   $m  published to other machines"; flag=1 ;; esac
      else echo "  loopback $m"; fi
    done
  done < <("$DOCKER" ps --filter label=org.opencontainers.image.title=xone --format '{{.Names}}|{{.Ports}}' 2>/dev/null || true)
fi
[ $flag = 0 ] && echo "ok: only p2p is public" || { echo "flagged: review the PUBLIC lines above"; exit 1; }
