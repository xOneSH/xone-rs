#!/usr/bin/env bash
# xone-net-probe.sh (#646): is this host's network good enough for a long first sync?
#
#   ops/xone-net-probe.sh [--network apothem] [--url URL] [--bytes 50] [--time 20]
#
# 1. Download: at most --bytes MiB (default 50) within --time seconds (default 20) from --url
#    (default Cloudflare's speed test endpoint), so the probe is bounded in bytes and time.
# 2. Seeds: TCP connect time to each bootnode of the network (ops/bootnodes/<net>.txt), at most
#    16, 3 s each. Nothing else is contacted.
# Each target is `unreachable` (no connection), `slow` (connected, under the bar) or `ok`.
# Sync speed also depends on how many peers serve the chain at the time; this probe cannot see
# that (use `xone p2p check` and `xone sync-status` once running).
set -euo pipefail

net=""; mib=50; secs=20; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    --network) net=${2:?}; shift ;;
    --url) url=${2:?}; shift ;;
    --bytes) mib=${2:?}; shift ;;
    --time) secs=${2:?}; shift ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "xone-net-probe: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$mib$secs" =~ ^[0-9]+$ ]] && [ "$mib" -ge 1 ] && [ "$mib" -le 1024 ] && [ "$secs" -ge 1 ] && [ "$secs" -le 300 ] \
  || { echo "xone-net-probe: --bytes 1..1024 MiB, --time 1..300 s" >&2; exit 2; }
bytes=$((mib * 1048576)); url=${url:-https://speed.cloudflare.com/__down?bytes=$bytes}
bad=0

# download: curl stops at the byte cap (range + max-filesize) and at the time cap
out=$(curl -s -o /dev/null -r "0-$((bytes - 1))" --max-filesize $((bytes + 1048576)) -m "$secs" \
  -w '%{http_code} %{size_download} %{time_connect} %{time_total} %{speed_download}' "$url" 2>/dev/null || true)
read -r code got tconn ttot speed <<<"${out:-000 0 0 0 0}"
if [ "$code" = 000 ] || [ "${got%.*}" = 0 ]; then
  echo "unreachable download: no data from $url (DNS, proxy or firewall)"; bad=1
else
  mbps=$(awk -v s="$speed" 'BEGIN { printf "%.1f", s * 8 / 1e6 }')
  verdict=ok; awk -v m="$mbps" 'BEGIN { exit !(m < 50) }' && { verdict=slow; bad=1; }
  echo "$verdict download: ${mbps} Mbit/s, $((${got%.*} / 1048576)) MiB in ${ttot}s (connect ${tconn}s; cap ${mib} MiB / ${secs}s)"
fi

# seeds: TCP connect only, bounded
if [ -n "$net" ]; then
  f="$(dirname "$0")/bootnodes/$net.txt"
  [ -r "$f" ] || { echo "xone-net-probe: no seed list $f" >&2; exit 2; }
  n=0
  while read -r e; do
    hp=${e#*@}; hp=${hp%%\?*}; host=${hp%:*}; port=${hp##*:}
    t0=$(date +%s%N)
    if timeout 3 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then
      ms=$(( ($(date +%s%N) - t0) / 1000000 ))
      [ $ms -le 500 ] && echo "ok   seed $host:$port ${ms} ms" || echo "slow seed $host:$port ${ms} ms"
    else
      echo "unreachable seed $host:$port (refused, filtered or down)"
    fi
    n=$((n + 1)); [ $n -lt 16 ] || break
  done < <(grep -E '^enode://' "$f")
fi
echo "note: sync speed also depends on peers serving the chain now; check with xone p2p check / xone sync-status"
[ $bad = 0 ]
