#!/usr/bin/env bash
# xone-resource-plan.sh (#717): preview what a node plus its optional services will need,
# before installing them. Read-only.
#
#   ops/xone-resource-plan.sh --network apothem [--datadir DIR] [--monitoring] [--snapshot FILE]
#
# Per component it shows steady-state disk, peak temporary disk and memory, where the numbers
# come from, and `unknown` where this repository has no measurement. The totals are compared with
# the free space of the datadir's filesystem and with MemAvailable. Estimates are planning
# figures, not limits.
set -euo pipefail

net=""; dd=""; mon=0; snap=""
while [ $# -gt 0 ]; do
  case "$1" in
    --network) net=${2:?}; shift ;; --datadir) dd=${2:?}; shift ;;
    --monitoring) mon=1 ;; --snapshot) snap=${2:?}; shift ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "xone-resource-plan: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
case "$net" in xdcmainnet|apothem|net2040|xdcdevnet) ;; *) echo "xone-resource-plan: --network xdcmainnet|apothem|net2040|xdcdevnet" >&2; exit 2 ;; esac
[ -z "$dd" ] || [ -d "$dd" ] || { echo "xone-resource-plan: no datadir $dd" >&2; exit 2; }
[ -z "$snap" ] || [ -f "$snap" ] || { echo "xone-resource-plan: no snapshot file $snap" >&2; exit 2; }

unknown=0; steady=0; peak=0; mem=0   # MiB
row() { printf '%-12s %-14s %-14s %-10s %s\n' "$@"; }
mib() { [ "$1" = unknown ] && echo unknown || echo "${1} MiB"; }
add() { # add <steady|unknown> <peak|unknown> <mem|unknown>
  [ "$1" = unknown ] && unknown=1 || steady=$((steady + $1))
  [ "$2" = unknown ] && unknown=1 || peak=$((peak + $2))
  [ "$3" = unknown ] && unknown=1 || mem=$((mem + $3))
}

echo "network: $net${dd:+, datadir $dd}"
row component steady-disk peak-temp-disk memory source
# node: memory from the follow trials in docs/ops; disk only when an existing datadir is measured
case "$net" in
  net2040) nm=7240; ns="docs/ops/net2040-follow.md (peak RSS 7.07 GB)" ;;
  apothem) nm=7168; ns="docs/ops/apothem-follow.md (7 GB history at 762k blocks)" ;;
  *) nm=unknown; ns="no follow trial recorded for $net" ;;
esac
if [ -n "$dd" ]; then nd=$(( $(du -sk "$dd" | cut -f1) / 1024 )); ns="$ns; disk = current datadir"; else nd=unknown; ns="$ns; disk unknown without --datadir"; fi
row node "$(mib $nd)" "0 MiB" "$(mib $nm)" "$ns"; add "$nd" 0 "$nm"
# snapshot import: the file plus snapshot.part of about the same size while it runs
if [ -n "$snap" ]; then
  ss=$(( $(stat -c %s "$snap") / 1048576 ))
  row snapshot "0 MiB" "$((ss * 2)) MiB" "0 MiB" "file + snapshot.part during import"; add 0 $((ss * 2)) 0
fi
if [ $mon = 1 ]; then
  rs=${PROMETHEUS_RETENTION_SIZE:-5GB}; rn=${rs%GB}
  [[ "$rn" =~ ^[0-9]+$ ]] && pd=$((rn * 1024)) || pd=unknown
  row monitoring "$(mib $((${pd/unknown/0} + 100)))" "0 MiB" "unknown" "Prometheus retention $rs + Grafana 100 MiB; memory not measured"
  add "$( [ "$pd" = unknown ] && echo unknown || echo $((pd + 100)))" 0 unknown
  row images "1024 MiB" "1024 MiB" "0 MiB" "prom/prometheus, node-exporter, grafana (pull needs a second copy while extracting)"
  add 1024 1024 0
fi

free_d=$(df -Pk "${dd:-.}" | awk 'NR==2 { print int($4 / 1024) }')
avail_m=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo)
echo "total: steady ${steady} MiB, peak $((steady + peak)) MiB disk, memory ${mem} MiB$([ $unknown = 1 ] && echo ' (plus unknown items)')"
echo "host: ${free_d} MiB free on $(df -P "${dd:-.}" | awk 'NR==2 { print $6 }'), ${avail_m} MiB memory available"
v=ok
[ $((steady + peak)) -gt "$free_d" ] && { echo "short: peak disk exceeds free space"; v=short; }
[ "$mem" -gt "$avail_m" ] && { echo "short: memory estimate exceeds MemAvailable"; v=short; }
[ $unknown = 1 ] && [ $v = ok ] && v=unknown
echo "verdict: $v$([ $v = unknown ] && echo ' - some needs are not measured; the known part fits')"
[ $v != short ]
