#!/usr/bin/env bash
# xone-monitoring.sh (#722): turn the optional monitoring stack (ops/grafana) on or off without
# touching the node.
#
#   ops/xone-monitoring.sh plan               # ports, disk budget and state; changes nothing
#   ops/xone-monitoring.sh enable  [--yes]    # docker compose up -d (reuses retained history)
#   ops/xone-monitoring.sh disable [--yes]    # docker compose down; volumes (history) kept
#   ops/xone-monitoring.sh disable --purge --yes   # also delete the metrics and Grafana volumes
#
# The same compose project as a manual `docker compose -f ops/grafana/docker-compose.yml`, so
# existing history is reused. Only the monitoring compose project is started or stopped; the node (systemd unit or its own
# compose project) is never addressed. enable/disable show the plan and ask before they act
# (--yes skips the question; no answer or Ctrl-C cancels with nothing changed). State is kept in
# ops/grafana/.monitoring-state (version=1). DOCKER overrides the docker command.
set -euo pipefail

dir=$(cd "$(dirname "$0")/grafana" && pwd)
dc=("${DOCKER:-docker}" compose -f "$dir/docker-compose.yml")
state="$dir/.monitoring-state"
cmd=${1:-plan}; shift || true
yes=0; purge=0
for a in "$@"; do
  case "$a" in
    --yes) yes=1 ;; --purge) purge=1 ;;
    *) echo "xone-monitoring: unknown argument $a" >&2; exit 2 ;;
  esac
done
case "$cmd" in plan|enable|disable) ;; -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "xone-monitoring: use plan, enable or disable" >&2; exit 2 ;; esac
[ $purge = 0 ] || [ "$cmd" = disable ] || { echo "xone-monitoring: --purge only with disable" >&2; exit 2; }

ret_size=${PROMETHEUS_RETENTION_SIZE:-5GB}; ret_time=${PROMETHEUS_RETENTION_TIME:-15d}
cur=$( [ -r "$state" ] && sed -n 's/^enabled=//p' "$state" || echo never)

plan() {
  echo "monitoring: $dir/docker-compose.yml, state: $cur"
  echo "ports: 127.0.0.1:9090 (Prometheus), 127.0.0.1:3000 (Grafana) - loopback only"
  echo "disk: Prometheus history up to $ret_size or $ret_time (volume prometheus-data), Grafana about 100 MB (grafana-data), images about 1 GB"
  echo "node: not affected by enable or disable"
}
ask() {
  [ $yes = 1 ] && return 0
  local r=""; read -r -p "$1 [y/N] " r || true
  [ "$r" = y ] || [ "$r" = yes ] || { echo "cancelled; nothing changed"; exit 130; }
}
record() { printf 'version=1\nenabled=%s\nat=%s\n' "$1" "$(date -u +%FT%TZ)" > "$state"; }
trap 'echo; echo "cancelled"; exit 130' INT TERM

plan
case "$cmd" in
  plan) [ "$cur" = yes ] && echo "next: ops/xone-monitoring.sh disable" || echo "next: ops/xone-monitoring.sh enable" ;;
  enable)
    [ -s "$dir/grafana_admin_password" ] || { echo "refused: create $dir/grafana_admin_password first (see docker-compose.yml)" >&2; exit 1; }
    ask "start monitoring?"
    "${dc[@]}" up -d
    record yes; echo "enabled; Grafana http://127.0.0.1:3000. Next: ops/xone-monitoring.sh disable" ;;
  disable)
    if [ $purge = 1 ]; then
      [ $yes = 1 ] || { echo "refused: --purge deletes metrics history; add --yes" >&2; exit 1; }
      "${dc[@]}" down -v; record no; echo "disabled; history deleted"
    else
      ask "stop monitoring (history kept)?"
      "${dc[@]}" down; record no; echo "disabled; history kept in volumes, enable reuses it"
    fi ;;
esac
