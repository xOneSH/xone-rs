#!/bin/sh
# Prometheus scrape targets for several xone instances on one host or fleet (#663).
# Each instance is one file in ops/prometheus/targets/ (file_sd, picked up without a restart);
# removing the file stops its scrape.
#
#   ops/prometheus/xone-targets.sh set apothem-1 10.0.0.5:6060 apothem
#   ops/prometheus/xone-targets.sh set mainnet-1 10.0.0.6:6061 xdcmainnet
#   ops/prometheus/xone-targets.sh remove apothem-1
#   ops/prometheus/xone-targets.sh list
#
# A target is host:port of the node's --metrics.addr/--metrics.port, never a URL: user:password@,
# schemes and paths are refused, so no credential can land in a target or its labels.
set -eu
dir="${XONE_TARGETS_DIR:-$(dirname "$0")/targets}"
die() { echo "xone-targets: $*" >&2; exit 2; }
name_ok() { printf '%s' "$1" | grep -Eq '^[a-z0-9][a-z0-9_.-]{0,62}$' || die "instance name '$1': use a-z, 0-9, . _ -"; }
case "${1:-}" in
  set)
    [ $# -ge 3 ] && [ $# -le 4 ] || die "usage: set NAME HOST:PORT [NETWORK]"
    name_ok "$2"
    printf '%s' "$3" | grep -Eq '^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$' \
      || die "target '$3': host:port only (no scheme, user, password or path)"
    net="${4:-unknown}"; printf '%s' "$net" | grep -Eq '^[a-z0-9_-]+$' || die "network '$net'"
    mkdir -p "$dir"
    tmp="$dir/.$2.json.tmp"
    printf '[{"targets":["%s"],"labels":{"node":"%s","network":"%s"}}]\n' "$3" "$2" "$net" > "$tmp"
    mv "$tmp" "$dir/$2.json"
    echo "scraping $2 at $3" ;;
  remove)
    [ $# -eq 2 ] || die "usage: remove NAME"
    name_ok "$2"
    [ -f "$dir/$2.json" ] || die "no instance $2"
    rm -f "$dir/$2.json"; echo "stopped scraping $2" ;;
  list)
    for f in "$dir"/*.json; do [ -f "$f" ] && cat "$f"; done; true ;;
  *) die "usage: set NAME HOST:PORT [NETWORK] | remove NAME | list" ;;
esac
