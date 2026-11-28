#!/usr/bin/env bash
# xone-instances.sh (#633): a registry of the xone instances on this host, so several (for
# example two Apothem followers) coexist without sharing a service name, a port or a datadir.
#
#   ops/xone-instances.sh list
#   ops/xone-instances.sh add NAME --network apothem [--datadir DIR]   # inventory, then register
#   ops/xone-instances.sh show NAME                                    # the resolved configuration
#   ops/xone-instances.sh remove NAME                                  # registry entry only
#
# Each entry is $XONE_ETC/instances/NAME.json (default /etc/xone; version 1: name, network,
# datadir, unit xone@NAME, ports). Ports come from ops/xone-ports.sh (its plan file
# $XONE_PORTS_FILE, default $XONE_ETC/ports.tsv), so no two instances share one. add first lists
# what already exists (registry entries, /etc/xone/*.env, directories under the data root) and
# refuses a name, unit or datadir already in use; the default datadir is $XONE_DATA_ROOT/NAME
# (default /data/xone). show prints the same lines every time for the same entry. remove deletes
# only the entry and its port reservation; the datadir and env file stay. No key, password or
# secret is stored.
set -euo pipefail

etc=${XONE_ETC:-/etc/xone}; root=${XONE_DATA_ROOT:-/data/xone}; reg="$etc/instances"
export XONE_PORTS_FILE=${XONE_PORTS_FILE:-$etc/ports.tsv}
ports="$(dirname "$0")/xone-ports.sh"
die() { echo "xone-instances: $1" >&2; exit "${2:-1}"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$1" "$2"; }
cmd=${1:-list}; name=${2:-}
[ "$cmd" = list ] || [[ "$name" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "NAME: letters, digits, _ and -" 2
shopt -s nullglob

case "$cmd" in
  list)
    n=0
    for f in "$reg"/*.json; do n=$((n + 1)); printf '%-16s %-11s %s  unit xone@%s\n' "$(field "$f" name)" "$(field "$f" network)" "$(field "$f" datadir)" "$(field "$f" name)"; done
    [ $n -gt 0 ] || echo "no instances registered in $reg" ;;
  add)
    shift 2; net=""; dd=""
    while [ $# -gt 0 ]; do case "$1" in --network) net=${2:?}; shift ;; --datadir) dd=${2:?}; shift ;; *) die "unknown argument $1" 2 ;; esac; shift; done
    case "$net" in apothem|xdcmainnet|xdcdevnet|net2040) ;; *) die "--network apothem|xdcmainnet|xdcdevnet|net2040" 2 ;; esac
    dd=${dd:-$root/$name}; case "$dd" in /*) ;; *) die "--datadir must be absolute" 2 ;; esac
    echo "existing instances:"; "$0" list | sed 's/^/  /'
    for e in "$etc"/*.env; do echo "  env file: $e"; done
    for d in "$root"/*/; do echo "  datadir on disk: ${d%/}"; done
    [ ! -e "$reg/$name.json" ] || die "instance $name is already registered"
    [ ! -e "$etc/$name.env" ] || die "$etc/$name.env exists: unit xone@$name is taken (adopt it with ops/xone-adopt.sh instead)"
    for f in "$reg"/*.json; do [ "$(field "$f" datadir)" != "$dd" ] || die "datadir $dd belongs to instance $(field "$f" name)"; done
    [ ! -e "$dd" ] || [ -z "$(ls -A "$dd" 2>/dev/null)" ] || die "$dd exists and is not empty; choose another --datadir or adopt it"
    read -r _ p2p http ws auth metrics < <("$ports" plan "$name")
    mkdir -p "$reg"
    printf '{"version":1,"name":"%s","network":"%s","datadir":"%s","unit":"xone@%s","ports":{"p2p":%s,"http":%s,"ws":%s,"auth":%s,"metrics":%s}}\n' \
      "$name" "$net" "$dd" "$name" "$p2p" "$http" "$ws" "$auth" "$metrics" > "$reg/$name.json.tmp" && mv "$reg/$name.json.tmp" "$reg/$name.json"
    echo "registered $name"; "$0" show "$name" ;;
  show)
    f="$reg/$name.json"; [ -f "$f" ] || die "no instance $name"
    python3 - "$f" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
p = d["ports"]
print(f"# /etc/xone/{d['name']}.env for unit {d['unit']} (registry {sys.argv[1]})")
print(f"NETWORK={d['network']}\nDATADIR={d['datadir']}")
print(f"P2P_PORT={p['p2p']}\nHTTP_PORT={p['http']}\nWS_PORT={p['ws']}\nAUTH_PORT={p['auth']}\nMETRICS_PORT={p['metrics']}")
PY
    ;;
  remove)
    f="$reg/$name.json"; [ -f "$f" ] || die "no instance $name"
    dd=$(field "$f" datadir); rm -f "$f"; "$ports" remove "$name" >/dev/null 2>&1 || true
    echo "removed registry entry $name; datadir $dd and any env file are kept" ;;
  *) die "use list, add, show or remove" 2 ;;
esac
