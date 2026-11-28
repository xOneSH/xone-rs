#!/usr/bin/env bash
# xone-ports.sh (#642): a collision-free port plan for several xone instances on one host.
#
#   ops/xone-ports.sh plan <instance> [--replace]   reserve a slot (or show the existing one)
#   ops/xone-ports.sh env <instance>                the run-xone.sh lines for /etc/xone/<instance>.env
#   ops/xone-ports.sh check <instance>              are the planned ports still free / ours?
#   ops/xone-ports.sh list | remove <instance>
#
# Slot k gives p2p tcp+udp 30303+k, http 8545+10k, ws 8546+10k, auth 8551+10k, metrics 6060+k:
# slot 0 is the stock single-node layout and no two slots share a port. A slot is taken only when
# no planned instance uses any of its ports and none of them is bound on this host (ss). The
# plan lives in $XONE_PORTS_FILE (default /etc/xone/ports.tsv), versioned, one line per instance.
# An existing plan is never changed silently: re-planning needs --replace. No daemon, no root
# needed beyond writing the plan file.
set -euo pipefail

FILE="${XONE_PORTS_FILE:-/etc/xone/ports.tsv}"
HEADER="# xone-ports v1: instance p2p http ws auth metrics"
MAX_SLOTS=100

die() { echo "xone-ports: $*" >&2; exit 1; }
ports_of() { local k=$1; echo "$((30303 + k)) $((8545 + 10 * k)) $((8546 + 10 * k)) $((8551 + 10 * k)) $((6060 + k))"; }
row() { [ -f "$FILE" ] && awk -v n="$1" '!/^#/ && $1 == n' "$FILE" || true; }

# Ports bound on this host, tcp and udp listeners (empty when ss is missing: plan only).
bound() {
  if command -v ss >/dev/null 2>&1; then
    ss -Hlntu 2>/dev/null | awk '{ n = split($5, a, ":"); print a[n] }' | sort -u
  fi
}

valid_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "instance name: letters, digits, . _ - only"; }

plan() {
  local name=$1 replace=${2:-}
  valid_name "$name"
  local have; have=$(row "$name")
  if [ -n "$have" ] && [ "$replace" != --replace ]; then
    echo "$have"; return 0
  fi
  local used busy k p ok
  used=$( { [ -f "$FILE" ] && awk -v n="$name" '!/^#/ && $1 != n { for (i = 2; i <= NF; i++) print $i }' "$FILE"; } || true)
  busy=$(bound)
  for ((k = 0; k < MAX_SLOTS; k++)); do
    ok=1
    for p in $(ports_of "$k"); do
      if grep -qx "$p" <<<"$used"; then ok=0; break; fi
      # a port the instance itself holds now (re-plan of a running node) does not block it
      if grep -qx "$p" <<<"$busy" && ! grep -qw "$p" <<<"$have"; then ok=0; break; fi
    done
    [ $ok = 1 ] && break
  done
  [ $ok = 1 ] || die "no free slot in $MAX_SLOTS"
  mkdir -p "$(dirname "$FILE")"
  local tmp; tmp=$(mktemp "$FILE.XXXXXX")
  { echo "$HEADER"; [ -f "$FILE" ] && awk -v n="$name" '!/^#/ && $1 != n' "$FILE"; echo "$name $(ports_of "$k")"; } >"$tmp"
  mv "$tmp" "$FILE"
  [ -z "$have" ] || echo "xone-ports: replaced: $have" >&2
  row "$name"
}

[ -f "$FILE" ] && ! head -1 "$FILE" | grep -q '^# xone-ports v1' && die "$FILE: not a v1 port plan"
case "${1:-}" in
  plan) [ -n "${2:-}" ] || die "plan <instance> [--replace]"; plan "$2" "${3:-}" ;;
  env)
    r=$(row "${2:?env <instance>}"); [ -n "$r" ] || die "${2}: not planned (run: plan ${2})"
    read -r _ p2p http ws auth metrics <<<"$r"
    printf 'P2P_PORT=%s\nHTTP_PORT=%s\nWS_PORT=%s\nAUTH_PORT=%s\nMETRICS_PORT=%s\n' "$p2p" "$http" "$ws" "$auth" "$metrics" ;;
  check)
    r=$(row "${2:?check <instance>}"); [ -n "$r" ] || die "${2}: not planned"
    read -r _ ports <<<"$r"; busy=$(bound); n=0
    for p in $ports; do grep -qx "$p" <<<"$busy" && { echo "in use: $p"; n=$((n + 1)); }; done
    echo "$2: $n of 5 planned ports bound now (expected 5 while it runs, 0 before its first start)" ;;
  list) [ -f "$FILE" ] && grep -v '^#' "$FILE" || true ;;
  remove)
    valid_name "${2:?remove <instance>}"; [ -n "$(row "$2")" ] || die "$2: not planned"
    tmp=$(mktemp "$FILE.XXXXXX"); { echo "$HEADER"; awk -v n="$2" '!/^#/ && $1 != n' "$FILE"; } >"$tmp"; mv "$tmp" "$FILE" ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
