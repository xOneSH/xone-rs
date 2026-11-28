#!/usr/bin/env bash
# xone-adopt.sh (#694): bring an existing, hand-made xone installation under the managed helpers
# without re-initialising anything.
#
#   ops/xone-adopt.sh DATADIR --instance NAME            # inventory and plan; changes nothing
#   ops/xone-adopt.sh DATADIR --instance NAME --apply    # record the instance
#
# Inventory: the chain marker (chain id, genesis), node identity present, xone processes on DATADIR
# (with their ports from the command line), env files in $XONE_ETC (default /etc/xone) and systemd
# units that name DATADIR. Rejected: a DATADIR that two different env files or units claim, an
# instance NAME already recorded for another datadir, or a datadir already recorded under another
# name. --apply only writes $XONE_ETC/instances/NAME.json (version 1: name, datadir, chain id,
# genesis, owner); no file in DATADIR is touched and no process is started or stopped, so a
# second node never starts on the same datadir.
set -euo pipefail

etc=${XONE_ETC:-/etc/xone}; sd=${SYSTEMD_DIR:-/etc/systemd/system}
die() { echo "xone-adopt: $1" >&2; exit "${2:-1}"; }
dd=${1:-}; shift || true; inst=""; apply=0
while [ $# -gt 0 ]; do case "$1" in --instance) inst=${2:?}; shift ;; --apply) apply=1 ;; *) die "unknown argument $1" 2 ;; esac; shift; done
[ -n "$dd" ] && [[ "$inst" =~ ^[A-Za-z0-9_-]+$ ]] || die "usage: xone-adopt.sh DATADIR --instance NAME [--apply]" 2
[ -d "$dd" ] || die "no directory $dd" 2
dd=$(cd "$dd" && pwd -P)
[ -f "$dd/xone-chain.json" ] || die "$dd has no xone-chain.json: not an initialised xone datadir (nothing to adopt)" 2
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }
cid=$(field "$dd/xone-chain.json" chain_id); gh=$(field "$dd/xone-chain.json" genesis_hash)
echo "datadir: $dd  chain $cid  genesis $gh"
[ -f "$dd/nodekey" ] && echo "node identity: $dd/nodekey (kept as is)" || echo "node identity: none yet (created on first start)"

owners=()
shopt -s nullglob
for e in "$etc"/*.env; do
  d=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\{0,1\}DATADIR=["'\'']\{0,1\}\([^"'\'' #]*\).*/\2/p' "$e" | tail -1)
  [ -n "$d" ] && [ -d "$d" ] && [ "$(cd "$d" && pwd -P)" = "$dd" ] && { owners+=("env:$(basename "$e" .env)"); echo "env file: $e"; }
done
for u in "$sd"/*.service; do
  grep -qF -- "$dd" "$u" 2>/dev/null && { owners+=("unit:$(basename "$u")"); echo "unit: $u"; }
done
while read -r pid args; do
  [[ "$args" == *"$dd"* ]] || continue
  ports=$(grep -oE -- '--(port|http\.port|ws\.port|authrpc\.port|metrics\.port)[= ][0-9]+' <<<"$args" | tr '\n' ' ' || true)
  echo "process: pid $pid ${ports:-(default ports)}"
done < <(pgrep -a -x xone 2>/dev/null || true)
names=$(printf '%s\n' "${owners[@]}" | sed 's/^[a-z]*://; s/^xone@//; s/\.service$//' | sort -u | grep -c . || true)
[ "$names" -le 1 ] || die "rejected: several owners claim $dd: ${owners[*]}"
envname=$(printf '%s\n' "${owners[@]}" | sed -n 's/^env://p' | sort -u)
[ -z "$envname" ] || [ "$envname" = "$inst" ] || die "rejected: $dd belongs to $etc/$envname.env (xone@$envname), not instance $inst"
rec="$etc/instances/$inst.json"
if [ -f "$rec" ]; then
  [ "$(field "$rec" datadir)" = "$dd" ] || die "rejected: instance $inst is already recorded for $(field "$rec" datadir)"
  echo "already adopted: $rec"; exit 0
fi
for r in "$etc"/instances/*.json; do
  [ "$(field "$r" datadir)" = "$dd" ] && die "rejected: $dd is already recorded as $(basename "$r" .json)"
done
echo "plan: write $rec; nothing in $dd changes; no process is started"
[ $apply = 1 ] || { echo "next: rerun with --apply"; exit 0; }
mkdir -p "$etc/instances"
printf '{"version":1,"name":"%s","datadir":"%s","chain_id":%s,"genesis_hash":"%s","owner":"%s","adopted_at":"%s"}\n' \
  "$inst" "$dd" "$cid" "$gh" "${owners[0]:-manual}" "$(date -u +%FT%TZ)" > "$rec.tmp" && mv "$rec.tmp" "$rec"
echo "adopted: $rec"
