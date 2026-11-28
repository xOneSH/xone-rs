#!/usr/bin/env bash
# xone-resync.sh (#654): start a follower's chain over from empty without losing who it is.
#
#   ops/xone-resync.sh DATADIR [--instance NAME] [--apply]   # preview, then quarantine chain data
#   ops/xone-resync.sh DATADIR --restore QUARANTINE           # put quarantined chain data back
#
# Kept in place (custody): nodekey, keystore/, jwt.hex, static-nodes.json, trusted-nodes.json,
# *.toml, the signer safety record (xone/safety, safety/) and LOCK. Everything else (chain.mdbx,
# history segments, the chain marker, ...) is chain data: --apply moves it into
# DATADIR/.resync-quarantine-<time>/ (one rename per item, same filesystem), after writing the
# list of items there first. An interruption leaves each item either in place or in the
# quarantine; --restore puts them back. Nothing is deleted: remove the quarantine yourself after
# the new sync is healthy.
# Refused: a running xone (LOCK held; with --instance and systemd, --apply stops xone@NAME first),
# a signer (--mine/--unlock in /etc/xone/NAME.env or an unlocked etherbase), a directory that is
# not an xone datadir. The node is not started again; the next command is printed. History
# segments on another disk (--datadir.ancient) are not moved: move them yourself.
set -euo pipefail

die() { echo "xone-resync: $1" >&2; exit "${2:-1}"; }
dd=${1:-}; shift || true; inst=""; apply=0; restore=""
while [ $# -gt 0 ]; do
  case "$1" in
    --instance) inst=${2:?}; shift ;; --apply) apply=1 ;; --restore) restore=${2:?}; shift ;;
    *) die "unknown argument $1" 2 ;;
  esac
  shift
done
[ -n "$dd" ] && [ -d "$dd" ] && [ ! -L "$dd" ] || die "usage: xone-resync.sh DATADIR [--instance NAME] [--apply | --restore Q]" 2
dd=$(cd "$dd" && pwd -P)
[ -e "$dd/xone-chain.json" ] || [ -d "$dd/xone" ] || die "$dd is not an xone datadir (no xone-chain.json or xone/)" 2
[ -z "$inst" ] || [[ "$inst" =~ ^[A-Za-z0-9_-]+$ ]] || die "bad instance name" 2

held() { [ -e "$dd/LOCK" ] && command -v flock >/dev/null && ! flock -n "$dd/LOCK" true 2>/dev/null; }

if [ -n "$restore" ]; then
  q=$(cd "$restore" 2>/dev/null && pwd -P) || die "no quarantine $restore"
  [ "$(dirname "$q")" = "$dd" ] && [ -f "$q/.items" ] || die "$restore is not a quarantine of $dd"
  held && die "$dd is in use by a running xone: stop it first"
  while IFS= read -r it; do
    [ -e "$q/$it" ] || [ -L "$q/$it" ] || continue
    [ -e "$dd/$it" ] && die "$dd/$it exists (a new sync started?); move it away first; restored so far is in place"
    mkdir -p "$(dirname "$dd/$it")"; mv -T -- "$q/$it" "$dd/$it"; echo "restored $it"
  done < "$q/.items"
  rm -f "$q/.items"; rmdir "$q/xone" 2>/dev/null || true; rmdir "$q" 2>/dev/null || true
  echo "xone-resync: restored into $dd"; exit 0
fi

# signer refusal
if [ -n "$inst" ] && [ -r "/etc/xone/$inst.env" ] && grep -Eq -- '--mine|--unlock' "/etc/xone/$inst.env"; then
  die "refused: /etc/xone/$inst.env runs a signer (--mine/--unlock); resync a signer by hand"
fi
if pgrep -af 'xone' 2>/dev/null | grep -F -- "$dd" | grep -Eq -- '--mine|--unlock'; then
  die "refused: a signer runs on $dd"
fi

custody() {
  case "$1" in
    nodekey|keystore|jwt.hex|static-nodes.json|trusted-nodes.json|*.toml|safety|LOCK|xone/safety|.resync-quarantine-*) return 0 ;;
  esac
  return 1
}
items=()
for p in "$dd"/* "$dd"/.[!.]*; do
  [ -e "$p" ] || [ -L "$p" ] || continue
  n=${p#"$dd"/}
  if [ "$n" = xone ] && [ -d "$p" ] && [ ! -L "$p" ]; then
    for c in "$p"/* "$p"/.[!.]*; do
      [ -e "$c" ] || [ -L "$c" ] || continue; cn=xone/${c#"$p"/}
      custody "$cn" && echo "keep   $cn" || { items+=("$cn"); echo "chain  $cn ($(du -sh "$c" | cut -f1))"; }
    done
  elif custody "$n"; then echo "keep   $n"
  else items+=("$n"); echo "chain  $n ($(du -sh "$p" | cut -f1))"; fi
done
[ ${#items[@]} -gt 0 ] || { echo "xone-resync: no chain data in $dd; nothing to do"; exit 0; }
[ $apply = 1 ] || { echo "xone-resync: preview only; rerun with --apply (stops the node, quarantines the chain items above)"; exit 0; }

if held; then
  if [ -n "$inst" ] && command -v systemctl >/dev/null && systemctl is-active -q "xone@$inst"; then
    echo "stopping xone@$inst"; systemctl stop "xone@$inst"
  fi
  held && die "$dd is in use by a running xone: stop it first"
fi
q="$dd/.resync-quarantine-$(date +%Y%m%d%H%M%S)"
mkdir "$q"; printf '%s\n' "${items[@]}" > "$q/.items"
trap 'echo "xone-resync: interrupted; restore with: ops/xone-resync.sh $dd --restore $q" >&2; exit 130' INT TERM
for it in "${items[@]}"; do mkdir -p "$(dirname "$q/$it")"; mv -T -- "$dd/$it" "$q/$it"; done
echo "xone-resync: ${#items[@]} chain item(s) moved to $q; custody files untouched"
echo "next: ${inst:+systemctl start xone@$inst}${inst:-start the node again}; it syncs from genesis with the same node identity."
echo "undo: ops/xone-resync.sh $dd --restore $q; after a healthy sync: rm -rf $q"
