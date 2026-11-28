#!/usr/bin/env bash
# xone-staging.sh (#719): list, and on request remove, staging left by interrupted installs and
# snapshot checks.
#
#   ops/xone-staging.sh [--root /opt/xone-versions] [--link /opt/xone] [--datadir DIR]...
#                       [--min-age 60] [--clean]
#
# Candidates are only these installer/snapshot-owned names:
#   <root>/.incoming.*              xone-install.sh extraction dirs
#   <link>.new.<pid>                xone-install.sh half-made link (a symlink, never followed)
#   <datadir>/snapshot-verify-<pid>.part   verify staging of a killed `xone snapshot verify`
# Kept and reported, never removed: anything younger than --min-age minutes, anything whose
# owning pid is alive, anything a process has open, and <datadir>/snapshot.part (the next
# snapshot import resumes from it). Chain files, keys and installed versions do not match the
# patterns and are never candidates. Without --clean nothing is changed. Ctrl-C stops between items.
set -euo pipefail

root=${XONE_ROOT:-/opt/xone-versions}; link=${XONE_LINK:-/opt/xone}; age=60; clean=0; dds=()
while [ $# -gt 0 ]; do
  case "$1" in
    --root) root=${2:?}; shift ;; --link) link=${2:?}; shift ;;
    --datadir) dds+=("${2:?}"); shift ;; --min-age) age=${2:?}; shift ;;
    --clean) clean=1 ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "xone-staging: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$age" =~ ^[0-9]+$ ]] || { echo "xone-staging: --min-age is minutes" >&2; exit 2; }
for d in "${dds[@]}"; do [ -d "$d" ] || { echo "xone-staging: no datadir $d" >&2; exit 2; }; done
trap 'echo "xone-staging: cancelled"; exit 130' INT TERM

open_files=$(find /proc/[0-9]*/fd -maxdepth 1 -type l -printf '%l\n' 2>/dev/null | sort -u || true)
total=0; n=0
size() { du -sk "$1" 2>/dev/null | cut -f1; }
consider() { # consider <path> <owning pid or ->
  local p=$1 pid=$2 kb mins
  kb=$( [ -L "$p" ] && echo 0 || size "$p")
  mins=$(( ($(date +%s) - $(stat -c %Y "$p")) / 60 ))
  if [ "$pid" != - ] && kill -0 "$pid" 2>/dev/null; then echo "keep   $p (${kb} KiB): pid $pid is running"; return; fi
  if grep -qxF "$p" <<<"$open_files" || grep -qF "$p/" <<<"$open_files"; then echo "keep   $p (${kb} KiB): open by a process"; return; fi
  if [ $mins -lt "$age" ]; then echo "keep   $p (${kb} KiB): ${mins} min old, under --min-age $age"; return; fi
  total=$((total + kb)); n=$((n + 1))
  if [ $clean = 1 ]; then rm -rf -- "$p"; echo "removed $p (${kb} KiB, ${mins} min old)"
  else echo "stale  $p (${kb} KiB, ${mins} min old)"; fi
}

shopt -s nullglob
for p in "$root"/.incoming.*; do [ -d "$p" ] && [ ! -L "$p" ] && consider "$p" -; done
for p in "$link".new.*; do [ -L "$p" ] && [[ ${p##*.} =~ ^[0-9]+$ ]] && consider "$p" "${p##*.}"; done
for d in "${dds[@]}"; do
  for p in "$d"/snapshot-verify-*.part; do
    pid=${p##*snapshot-verify-}; pid=${pid%.part}
    [ -f "$p" ] && [ ! -L "$p" ] && [[ $pid =~ ^[0-9]+$ ]] && consider "$p" "$pid"
  done
  [ -e "$d/snapshot.part" ] && echo "keep   $d/snapshot.part ($(size "$d/snapshot.part") KiB): the next snapshot import resumes from it"
done
if [ $clean = 1 ]; then echo "xone-staging: removed $n item(s), $((total / 1024)) MiB reclaimed"
elif [ $n -gt 0 ]; then echo "xone-staging: $n stale item(s), $((total / 1024)) MiB reclaimable; next: rerun with --clean"
else echo "xone-staging: nothing to reclaim"; fi
