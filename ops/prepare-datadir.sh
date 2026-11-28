#!/usr/bin/env bash
# prepare-datadir.sh (#701): make a host directory usable as the /data bind mount of the xone
# image, which runs as the fixed non-root user 10001:10001. Preview by default; --apply changes
# ownership of that one directory tree only.
#
#   ops/prepare-datadir.sh /srv/xone/apothem                   # preview (rootful docker)
#   ops/prepare-datadir.sh /srv/xone/apothem --apply
#   ops/prepare-datadir.sh ~/xone-data --rootless --apply      # rootless podman/docker
#
# --rootless: the container's 10001 is a subordinate id on the host (first /etc/subuid range of
#   the current user + 10001 - 1); the change is made with `podman unshare chown` when podman
#   is installed, else with that host id directly (needs root).
# Refused: system paths (/, /etc, /usr, /var, /home, ...), symlinks, paths that are not
# directories, a datadir an xone process holds (LOCK), and a non-empty directory that is not
# an xone datadir (no xone-chain.json) unless --force.
set -euo pipefail

UID_IN=10001; GID_IN=10001
die() { echo "prepare-datadir: $*" >&2; exit 1; }

dir=""; apply=0; rootless=0; force=0
for a in "$@"; do
  case "$a" in
    --apply) apply=1 ;;
    --rootless) rootless=1 ;;
    --force) force=1 ;;
    -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $a" ;;
    *) [ -z "$dir" ] || die "one directory only"; dir=$a ;;
  esac
done
[ -n "$dir" ] || die "usage: prepare-datadir.sh <dir> [--apply] [--rootless] [--force]"
[ -L "$dir" ] && die "$dir is a symlink: pass the real directory"
[ ! -e "$dir" ] || [ -d "$dir" ] || die "$dir exists and is not a directory"

# resolve the path without creating it: a preview changes nothing
if [ -d "$dir" ]; then real=$(cd "$dir" && pwd -P)
else
  parent=$(dirname "$dir"); [ -d "$parent" ] || die "$parent does not exist"
  real=$(cd "$parent" && pwd -P)/$(basename "$dir"); real=${real#/}; real=/$real
fi
case "$real" in
  /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib|/data)
    die "$real is a system path: use a dedicated directory below it (e.g. /srv/xone/<network>)" ;;
  /bin/*|/boot/*|/dev/*|/etc/*|/lib/*|/lib64/*|/proc/*|/run/*|/sbin/*|/sys/*|/usr/*)
    die "$real is under a system directory" ;;
esac
[ "$real" = "$(cd ~ 2>/dev/null && pwd -P)" ] && die "$real is a home directory: use a dedicated directory below it"

# an xone running on it holds an exclusive flock on LOCK
if [ -e "$real/LOCK" ] && command -v flock >/dev/null 2>&1; then
  flock -n "$real/LOCK" true 2>/dev/null || die "$real is in use by a running xone (LOCK held): stop it first"
fi
if [ -d "$real" ] && [ -n "$(ls -A "$real")" ] && [ ! -e "$real/xone-chain.json" ] && [ $force = 0 ]; then
  die "$real is not empty and not an xone datadir (no xone-chain.json): pass --force if it is meant for xone"
fi

host_uid=$UID_IN; host_gid=$GID_IN; how=chown
if [ $rootless = 1 ]; then
  me=$(id -un)
  sub_u=$(awk -F: -v u="$me" -v i="$(id -u)" '$1 == u || $1 == i { print $2; exit }' /etc/subuid 2>/dev/null || true)
  sub_g=$(awk -F: -v u="$me" -v i="$(id -u)" '$1 == u || $1 == i { print $2; exit }' /etc/subgid 2>/dev/null || true)
  [ -n "$sub_u" ] && [ -n "$sub_g" ] || die "rootless: no /etc/subuid or /etc/subgid range for $me"
  host_uid=$((sub_u + UID_IN - 1)); host_gid=$((sub_g + GID_IN - 1))
  command -v podman >/dev/null 2>&1 && how="podman unshare chown"
fi

if [ -d "$real" ]; then
  total=$(find "$real" | wc -l)
  wrong=$(find "$real" \( ! -uid "$host_uid" -o ! -gid "$host_gid" \) | wc -l)
else total=1; wrong=1; fi
echo "directory:  $real"
echo "container:  uid $UID_IN gid $GID_IN -> host uid $host_uid gid $host_gid$([ $rootless = 1 ] && echo " (rootless mapping)")"
echo "to change:  $wrong of $total entries"
if [ "$wrong" = 0 ]; then echo "ok: nothing to change"; exit 0; fi
if [ $how = "podman unshare chown" ]; then cmd=(podman unshare chown -R "$UID_IN:$GID_IN" "$real")
else cmd=(chown -R "$host_uid:$host_gid" "$real"); fi
if [ $apply = 0 ]; then
  [ -d "$real" ] || echo "would run:  mkdir -p $real"
  echo "would run:  ${cmd[*]}"
  echo "preview only: add --apply"
  exit 0
fi
mkdir -p "$real"
"${cmd[@]}"
chmod 0750 "$real"
echo "done: ${cmd[*]}; $real is mode 0750"
