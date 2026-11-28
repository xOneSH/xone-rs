#!/usr/bin/env bash
# xone-storage-grow.sh (#746): plan growing the LVM volume under a datadir. Read-only: it prints
# the checks and the commands for you to run; it never runs them, never formats and never shrinks.
#
#   ops/xone-storage-grow.sh DIR --add 100G
#
# Supported layout: DIR on an ext4 or xfs filesystem directly on one LVM logical volume. The plan
# names the exact device (/dev/<vg>/<lv>, its mapper path and UUID), the free space in the volume
# group, and the filesystem size before and after. It stops when the device is not LVM, when the
# volume group, the volume or the free space is ambiguous or short, or when --add is not a growth.
# Growing a mounted ext4/xfs volume online keeps the chain, the node key and the datadir identity:
# only the filesystem size changes.
set -euo pipefail

die() { echo "xone-storage-grow: stop: $1" >&2; exit "${2:-1}"; }
d=${1:-}; [ "${2:-}" = --add ] && add=${3:-} || add=""
[ -n "$d" ] && [ -n "$add" ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[ -d "$d" ] || die "no directory $d" 2
[[ "$add" =~ ^([1-9][0-9]*)([GT])$ ]] || die "--add must be a positive size like 100G or 1T (the tool never shrinks)" 2
addg=${BASH_REMATCH[1]}; [ "${BASH_REMATCH[2]}" = T ] && addg=$((addg * 1024))

read -r src fs size mnt < <(df -PT -k "$d" | awk 'NR==2 { print $1, $2, $3, $7 }')
case "$fs" in ext4|xfs) ;; *) die "filesystem $fs on $mnt is not ext4 or xfs" ;; esac
command -v lvs >/dev/null || die "lvs not found: LVM tools are missing or $src is not LVM"
# exactly one LV must back the device
lv=$(lvs --noheadings --separator '|' -o vg_name,lv_name,lv_path,lv_dm_path,lv_uuid,lv_size --units g --nosuffix "$src" 2>/dev/null | sed 's/^ *//') \
  || die "$src is not an LVM logical volume"
[ "$(grep -c . <<<"$lv")" = 1 ] || die "$src maps to $(grep -c . <<<"$lv") logical volumes; resolve by hand"
IFS='|' read -r vg lvn path dm uuid lvsize <<<"$lv"
[ "$(vgs --noheadings -o vg_name 2>/dev/null | grep -cx " *$vg")" = 1 ] || die "volume group name $vg is ambiguous or missing"
vfree=$(vgs --noheadings --units g --nosuffix -o vg_free "$vg" | tr -d ' ')
awk -v f="$vfree" -v a="$addg" 'BEGIN { exit !(f >= a) }' || die "volume group $vg has ${vfree}G free, ${addg}G asked; add a physical volume first (pvcreate, vgextend)"

grow=$( [ "$fs" = xfs ] && echo "xfs_growfs $mnt" || echo "resize2fs $path")
cat <<PLAN
directory:   $d on $mnt ($fs)
device:      $path ($dm), LV uuid $uuid
volume:      $vg/$lvn ${lvsize}G -> $(awk -v s="$lvsize" -v a="$addg" 'BEGIN { printf "%.2f", s + a }')G; group free ${vfree}G
filesystem:  $((size / 1048576)) GiB now
before you run anything:
  1. take a datadir backup or snapshot export (docs/ops/snapshot.md); a backup must exist off this volume
  2. check that $path is the volume above: lvdisplay $path
  3. rehearse on a disposable VM with the same layout first
commands (run them yourself, as root, one at a time):
  lvextend -L +${addg}G $path
  $grow
  df -h $mnt
the node can keep running: both steps work online and change no file in the datadir.
PLAN
