#!/usr/bin/env bash
# xone-storage.sh (#680): check where a datadir would live, and make the node refuse to start
# when its disk is not mounted (so it never fills the root disk instead).
#
#   ops/xone-storage.sh plan  DIR                       # read-only report + mount instructions
#   ops/xone-storage.sh guard INSTANCE DIR [--apply]    # systemd drop-in for xone@INSTANCE
#
# plan shows the filesystem, mount point, source device and its UUID, capacity, whether the mount
# is in /etc/fstab (survives a reboot) and whether DIR is on the root filesystem. It prints the
# fstab line to add; it never formats, mounts or writes anything.
# guard writes /etc/systemd/system/xone@INSTANCE.service.d/10-storage.conf (SYSTEMD_DIR
# overrides /etc/systemd/system) with RequiresMountsFor=DIR and an ExecStartPre that fails unless
# the mount point is mounted. Preview without --apply. Then: systemctl daemon-reload.
set -euo pipefail

die() { echo "xone-storage: $1" >&2; exit "${2:-2}"; }
cmd=${1:-}; shift || true

info() { # info DIR -> sets mnt src fs size avail
  local d=$1
  read -r src fs size avail mnt < <(df -PT -k "$d" | awk 'NR==2 { print $1, $2, $3, $5, $7 }')
}

case "$cmd" in
  plan)
    d=${1:-}; [ -n "$d" ] || die "usage: plan DIR"
    t=$d; while [ ! -e "$t" ]; do t=$(dirname "$t"); done   # DIR may not exist yet
    info "$t"
    uuid=$(blkid -s UUID -o value "$src" 2>/dev/null || findmnt -no UUID "$mnt" 2>/dev/null || true)
    echo "directory: $d$([ "$t" != "$d" ] && echo " (does not exist yet; measured at $t)")"
    echo "mount point: $mnt  filesystem: $fs  device: $src  uuid: ${uuid:-unknown}"
    echo "capacity: $((size / 1048576)) GiB, free $((avail / 1048576)) GiB"
    rootdev=$(df -P / | awk 'NR==2 { print $1 }')
    if [ "$mnt" = / ] || [ "$src" = "$rootdev" ]; then
      echo "warn: $d is on the root filesystem; a full chain disk then stops the whole host. Mount a data disk first."
      exit 1
    fi
    case "$fs" in tmpfs|ramfs|overlay) echo "warn: $fs does not keep data across a reboot (or the container); choose a disk"; exit 1 ;; esac
    if awk -v m="$mnt" '$1 !~ /^#/ && $2 == m { f = 1 } END { exit !f }' /etc/fstab 2>/dev/null; then
      echo "reboot: $mnt is in /etc/fstab (mounted again after a reboot)"
    else
      echo "reboot: $mnt is NOT in /etc/fstab; after a reboot it will be missing. Add:"
      echo "  UUID=${uuid:-<uuid from blkid>} $mnt $fs defaults,noatime 0 2"
    fi
    echo "next: ops/xone-storage.sh guard <instance> $d --apply" ;;
  guard)
    inst=${1:-}; d=${2:-}; apply=0; [ "${3:-}" = --apply ] && apply=1
    [[ "$inst" =~ ^[A-Za-z0-9_-]+$ ]] && [ -n "$d" ] || die "usage: guard INSTANCE DIR [--apply]"
    case "$d" in /*) ;; *) die "DIR must be absolute" ;; esac
    [[ "$d" =~ ^[A-Za-z0-9/._-]+$ ]] || die "DIR may hold only letters, digits and / . _ -"
    [ -d "$d" ] || die "no directory $d (mount the disk and create it first)"
    info "$d"; [ "$mnt" != / ] || die "$d is on the root filesystem; nothing to guard" 1
    out="${SYSTEMD_DIR:-/etc/systemd/system}/xone@$inst.service.d/10-storage.conf"
    body="# xone-storage.sh (#680): do not start xone@$inst unless $mnt is mounted
[Unit]
RequiresMountsFor=$d
[Service]
ExecStartPre=/usr/bin/mountpoint -q $mnt"
    echo "$out:"; echo "$body"
    [ $apply = 1 ] || { echo "preview only; rerun with --apply"; exit 0; }
    mkdir -p "$(dirname "$out")"; printf '%s\n' "$body" > "$out.tmp" && mv -f "$out.tmp" "$out"
    echo "written. next: systemctl daemon-reload && systemctl restart xone@$inst" ;;
  -h|--help|"") sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; [ -n "$cmd" ] || exit 2 ;;
  *) die "use plan or guard" ;;
esac
