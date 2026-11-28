#!/usr/bin/env bash
# xone-uninstall.sh (#635): remove the xone software this repository's helpers installed, and
# keep every chain, key and safety file.
#
#   ops/xone-uninstall.sh            # plan: what would be removed and what is kept
#   ops/xone-uninstall.sh --apply    # stop/disable xone@ units, remove the managed software
#
# Removed with --apply: running xone@<inst> units are stopped and disabled; their xone-owned
# drop-ins (xone@<inst>.service.d/10-storage.conf from xone-storage.sh) are removed; the
# versions of xone-install.sh ($XONE_ROOT, default /opt/xone-versions) and the $XONE_LINK symlink
# (default /opt/xone). Kept, always: /etc/xone/*.env, every datadir (DATADIR of each env file,
# /data/xone/*), keystores, node keys and safety records. A .deb/.rpm install is reported and left
# to the package manager (apt remove xone / dnf remove xone). No other service is touched.
# Deleting chain data is a separate step: ops/xone-resync.sh (quarantine), then rm by hand.
set -euo pipefail

apply=0; [ "${1:-}" = --apply ] && apply=1
[ $# -le 1 ] && { [ $# = 0 ] || [ $apply = 1 ]; } || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
root=${XONE_ROOT:-/opt/xone-versions}; link=${XONE_LINK:-/opt/xone}
sd=${SYSTEMD_DIR:-/etc/systemd/system}; etc=${XONE_ETC:-/etc/xone}; sc=${SYSTEMCTL:-systemctl}
rm_list=(); units=()

shopt -s nullglob
if command -v "$sc" >/dev/null; then
  while read -r u _; do [[ $u =~ ^xone@[A-Za-z0-9_-]+\.service$ ]] && units+=("$u"); done \
    < <("$sc" list-units --all --plain --no-legend 'xone@*' 2>/dev/null || true)
  for f in "$sd"/multi-user.target.wants/xone@*.service; do
    u=$(basename "$f"); [[ " ${units[*]} " == *" $u "* ]] || units+=("$u")
  done
fi
for u in "${units[@]}"; do echo "stop+disable $u"; done
for f in "$sd"/xone@*.service.d/10-storage.conf; do rm_list+=("$f"); done
[ -d "$root/versions" ] && rm_list+=("$root")
[ -L "$link" ] && rm_list+=("$link")
[ -e "$link" ] && [ ! -L "$link" ] && echo "keep   $link: not a symlink made by xone-install.sh"
for f in "${rm_list[@]}"; do echo "remove $f"; done
if command -v dpkg-query >/dev/null && dpkg-query -W -f='${Status}' xone 2>/dev/null | grep -q installed; then
  echo "package: xone .deb installed; remove it with: apt remove xone (keeps /etc/xone and data)"
elif command -v rpm >/dev/null && rpm -q xone >/dev/null 2>&1; then
  echo "package: xone .rpm installed; remove it with: dnf remove xone (keeps /etc/xone and data)"
fi
for e in "$etc"/*.env; do
  echo "keep   $e"
  d=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\{0,1\}DATADIR=["'\'']\{0,1\}\([^"'\'' #]*\).*/\2/p' "$e" | tail -1)
  [ -n "$d" ] && echo "keep   $d (datadir: chain, keys, safety record)"
done
for d in /data/xone/*; do [ -d "$d" ] && echo "keep   $d (datadir)"; done
[ $apply = 1 ] || { echo "xone-uninstall: plan only; rerun with --apply"; exit 0; }

trap 'echo "xone-uninstall: cancelled; rerun to finish (each step is idempotent)" >&2; exit 130' INT TERM
for u in "${units[@]}"; do "$sc" disable --now "$u" >/dev/null 2>&1 || "$sc" stop "$u" || true; echo "stopped $u"; done
for f in "${rm_list[@]}"; do
  rm -rf -- "$f"; echo "removed $f"
  [[ $f == */10-storage.conf ]] && rmdir "$(dirname "$f")" 2>/dev/null || true
done
[ ${#units[@]} = 0 ] || "$sc" daemon-reload 2>/dev/null || true
echo "xone-uninstall: done; data, keys and env files kept"
