#!/usr/bin/env bash
# xone-support-bundle.sh: one redacted archive for a failed onboarding, built offline.
#
#   ops/xone-support-bundle.sh [<instance>] [--datadir DIR] [--out FILE] [--max-bytes N]
#
# Collects, with no network access beyond the local node: xone --version, doctor, checkconfig,
# dumpconfig, the instance env file, the last hour of logs (ops/xone-logs.sh), the listener
# exposure report and a datadir listing (names and sizes only). Never collected: keystore/,
# the node key, password files, the safety record, chain data. Every member passes the same
# redaction as xone-logs.sh, plus env lines whose key names a secret. The archive is mode 0600
# and refused when larger than --max-bytes (default 5 MiB).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd); inst=""; dd=""; out=""; max=5242880
XONE_BIN="${XONE_BIN:-xone}"
while [ $# -gt 0 ]; do
  case "$1" in
    --datadir) dd=${2:?}; shift ;;
    --out) out=${2:?}; shift ;;
    --max-bytes) max=${2:?}; shift ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "xone-support-bundle: unknown option $1" >&2; exit 2 ;;
    *) inst=$1 ;;
  esac
  shift
done
env_file="${XONE_ENV_DIR:-/etc/xone}/$inst.env"
if [ -z "$dd" ] && [ -n "$inst" ] && [ -r "$env_file" ]; then dd=$(sed -n 's/^DATADIR=//p' "$env_file" | tail -1); fi
out=${out:-xone-support-$(hostname -s 2>/dev/null || echo host)-$(date -u +%Y%m%dT%H%M%SZ).tar.gz}
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT; b="$w/bundle"; mkdir "$b"

redact() {
  sed -E \
    -e 's#(--ethstats[= ]+[^: ]+:)[^@ ]+@#\1<redacted>@#g' \
    -e 's#([A-Za-z0-9_-]+:)[^@/ ]+@([A-Za-z0-9.-]+:[0-9]+)#\1<redacted>@\2#g' \
    -e 's#((Authorization|authorization): *(Bearer|Basic) +)[^ "]+#\1<redacted>#g' \
    -e 's#(Bearer +)[A-Za-z0-9._~+/=-]+#\1<redacted>#g' \
    -e 's#((password|passwd|secret|token|mnemonic|seed)[A-Za-z_]*"? *[=:] *"?)[^ ,"&]+#\1<redacted>#gI' \
    -e 's#(://[^:/@ ]+:)[^@/ ]+@#\1<redacted>@#g' \
    -e 's#([0-9a-fA-F]{64})#<redacted-hex64>#g'
}
grab() { local name=$1; shift; { "$@" 2>&1 || echo "(exit $?)"; } | redact > "$b/$name"; }
dda=(); [ -z "$dd" ] || dda=(--datadir "$dd")

grab version.txt "$XONE_BIN" --version
grab doctor.txt "$XONE_BIN" doctor "${dda[@]}"
grab checkconfig.txt "$XONE_BIN" checkconfig "${dda[@]}"
grab dumpconfig.toml "$XONE_BIN" dumpconfig "${dda[@]}"
if [ -n "$inst" ]; then
  [ ! -r "$env_file" ] || grep -viE '^[[:space:]]*(export[[:space:]]+)?[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|KEY|MNEMONIC|SEED|ETHSTATS)[A-Z0-9_]*=' "$env_file" | redact > "$b/instance.env"
  grab logs.txt "$here/xone-logs.sh" "$inst" --since 1h --tail 5000
fi
grab exposure.txt "$here/xone-exposure.sh"
if [ -n "$dd" ] && [ -d "$dd" ]; then
  # names and sizes only, never contents; key material is not even listed by name
  grab datadir-listing.txt find "$dd" -maxdepth 3 \( -path "$dd/keystore" -o -name nodekey -o -path "*/xone/safety" \) -prune -o -printf '%M %s %p\n'
fi
printf 'xone support bundle\ncreated %s\ninstance %s\ndatadir %s\n' "$(date -u +%FT%TZ)" "${inst:--}" "${dd:--}" > "$b/README.txt"

umask 077
tar -C "$w" -czf "$w/out.tgz" bundle
size=$(stat -c %s "$w/out.tgz")
[ "$size" -le "$max" ] || { echo "xone-support-bundle: archive is $size bytes > --max-bytes $max; nothing written" >&2; exit 1; }
cp "$w/out.tgz" "$out"; chmod 600 "$out"
echo "wrote $out ($size bytes): review it before you share it"
