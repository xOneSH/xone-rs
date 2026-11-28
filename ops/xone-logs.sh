#!/usr/bin/env bash
# xone-logs.sh (#658): one command for the logs of an xone instance, systemd or container.
#
#   ops/xone-logs.sh apothem --since 1h                 # systemd unit xone@apothem
#   ops/xone-logs.sh --container xone-apothem --since "2026-11-15 10:00" --until 30m
#   ops/xone-logs.sh apothem --follow                   # Ctrl-C stops reading, not the node
#
# --since / --until take the same values for both runtimes: a duration ago (30s, 10m, 2h, 1d)
# or a date `date -d` understands. --tail N (default 200) lines; output is capped at
# --max-bytes (default 1 MiB) unless following. Secrets are redacted on the way out: the
# ethstats secret (name:SECRET@host), Authorization/Bearer tokens, password=/secret=/token=
# values and URL credentials (user:pass@).
set -euo pipefail

inst=""; ctr=""; since=""; until=""; tail=200; follow=0; max=1048576
DOCKER="${DOCKER:-docker}"; JOURNALCTL="${JOURNALCTL:-journalctl}"
die() { echo "xone-logs: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --container) ctr=${2:?}; shift ;;
    --since) since=${2:?}; shift ;;
    --until) until=${2:?}; shift ;;
    --tail) tail=${2:?}; shift ;;
    --max-bytes) max=${2:?}; shift ;;
    -f|--follow) follow=1 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) inst=$1 ;;
  esac
  shift
done
[[ "$tail" =~ ^[0-9]+$ ]] && [[ "$max" =~ ^[0-9]+$ ]] || die "--tail and --max-bytes take numbers"
[ -n "$inst$ctr" ] || die "give an instance (systemd xone@<instance>) or --container <name>"

# one time value -> epoch seconds, the same for both runtimes
epoch() {
  local v=$1
  if [[ "$v" =~ ^([0-9]+)([smhd])$ ]]; then
    local n=${BASH_REMATCH[1]} u
    case ${BASH_REMATCH[2]} in s) u=seconds ;; m) u=minutes ;; h) u=hours ;; d) u=days ;; esac
    date -d "-$n $u" +%s
  else
    date -d "$v" +%s 2>/dev/null || die "cannot read time '$v'"
  fi
}

redact() {
  sed -E \
    -e 's#(--ethstats[= ]+[^: ]+:)[^@ ]+@#\1<redacted>@#g' \
    -e 's#([A-Za-z0-9_-]+:)[^@/ ]+@([A-Za-z0-9.-]+:[0-9]+)#\1<redacted>@\2#g' \
    -e 's#((Authorization|authorization): *(Bearer|Basic) +)[^ "]+#\1<redacted>#g' \
    -e 's#(Bearer +)[A-Za-z0-9._~+/=-]+#\1<redacted>#g' \
    -e 's#((password|passwd|secret|token)[=:] *)[^ ,"&]+#\1<redacted>#gI' \
    -e 's#(://[^:/@ ]+:)[^@/ ]+@#\1<redacted>@#g'
}

args=()
if [ -n "$ctr" ]; then
  [ -z "$since" ] || args+=(--since "$(date -u -d "@$(epoch "$since")" +%Y-%m-%dT%H:%M:%SZ)")
  [ -z "$until" ] || args+=(--until "$(date -u -d "@$(epoch "$until")" +%Y-%m-%dT%H:%M:%SZ)")
  args+=(--tail "$tail" --timestamps); [ $follow = 0 ] || args+=(--follow)
  src=("$DOCKER" logs "${args[@]}" "$ctr")
else
  [ -z "$since" ] || args+=(--since "@$(epoch "$since")")
  [ -z "$until" ] || args+=(--until "@$(epoch "$until")")
  args+=(-n "$tail" --no-pager -o short-iso); [ $follow = 0 ] || args+=(--follow)
  src=("$JOURNALCTL" -u "xone@$inst" "${args[@]}")
fi

if [ $follow = 1 ]; then
  # Ctrl-C ends this reader only: the node is a separate service and never signalled here
  trap 'exit 0' INT
  "${src[@]}" 2>&1 | redact
else
  "${src[@]}" 2>&1 | redact | head -c "$max"
fi
