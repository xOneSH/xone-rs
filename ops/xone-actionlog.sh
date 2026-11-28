#!/usr/bin/env bash
# xone-actionlog.sh (#726): an append-only, per-instance record of maintenance actions: who ran
# what, when, on which files, and how it ended (failed actions stay visible).
#
#   ops/xone-actionlog.sh run INSTANCE [--watch FILE]... -- COMMAND [ARGS...]
#   ops/xone-actionlog.sh show INSTANCE [--last 20]
#
# run writes a `start` record, runs COMMAND, then an `end` record with the exit code and the
# sha256 of each --watch file before and after (`absent` when missing). Records are JSON lines in
# $XONE_ACTIONLOG_DIR/INSTANCE.log (default /var/lib/xone/actions), with an operation id, UTC
# time and the caller (SUDO_USER or USER, uid). Secrets never enter a record: the value after
# --password/--secret/--token/--key-like flags and any NAME=value whose NAME looks secret are
# written as <redacted>; file contents are never stored, only digests. The log keeps the newest
# 2000 records (older ones are dropped when it is rewritten). The exit code of COMMAND is returned.
set -euo pipefail

dir=${XONE_ACTIONLOG_DIR:-/var/lib/xone/actions}
die() { echo "xone-actionlog: $1" >&2; exit 2; }
cmd=${1:-}; inst=${2:-}; shift 2 2>/dev/null || die "usage: run|show INSTANCE ..."
[[ "$inst" =~ ^[A-Za-z0-9_.-]+$ ]] || die "bad instance name"
log="$dir/$inst.log"
js() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; printf '%s' "${s//$'\t'/ }"; }
secret_name() { [[ "${1^^}" =~ (PASS|SECRET|TOKEN|KEY|PRIVATE|CREDENTIAL|AUTH) ]]; }

case "$cmd" in
  show)
    n=20; [ "${1:-}" = --last ] && n=${2:?}
    [ -r "$log" ] || { echo "no actions recorded for $inst"; exit 0; }
    tail -n "$n" "$log" ;;
  run)
    watch=()
    while [ $# -gt 0 ] && [ "$1" != -- ]; do
      case "$1" in --watch) watch+=("${2:?}"); shift 2 ;; *) die "unknown option $1" ;; esac
    done
    [ "${1:-}" = -- ] && shift || die "put -- before the command"
    [ $# -gt 0 ] || die "no command"
    red=(); hide=0
    for a in "$@"; do
      if [ $hide = 1 ]; then red+=("<redacted>"); hide=0
      elif [[ "$a" == --* ]] && secret_name "${a%%=*}"; then
        if [[ "$a" == *=* ]]; then red+=("${a%%=*}=<redacted>"); else red+=("$a"); hide=1; fi
      elif [[ "$a" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && secret_name "${a%%=*}"; then red+=("${a%%=*}=<redacted>")
      else red+=("$a"); fi
    done
    digests() { local f out=""; for f in "${watch[@]}"; do
        out+="\"$(js "$f")\":\"$( [ -f "$f" ] && sha256sum "$f" | cut -c1-64 || echo absent)\","; done; printf '{%s}' "${out%,}"; }
    mkdir -p "$dir"; chmod 700 "$dir" 2>/dev/null || true
    id="$(date -u +%Y%m%dT%H%M%SZ)-$$"; who="${SUDO_USER:-${USER:-$(id -un)}}"
    argv=""; for a in "${red[@]}"; do argv+="\"$(js "$a")\","; done
    base="\"op\":\"$id\",\"instance\":\"$inst\",\"by\":\"$(js "$who")\",\"uid\":$(id -u)"
    before=$(digests)
    printf '{"at":"%s",%s,"phase":"start","cmd":[%s],"files":%s}\n' "$(date -u +%FT%TZ)" "$base" "${argv%,}" "$before" >> "$log"
    rc=0; "$@" || rc=$?
    printf '{"at":"%s",%s,"phase":"end","exit":%d,"outcome":"%s","before":%s,"after":%s}\n' \
      "$(date -u +%FT%TZ)" "$base" "$rc" "$([ $rc = 0 ] && echo ok || echo failed)" "$before" "$(digests)" >> "$log"
    if [ "$(wc -l < "$log")" -gt 2000 ]; then t=$(mktemp "$log.XXXXXX"); tail -n 2000 "$log" > "$t"; mv -f "$t" "$log"; fi
    exit $rc ;;
  *) die "use run or show" ;;
esac
