#!/usr/bin/env bash
# xone-why-stopped.sh (#699): why did an installed node stop or keep restarting?
#
#   ops/xone-why-stopped.sh apothem                 # systemd xone@apothem
#   ops/xone-why-stopped.sh --container xone-apothem
#
# Reads the service manager's record (exit status, signal, OOM kill, restart count) and the last
# xone error line, and names one cause with its next step. Read-only. Command lines and log lines
# pass the same redaction as xone-logs.sh. A journal the user may not read is said so, not
# guessed around.
set -euo pipefail

inst=""; ctr=""; SYSTEMCTL="${SYSTEMCTL:-systemctl}"; JOURNALCTL="${JOURNALCTL:-journalctl}"; DOCKER="${DOCKER:-docker}"
while [ $# -gt 0 ]; do
  case "$1" in
    --container) ctr=${2:?}; shift ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "xone-why-stopped: unknown option $1" >&2; exit 2 ;;
    *) inst=$1 ;;
  esac
  shift
done
[ -n "$inst$ctr" ] || { echo "xone-why-stopped: give an instance or --container <name>" >&2; exit 2; }
redact() {
  sed -E -e 's#(--ethstats[= ]+[^: ]+:)[^@ ]+@#\1<redacted>@#g' \
    -e 's#((password|passwd|secret|token)[=:] *)[^ ,"&]+#\1<redacted>#gI' \
    -e 's#(Bearer +)[A-Za-z0-9._~+/=-]+#\1<redacted>#g' -e 's#(://[^:/@ ]+:)[^@/ ]+@#\1<redacted>@#g'
}

# cause <exit status> <signal> <oom 0|1> <last error line> -> one line
cause() {
  local st=$1 sig=$2 oom=$3 err=$4
  if [ "$oom" = 1 ] || { [ "$sig" = KILL ] && grep -qi 'out of memory\|oom' <<<"$err"; }; then
    echo "oom: killed for memory; lower --cache or raise the memory limit (xone doctor: cgroup memory)"
  elif [ "$sig" = KILL ]; then echo "killed: SIGKILL from outside (stop timeout, an operator, or OOM without a record)"
  elif [ -n "$sig" ] && [ "$sig" != TERM ] && [ "$sig" != INT ]; then echo "crash: terminated by SIG$sig; report it with ops/xone-support-bundle.sh"
  else
    case "$st" in
      0) echo "clean stop: exit 0 (asked to stop, or --exitwhensynced reached)" ;;
      2) echo "config: an invalid setting (exit 2); run xone checkconfig with the same flags" ;;
      3) echo "stop timeout: services did not stop in time (exit 3); check disk latency" ;;
      4) echo "disk full: free space under the stop line (exit 4); xone db usage, grow the volume" ;;
      5) echo "worker failed: a critical worker ended (exit 5); see the error line" ;;
      1) if grep -q 'XONE-E' <<<"$err"; then echo "start failed: $(grep -o 'XONE-E[0-9]*' <<<"$err" | head -1), see docs/ops/errors.md"
         else echo "start failed (exit 1): see the error line"; fi ;;
      *) echo "exit $st: see the error line" ;;
    esac
  fi
}

if [ -n "$ctr" ]; then
  s=$("$DOCKER" inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' "$ctr" 2>/dev/null) \
    || { echo "container $ctr: not found"; exit 1; }
  read -r state code oomk restarts <<<"$s"
  err=$("$DOCKER" logs --tail 200 "$ctr" 2>&1 | grep -E '^xone: |ERROR|panicked' | tail -1 | redact || true)
  sig=""; [ "$code" = 137 ] && sig=KILL; [ "$code" -gt 128 ] 2>/dev/null && [ "$code" != 137 ] && sig=$(kill -l $((code - 128)) 2>/dev/null || true)
  oom=0; [ "$oomk" = true ] && oom=1
  echo "container $ctr: $state, exit $code, restarts $restarts"
else
  u="xone@$inst"
  s=$("$SYSTEMCTL" show -p ActiveState -p Result -p ExecMainStatus -p ExecMainCode -p NRestarts "$u" 2>/dev/null) || { echo "$u: unknown unit"; exit 1; }
  get() { sed -n "s/^$1=//p" <<<"$s"; }
  state=$(get ActiveState); result=$(get Result); code=$(get ExecMainStatus); restarts=$(get NRestarts)
  sig=""; [ "$(get ExecMainCode)" = 2 ] && sig=$(kill -l "$code" 2>/dev/null || true)
  oom=0; [ "$result" = oom-kill ] && oom=1
  if jl=$("$JOURNALCTL" -u "$u" -n 300 --no-pager -o cat 2>&1) && ! grep -q 'No journal files were opened\|insufficient permissions\|not seeing messages' <<<"$jl"; then
    err=$(grep -E '^xone: |ERROR|panicked|Out of memory' <<<"$jl" | tail -1 | redact || true)
  else
    err="(journal not readable by $(id -un): run with sudo or add the user to systemd-journal)"
  fi
  echo "$u: $state, result $result, exit ${sig:+SIG}${sig:-$code}, restarts ${restarts:-0}"
fi
[ -z "${err:-}" ] || echo "last error: $err"
echo "cause: $(cause "${code:-0}" "$sig" "$oom" "${err:-}")"
[ "${restarts:-0}" -lt 3 ] || echo "note: $restarts restarts; the same cause repeats: fix it, then systemctl reset-failed / docker restart"
