#!/usr/bin/env bash
# xone-service.sh (#634): one status/start/stop/restart interface for an xone instance run by
# systemd (xone@INSTANCE), whatever the instance is called.
#
#   ops/xone-service.sh status|start|stop|restart INSTANCE [--timeout 120]
#
# Only xone@INSTANCE is addressed. status reports the process state (systemd active state, main
# pid) and the readiness state (/readyz on the instance's metrics port) separately: a running but
# not-ready node is shown as such. The metrics port is METRICS_PORT from /etc/xone/INSTANCE.env,
# else the port plan of ops/xone-ports.sh, else 6060. stop and restart wait at most --timeout
# seconds for the process to end; past that, or on a permission or systemd error, the exit code
# is nonzero and nothing claims success. Exit codes: 0 done / running and ready, 1 failed,
# 3 stopped, 4 running but not ready, 2 usage.
# SYSTEMCTL, XONE_ETC and XONE_PORTS_FILE override for tests.
set -euo pipefail

sc=${SYSTEMCTL:-systemctl}; etc=${XONE_ETC:-/etc/xone}; pf=${XONE_PORTS_FILE:-$etc/ports.tsv}
die() { echo "xone-service: $1" >&2; exit "${2:-1}"; }
cmd=${1:-}; inst=${2:-}; shift 2 2>/dev/null || die "usage: status|start|stop|restart INSTANCE [--timeout S]" 2
to=120; wait_window=0; min_idle=30; ipcpath=""
while [ $# -gt 0 ]; do
  case "$1" in
    --timeout) to=${2:?}; shift 2 ;;
    --wait-for-restart-window) wait_window=1; shift ;;
    --min-idle) min_idle=${2:?}; shift 2 ;;
    --ipcpath) ipcpath=${2:?}; shift 2 ;;
    *) die "unknown option: $1" 2 ;;
  esac
done
[[ "$inst" =~ ^[A-Za-z0-9_-]+$ ]] || die "bad instance name" 2
[[ "$to" =~ ^[0-9]+$ ]] || die "--timeout is seconds" 2
[[ "$min_idle" =~ ^[0-9]+$ ]] || die "--min-idle is seconds" 2
unit="xone@$inst.service"

mport() {
  local p=""
  [ -r "$etc/$inst.env" ] && p=$(sed -n 's/^[[:space:]]*METRICS_PORT=["'\'']\{0,1\}\([0-9]*\).*/\1/p' "$etc/$inst.env" | tail -1)
  [ -n "$p" ] || { [ -r "$pf" ] && p=$(awk -v n="$inst" '!/^#/ && $1 == n { print $6 }' "$pf"); }
  echo "${p:-6060}"
}
active() { "$sc" is-active "$unit" 2>/dev/null || true; }
status() {
  local st pid code port
  st=$(active); pid=$("$sc" show -p MainPID --value "$unit" 2>/dev/null || echo 0)
  echo "process: $unit ${st:-unknown}${pid:+ (pid $pid)}"
  case "$st" in active|activating|reloading) ;; *) echo "ready: no (not running)"; return 3 ;; esac
  port=$(mport)
  code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/readyz" 2>/dev/null || true)
  if [ "$code" = 200 ]; then echo "ready: yes (127.0.0.1:$port/readyz)"; return 0; fi
  echo "ready: no (127.0.0.1:$port/readyz answered ${code:-nothing}; still syncing or starting)"; return 4
}
waitstop() {
  local i=0
  while [ $i -lt "$to" ]; do
    case "$(active)" in active|deactivating|activating|reloading) sleep 1; i=$((i + 1)) ;; *) return 0 ;; esac
  done
  die "$unit still $(active) after ${to}s"
}
run() { "$@" 2>&1 || { local rc=$?; die "'$*' failed (exit $rc): permission or systemd error"; }; }

command -v "$sc" >/dev/null || die "$sc not found: this interface drives systemd units"
case "$cmd" in
  status) rc=0; status || rc=$?; exit $rc ;;
  start) run "$sc" start "$unit"; [ "$(active)" = active ] || [ "$(active)" = activating ] || die "$unit did not start: $(active)"; echo "started $unit"; status || true ;;
  stop) run "$sc" stop --no-block "$unit"; waitstop; echo "stopped $unit" ;;
  restart)
    if [ "$wait_window" = 1 ]; then
      xbin=${XONE_BIN:-$(command -v xone || true)}
      [ -n "$xbin" ] || die "xone binary not found (set XONE_BIN)" 1
      args=(exit --wait-for-restart-window --min-idle "$min_idle" --timeout "$to" --dry-run)
      [ -n "$ipcpath" ] && args+=(--ipcpath "$ipcpath")
      "$xbin" "${args[@]}"
    fi
    run "$sc" stop --no-block "$unit"; waitstop; run "$sc" start "$unit"; echo "restarted $unit"; status || true ;;
  *) die "use status, start, stop or restart" 2 ;;
esac
