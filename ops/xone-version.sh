#!/usr/bin/env bash
# xone-version.sh (#689): does the running node run the installed release?
#
#   ops/xone-version.sh apothem                      # systemd instance xone@apothem
#   ops/xone-version.sh --pid 1234 --rpc http://127.0.0.1:8545
#   ops/xone-version.sh --container xone-apothem     # docker/podman container
#
# Compares three stamps: the installed binary's `xone --version` (XONE_BIN, default the unit's
# /usr/bin/xone or /opt/xone/xone), the running process (its executable deleted or replaced
# after it started means a stale process: restart it), and the node's web3_clientVersion over
# RPC (default http://127.0.0.1:$HTTP_PORT from /etc/xone/<instance>.env, else 8545). For a
# container, the image the container runs is compared with the image its name now points at.
#
# Exit 0 all match, 1 mismatch or stale process, 3 incomplete (a stamp could not be read).
# Read-only: nothing is restarted or changed.
set -euo pipefail

inst=""; pid=""; rpc=""; ctr=""; DOCKER="${DOCKER:-docker}"
while [ $# -gt 0 ]; do
  case "$1" in
    --pid) pid=${2:?}; shift ;;
    --rpc) rpc=${2:?}; shift ;;
    --container) ctr=${2:?}; shift ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "xone-version: unknown option $1" >&2; exit 2 ;;
    *) inst=$1 ;;
  esac
  shift
done

bad=0; incomplete=0
say() { printf '%-10s %s\n' "$1" "$2"; }

if [ -n "$ctr" ]; then
  running=$("$DOCKER" inspect -f '{{.Image}}' "$ctr" 2>/dev/null) || { say incomplete "container $ctr not found"; exit 3; }
  ref=$("$DOCKER" inspect -f '{{.Config.Image}}' "$ctr")
  current=$("$DOCKER" image inspect -f '{{.Id}}' "$ref" 2>/dev/null || echo "")
  say container "$ctr runs ${running:7:12} ($ref)"
  if [ -z "$current" ]; then say incomplete "$ref no longer resolves to an image"; incomplete=1
  elif [ "$current" != "$running" ]; then say stale "$ref now points at ${current:7:12}: recreate the container"; bad=1; fi
  stamp_installed=$("$DOCKER" run --rm --entrypoint xone "$ref" --version 2>/dev/null | head -1 || true)
else
  if [ -z "$pid" ] && [ -n "$inst" ] && command -v systemctl >/dev/null 2>&1; then
    pid=$(systemctl show -p MainPID --value "xone@$inst" 2>/dev/null || true); [ "$pid" != 0 ] || pid=""
  fi
  bin=${XONE_BIN:-}
  if [ -z "$bin" ]; then for b in /usr/bin/xone /opt/xone/xone; do [ -x "$b" ] && { bin=$b; break; }; done; fi
  [ -n "$bin" ] || bin=$(command -v xone || true)
  stamp_installed=$([ -n "$bin" ] && "$bin" --version 2>/dev/null | head -1 || true)
  if [ -n "$pid" ] && [ -e "/proc/$pid/exe" ]; then
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
    say process "pid $pid ${exe:-(executable not readable)}"
    if [[ "$exe" == *" (deleted)" ]]; then
      say stale "the binary pid $pid started from was replaced or removed: restart the node"; bad=1
    elif [ -n "$exe" ] && [ -n "$bin" ] && [ "$(readlink -f "$bin")" = "$exe" ] \
      && [ "$(stat -c %Y "$bin")" -gt "$(( $(date +%s) - $(ps -o etimes= -p "$pid" | tr -d ' ') ))" ]; then
      say stale "$bin changed after pid $pid started: restart the node"; bad=1
    fi
  else
    say incomplete "no running process found (give an instance or --pid)"; incomplete=1
  fi
fi
[ -n "$stamp_installed" ] && say installed "$stamp_installed" || { say incomplete "installed binary not found (XONE_BIN)"; incomplete=1; }

if [ -z "$rpc" ]; then
  port=8545
  if [ -n "$inst" ] && [ -r "/etc/xone/$inst.env" ]; then
    p=$(sed -n 's/^HTTP_PORT=\([0-9]*\).*/\1/p' "/etc/xone/$inst.env" | tail -1); [ -z "$p" ] || port=$p
  fi
  rpc="http://127.0.0.1:$port"
fi
stamp_rpc=$(curl -s -m 5 -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' "$rpc" 2>/dev/null \
  | sed -n 's/.*"result" *: *"\([^"]*\)".*/\1/p' || true)
if [ -n "$stamp_rpc" ]; then say rpc "$stamp_rpc"
else say incomplete "no web3_clientVersion from $rpc"; incomplete=1; fi

if [ -n "$stamp_installed" ] && [ -n "$stamp_rpc" ] && [ "$stamp_installed" != "$stamp_rpc" ]; then
  say mismatch "the node serves a different build than the one installed: restart it"; bad=1
fi
if [ $bad = 1 ]; then exit 1; fi
if [ $incomplete = 1 ]; then say result "incomplete"; exit 3; fi
say result "ok: the running node is the installed build"
