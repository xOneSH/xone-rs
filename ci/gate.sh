#!/usr/bin/env bash
# Disk guard around a local cargo gate: ci/gate.sh -- <command...>
#
# A full debug `cargo test -p xone-node` needs 30-35G and once filled the shared root to 100%.
# This wrapper refuses to start, or stops the command, before a target dir or a filesystem runs
# out, and exits 75 with one "GATE STOPPED: disk guard" line, so a disk stop is never read as a
# test failure and never ends in ENOSPC. It fails closed: a limit that is not a number exits 2,
# and a free-space reading that fails counts as a refusal (75).
#
# Defaults for a gate (an env value already set wins): CARGO_INCREMENTAL=0,
# CARGO_PROFILE_DEV_DEBUG=0, CARGO_PROFILE_TEST_DEBUG=0.
# Limits (env, decimal GiB, percent or seconds):
#   GATE_TGT_CAP_G=12          the target dir may not grow past this
#   GATE_ROOT_START_FREE_G=8   free space needed to start, on GATE_ROOT_PATH and the target dir's mount
#   GATE_ROOT_MIN_FREE_G=4     free space on the same filesystems while running
#   GATE_WS_MAX_PCT=85         use of GATE_WS_PATH at or above which the gate stops
#   GATE_ROOT_PATH=/  GATE_WS_PATH=/workspace (skipped when missing)  GATE_POLL_S=10
#   GATE_GRACE_S=10            wait after SIGINT before SIGTERM, and after SIGTERM before SIGKILL
# Target dir: CARGO_TARGET_DIR, else CARGO_BUILD_TARGET_DIR, else cargo's own target_directory
# (which honours `[build] target-dir`), else ./target.
# The command runs in its own process group with stdin from /dev/null. When the wrapper exits or
# is killed (EXIT, INT, TERM, HUP), it kills that group, so the command never runs unguarded.
set -u
STOP=75
cap=${GATE_TGT_CAP_G:-12} start_free=${GATE_ROOT_START_FREE_G:-8} min_free=${GATE_ROOT_MIN_FREE_G:-4}
ws_max=${GATE_WS_MAX_PCT:-85} root_path=${GATE_ROOT_PATH:-/} ws_path=${GATE_WS_PATH:-/workspace}
poll=${GATE_POLL_S:-10} grace=${GATE_GRACE_S:-10}
export CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}
export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}
export CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}

usage() { echo "usage: ci/gate.sh -- <command...>" >&2; exit 2; }
[ "${1:-}" = -- ] || usage
shift
[ $# -gt 0 ] || usage
for v in GATE_TGT_CAP_G="$cap" GATE_ROOT_START_FREE_G="$start_free" GATE_ROOT_MIN_FREE_G="$min_free"; do
  [[ ${v#*=} =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "ci/gate.sh: $v is not a number of GiB" >&2; exit 2; }
done
for v in GATE_WS_MAX_PCT="$ws_max" GATE_POLL_S="$poll" GATE_GRACE_S="$grace"; do
  [[ ${v#*=} =~ ^[0-9]+$ ]] || { echo "ci/gate.sh: $v is not a whole number" >&2; exit 2; }
done

tgt=${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-}}
if [ -z "$tgt" ]; then
  tgt=$(cargo metadata --no-deps --format-version 1 --offline 2>/dev/null |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])' 2>/dev/null) || tgt=
  tgt=${tgt:-target}
fi
case $tgt in /*) ;; *) tgt=$PWD/$tgt ;; esac

kib() { awk -v g="$1" 'BEGIN { printf "%d", g * 1048576 }'; }
gib() { awk -v k="$1" 'BEGIN { printf "%.1fG", k / 1048576 }'; }
num() { [[ $1 =~ ^[0-9]+$ ]]; }
# du may race with cargo deleting files and exit non-zero; only a missing number is a failure
# -L: a symlinked target dir (or a link inside it) is measured where it points, never as 0
tgt_k() { if [ -d "$tgt" ]; then du -skL "$tgt" 2>/dev/null | awk 'NR==1 {print $1}'; else echo 0; fi; }
free_k() { df -Pk "$1" 2>/dev/null | awk 'NR==2 {print $4}'; }
used_pct() { df -Pk "$1" 2>/dev/null | awk 'NR==2 {sub("%", "", $5); print $5}'; }
# the target dir's mount: its nearest existing parent
tgt_mount() { local d=$tgt; while [ ! -e "$d" ]; do d=$(dirname "$d"); done; echo "$d"; }

# the reasons the gate may not run now, one per line; `start` uses the start floor
why() {
  local floor=$min_free t f p m
  [ "$1" = start ] && floor=$start_free
  t=$(tgt_k)
  if ! num "$t"; then echo "du failed on target $tgt"
  elif [ "$t" -gt "$(kib "$cap")" ]; then echo "target $tgt = $(gib "$t") > ${cap}G cap"; fi
  local mounts=("$root_path") tm; tm=$(tgt_mount)
  [ "$(stat -L -c %d "$tm" 2>/dev/null)" = "$(stat -L -c %d "$root_path" 2>/dev/null)" ] || mounts+=("$tm")
  for m in "${mounts[@]}"; do
    f=$(free_k "$m")
    if ! num "$f"; then echo "df failed on $m"
    elif [ "$f" -lt "$(kib "$floor")" ]; then echo "$m free $(gib "$f") < ${floor}G floor"; fi
  done
  if [ -d "$ws_path" ]; then
    p=$(used_pct "$ws_path")
    if ! num "$p"; then echo "df failed on $ws_path"
    elif [ "$p" -ge "$ws_max" ]; then echo "$ws_path at ${p}% >= ${ws_max}%"; fi
  fi
  return 0
}

stopped() {
  echo "GATE STOPPED: disk guard ($(echo "$1" | paste -sd ';' - | sed 's/;/; /g')). Not a test failure." >&2
  exit $STOP
}

alive() { kill -0 -- "-$pid" 2>/dev/null; }
# INT, then TERM after the grace, then KILL after another grace; returns when the group is gone
stop_group() {
  local sig i
  for sig in INT TERM KILL; do
    alive || return 0
    kill -"$sig" -- "-$pid" 2>/dev/null
    [ $sig = KILL ] && return 0
    for ((i = 0; i < grace * 5; i++)); do alive || return 0; sleep 0.2; done
  done
}

r=$(why start); [ -z "$r" ] || stopped "$r"
pid=
trap '[ -z "$pid" ] || grace=1 stop_group' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
# a background job of a script starts with INT and QUIT ignored, which a command cannot undo; give
# them back so the INT of `stop_group` reaches it
setsid env --default-signal=INT,QUIT "$@" < /dev/null &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
  i=0
  while [ $i -lt "$poll" ] && kill -0 "$pid" 2>/dev/null; do sleep 1; i=$((i + 1)); done
  kill -0 "$pid" 2>/dev/null || break
  r=$(why run)
  if [ -n "$r" ]; then
    stop_group
    wait "$pid" 2>/dev/null
    stopped "$r"
  fi
done
wait "$pid"
