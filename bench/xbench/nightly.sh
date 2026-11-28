#!/usr/bin/env bash
# Nightly xbench run (#3027), started by ops/bench/xbench-nightly.timer or by hand:
#   XONE_BIN=/usr/local/bin/xone bench/xbench/nightly.sh [--dry-run]
# One run at a time (flock). Results stay on this host; nothing is published.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
lock=${XBENCH_LOCK:-/tmp/xbench-nightly.lock}
exec 9>"$lock"
flock -n 9 || { echo "nightly: another run holds $lock" >&2; exit 0; }
exec python3 "$here/nightly.py" run "$@"
