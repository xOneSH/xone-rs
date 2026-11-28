#!/usr/bin/env bash
# Benchmark a change against its merge base on a pinned range of real blocks (#2588).
# Usage: ci/bench-replay.sh <base-xone> <head-xone> [rounds]
# Downloads (once, checked against the mirror checksums) the Ethereum mainnet era1 files that hold
# blocks 0..$TO, then runs `xone bench sync` over them in ABBA order: blocks below $FROM are imported
# untimed, $FROM..$TO are timed. Each round uses a fresh datadir. Prints the median Mgas/s of each
# binary and fails when head is more than $THRESHOLD % slower than base.
set -euo pipefail
base=$(realpath "${1:?base binary}"); head=$(realpath "${2:?head binary}"); rounds=${3:-2}
FROM=${FROM:-300000}; TO=${TO:-400000}; THRESHOLD=${THRESHOLD:-5}
ERA_MIRROR=${ERA_MIRROR:-https://mainnet.era1.nimbus.team/}
work=${WORK:-/var/tmp/bench-replay}; era="$work/era1"; mkdir -p "$era"
# a dropped transfer resumes on the next run
for _ in 1 2 3; do
  "$head" download-era "$ERA_MIRROR" "$era" --block "0..$TO" >>"$work/download.log" 2>&1 && break
  sleep 5
done

one() { # binary -> Mgas/s of the timed range
  local d; d=$(mktemp -d "$work/dd.XXXX")
  "$1" --chain mainnet --datadir "$d" bench sync "$era" --from "$FROM" --to "$TO" >"$d.log" 2>&1
  rm -rf "$d"
  grep -oiE '[0-9]+(\.[0-9]+)? ?Mgas/s' "$d.log" | tail -1 | grep -oE '[0-9]+(\.[0-9]+)?'
}
b=(); h=()
for _ in $(seq "$rounds"); do
  b+=("$(one "$base")"); h+=("$(one "$head")"); h+=("$(one "$head")"); b+=("$(one "$base")")
done
python3 - "$THRESHOLD" "${b[*]}" "${h[*]}" <<'PY'
import os, statistics, sys
thr = float(sys.argv[1]); b = [float(x) for x in sys.argv[2].split()]; h = [float(x) for x in sys.argv[3].split()]
mb, mh = statistics.median(b), statistics.median(h)
change = (mh - mb) / mb * 100
line = f"bench-replay: base {mb:.1f} Mgas/s, head {mh:.1f} Mgas/s ({change:+.1f}%), runs base {b} head {h}"
print(line)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(line + "\n")
sys.exit(1 if change < -thr else 0)
PY
