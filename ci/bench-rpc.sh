#!/usr/bin/env bash
# Loopback RPC latency of a pull request against its merge base (#3026): bench/rpc/rpc_micro.py
# on both binaries in ABBA order, median p50 per method. Fails when a head p50 is more than
# LIMIT_PCT (20) above the base p50 of the same method.
#   ci/bench-rpc.sh <base-binary> <head-binary> [rounds]
set -euo pipefail
base=$1 head=$2 rounds=${3:-3} limit=${LIMIT_PCT:-20}
here=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d)
for r in $(seq "$rounds"); do
  for who in base head head base; do
    bin=$base; [ "$who" = head ] && bin=$head
    python3 "$here/bench/rpc/rpc_micro.py" "$bin" --n "${N:-2000}" >> "$out/$who.jsonl"
  done
done
python3 - "$out" "$limit" <<'PY'
import json, statistics, sys
d, limit = sys.argv[1], float(sys.argv[2])
load = lambda w: [json.loads(l) for l in open(f"{d}/{w}.jsonl")]
base, head = load("base"), load("head")
bad = 0
print("| method | base p50 ms | head p50 ms | change | head p99 ms |")
print("|---|---|---|---|---|")
for m in base[0]:
    b = statistics.median(x[m]["p50_ms"] for x in base)
    h = statistics.median(x[m]["p50_ms"] for x in head)
    h99 = statistics.median(x[m]["p99_ms"] for x in head)
    ch = (h - b) / b * 100
    bad += ch > limit
    print(f"| {m} | {b:.3f} | {h:.3f} | {ch:+.1f} % | {h99:.3f} |")
sys.exit(f"rpc p50 regression above {limit:.0f} %" if bad else 0)
PY
