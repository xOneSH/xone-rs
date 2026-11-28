#!/usr/bin/env bash
# #1498: sample each execution client in turn on this host, then write the comparison table.
#   ops/bench/el-compare.sh <minutes> <out-dir> NAME=RPC_URL,DATADIR[,PID[,METRICS_URL]] ...
# Example (each client synced to the same Hoodi range, one at a time, same disk):
#   ops/bench/el-compare.sh 30 out xone=http://127.0.0.1:8545,/data/xone,1234,http://127.0.0.1:6060/metrics \
#     reth=http://127.0.0.1:8546,/data/reth,2345 nethermind=http://127.0.0.1:8547,/data/nm,3456
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,6p' "$0"; exit 2; }
minutes=$1 out=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
files=()
for spec in "$@"; do
  name=${spec%%=*}; rest=${spec#*=}
  IFS=, read -r url datadir pid metrics <<<"$rest"
  args=(sample --name "$name" --rpc "$url" --datadir "$datadir" --minutes "$minutes" --out "$out/$name.json")
  [ -n "${pid:-}" ] && args+=(--pid "$pid")
  [ -n "${metrics:-}" ] && args+=(--metrics "$metrics")
  python3 -I "$here/el_compare.py" "${args[@]}"
  files+=("$out/$name.json")
done
python3 -I "$here/el_compare.py" report "${files[@]}" --md "$out/compare.md"
