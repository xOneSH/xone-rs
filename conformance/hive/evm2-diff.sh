#!/usr/bin/env bash
# Hive diff of xone's two block-executor engines: every suite of run.sh's list on xoners_revm and
# xoners_evm2 (evm2-diff.yaml), then evm2_diff.py compares the per-test results of the two.
# Usage: conformance/hive/evm2-diff.sh <hive-checkout> <xone-binary> [sim ...]
# Needs Docker and Go. Exit 1 when a test passes on one engine and fails on the other, or when a
# test ran on one engine only. Results stay in <hive>/workspace/logs.
# What it covers: a client executes on the engine only after the node starts (newPayload,
# eth_sendRawTransaction blocks, sync). `xone import` of /chain.rlp and /blocks runs on revm in both
# images, so the rpc-compat, graphql and eth chains, and EELS consume-rlp, are a revm import on both
# sides; for them this diff compares the RPC layer, not the engines.
set -euo pipefail
hive=${1:?hive checkout}; bin=${2:?xone binary}; shift 2
here=$(cd "$(dirname "$0")" && pwd)
EELS_TAG=${EELS_TAG:-v21.0.3}
rm -rf "$hive/clients/xoners"
cp -r "$here/xoners" "$hive/clients/xoners"
cp "$bin" "$hive/clients/xoners/xone"
cd "$hive"
[ -x ./hive ] || go build .
start=$(date +%s)
common=(--client-file "$here/evm2-diff.yaml" --sim.parallelism 2 --client.checktimelimit 300s)
run() { ./hive --sim "$@" "${common[@]}" || true; }
if [ "$#" -gt 0 ]; then
  for sim; do run "$sim"; done
else
  for sim in smoke/genesis ethereum/rpc-compat ethereum/graphql ethereum/engine ethereum/sync; do
    run "$sim"
  done
  strict=(--sim.buildarg "disable_strict_exception_matching=nimbus-el,xoners")
  run ethereum/eels/consume-engine --sim.buildarg "tag=$EELS_TAG" "${strict[@]}" \
    --sim.limit '.*tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam).*'
fi
# only the result files this run wrote
python3 "$here/evm2_diff.py" --since "$start" workspace/logs
