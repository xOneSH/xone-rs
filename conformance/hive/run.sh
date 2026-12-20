#!/usr/bin/env bash
# Run the Ethereum-rules Hive gate suites against the xoners client.
# Usage: conformance/hive/run.sh <hive-checkout> <xone-binary>
# Needs Docker and Go. The nightly workflow and a local run use this same list, so both record the
# same suites for gate.py. EELS simulators take the fixture release through `--sim.buildarg tag=`.
set -euo pipefail
hive=${1:?hive checkout}; bin=${2:?xone binary}
here=$(cd "$(dirname "$0")" && pwd)
EELS_TAG=${EELS_TAG:-v21.0.3}
rm -rf "$hive/clients/xoners"
cp -r "$here/xoners" "$hive/clients/xoners"
cp "$bin" "$hive/clients/xoners/xone"
cd "$hive"
[ -x ./hive ] || go build .
common=(--client xoners --sim.parallelism 2 --client.checktimelimit 300s)
run() { ./hive --sim "$@" "${common[@]}" || true; }
for sim in smoke/genesis smoke/network ethereum/rpc-compat ethereum/graphql ethereum/engine ethereum/sync devp2p; do
  run "$sim"
done
# EEST consume-engine on the Osaka and Amsterdam fixtures and the BPO2 to Amsterdam transition fixtures. EELS has an exception mapper
# only for the clients it knows, so for xoners every rejection with the right status (INVALID) but
# an unmapped message is a strict-matching failure. Strict matching stays off for xoners,
# as upstream does for nimbus-el; the payload status and the post-state are still checked.
strict=(--sim.buildarg "disable_strict_exception_matching=nimbus-el,xoners")
# The limit is a Python re.match on the pytest node id (pytest-regex). The transition ids carry
# fork_BPO2ToAmsterdamAtTime15k and sit under tests/{amsterdam,berlin,prague}, so they need their own branch.
eest_limit='.*(tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam)|fork_BPO2ToAmsterdamAtTime15k).*'
run ethereum/eels/consume-engine --sim.buildarg "tag=$EELS_TAG" "${strict[@]}" \
  --sim.limit "$eest_limit"
run ethereum/eels/consume-enginex --sim.buildarg "tag=$EELS_TAG" "${strict[@]}"
for sim in consume-rlp consume-sync consume-reorg consume-wirex execute-blobs; do
  run "ethereum/eels/$sim" --sim.buildarg "tag=$EELS_TAG"
done
