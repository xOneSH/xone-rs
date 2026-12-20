#!/usr/bin/env bash
# Hive EELS consume runs on the Hegota devnet-0 fixtures (tests-hegota-devnet@v0.1.0) against xoners.
# Usage: conformance/hive/run-hegota.sh <hive-checkout> <xone-binary> [results-dir]
# Needs Docker and Go, like run.sh. Separate from run.sh so the nightly Amsterdam list and its
# baseline (expected-failures.json "suites") do not change. Each simulator runs the image tag
# hegota-devnet-v0.1.0 pinned to the digest recorded in expected-failures.json ("profiles"), limited to
# the Bogota fork and the AmsterdamToBogotaAtTime15k transition. The resumable, per-fork
# consume-engine run with a summary is conformance/eest/consume_engine.py:
#   consume_engine.py <hive> <xone> --out DIR --forks Bogota,AmsterdamToBogotaAtTime15k --tag tests-hegota-devnet@v0.1.0
set -euo pipefail
hive=${1:?hive checkout}; bin=${2:?xone binary}
here=$(cd "$(dirname "$0")" && pwd)
out=${3:-$hive/workspace/logs-hegota}
TAG=hegota-devnet-v0.1.0
digest() {
  python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["profiles"][sys.argv[2]]["images"][sys.argv[3]])' \
    "$here/expected-failures.json" "$TAG" "$1"
}
rm -rf "$hive/clients/xoners"
cp -r "$here/xoners" "$hive/clients/xoners"
cp "$bin" "$hive/clients/xoners/xone"
cd "$hive"
[ -x ./hive ] || go build .
mkdir -p "$out"
common=(--client xoners --sim.parallelism 2 --client.checktimelimit 300s --results-root "$out")
# Strict exception matching stays off for xoners, as in run.sh: EELS has no exception mapper for it.
strict=(--sim.buildarg "disable_strict_exception_matching=nimbus-el,xoners")
# re.match on the pytest node id: every Bogota case (the "-" keeps BogotaBPO* out) and the transition set.
limit='.*fork_(Bogota-|AmsterdamToBogotaAtTime15k).*'
run() { ./hive --sim "ethereum/eels/$1" --sim.buildarg "tag=$TAG@$(digest "$1")" "${common[@]}" "${@:2}" || true; }
run consume-engine "${strict[@]}" --sim.limit "$limit"
run consume-enginex "${strict[@]}" --sim.limit "$limit"
run consume-reorg --sim.limit "$limit"
run consume-sync --sim.limit "$limit"
echo "results: $out (python3 -I $here/gate.py reads the Amsterdam suites only; compare with expected-failures.json profiles.$TAG)"
