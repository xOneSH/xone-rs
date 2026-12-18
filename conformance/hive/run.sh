#!/usr/bin/env bash
# Run the Ethereum-rules Hive gate suites against the xoners client.
# Usage: conformance/hive/run.sh <hive-checkout> <xone-binary> [group...]
#        conformance/hive/run.sh --gate-suites <group>
# Needs Docker and Go. The nightly workflow and a local run use this same list, so both record the
# same suites for gate.py. EELS simulators take the fixture release through `--sim.buildarg tag=`;
# ethereum/rpc-compat takes its whole test corpus from ethereum/execution-apis, which its Dockerfile
# clones at `main` unless `branch` is set, so that corpus is pinned here.
#
# A group runs one or more simulators. Each simulator has a wall-clock budget (`budget`): hive stops
# it at that limit and run.sh stops it harder a minute later, so a hung or very slow suite costs its
# own budget and is named, instead of costing the whole job. run.sh exits 1 when a budget was hit;
# failing test cases are the gate's call, not run.sh's.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

# Pinned inputs. Hive itself is pinned by the workflow (HIVE_COMMIT) and by whoever clones it.
EELS_TAG=${EELS_TAG:-v21.0.3}
# ethereum/execution-apis at 2026-12-15: the rpc-compat corpus of 470 cases. The 2026-11-28 record
# was 324 cases; every case newer than that is new upstream coverage, so the corpus must not float.
EXECUTION_APIS_REF=${EXECUTION_APIS_REF:-074c220c6a19b89f5c75642c23a44e036c35a60c}
STRICT_MATCHING=disable_strict_exception_matching=nimbus-el,xoners
OSAKA_AMSTERDAM_LIMIT='.*tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam).*'

BASE_SIMS="smoke/genesis smoke/network ethereum/rpc-compat ethereum/graphql ethereum/engine ethereum/sync devp2p"
EELS_SIMS="ethereum/eels/consume-engine ethereum/eels/consume-enginex ethereum/eels/consume-rlp
ethereum/eels/consume-sync ethereum/eels/consume-reorg ethereum/eels/consume-wirex
ethereum/eels/execute-blobs"

# The suites of expected-failures.json a group covers, for `gate.py --only`.
gate_suites() {
  case "$1" in
    base) echo "rpc-compat,graphql,engine-api,engine-auth,engine-cancun,engine-exchange-capabilities,engine-withdrawals,sync,eth,snap,snap2,discv4,discv5" ;;
    all) echo "$(gate_suites base),eels/consume-engine" ;;
    ethereum/*) echo "${1#ethereum/}" ;;
    *) return 2 ;;
  esac
}

sims() {
  case "$1" in
    base) echo "$BASE_SIMS" ;;
    all) echo "$BASE_SIMS $EELS_SIMS" ;;
    eels) echo "$EELS_SIMS" ;;
    ethereum/*) echo "$1" ;;
    *) return 2 ;;
  esac
}

# Wall-clock budget in seconds per simulator. Measured on the 2026-12-18 nightly artifact:
# engine 32 min, consume-engine 17 min, consume-enginex 20 min, consume-rlp 258 min (seven times the
# old 360-minute job's leftover); consume-wirex and execute-blobs have never completed a run.
budget() {
  case "$1" in
    ethereum/engine) echo 3600 ;;
    ethereum/eels/consume-rlp|ethereum/eels/consume-wirex|ethereum/eels/execute-blobs) echo 18000 ;;
    ethereum/eels/*) echo 5400 ;;
    *) echo 1800 ;;
  esac
}

# Simulator-specific build arguments, into `extra`.
sim_args() {
  extra=()
  case "$1" in
    ethereum/rpc-compat) extra=(--sim.buildarg "branch=$EXECUTION_APIS_REF") ;;
    ethereum/eels/consume-engine) extra=(--sim.buildarg "tag=$EELS_TAG" --sim.buildarg "$STRICT_MATCHING" --sim.limit "$OSAKA_AMSTERDAM_LIMIT") ;;
    ethereum/eels/*) extra=(--sim.buildarg "tag=$EELS_TAG" --sim.buildarg "$STRICT_MATCHING") ;;
  esac
}

if [ "${1:-}" = "--gate-suites" ]; then
  gate_suites "${2:?group}"
  exit $?
fi

hive=${1:?hive checkout}; bin=${2:?xone binary}; shift 2
groups=("$@")
[ ${#groups[@]} -eq 0 ] && groups=(all)
for g in "${groups[@]}"; do
  sims "$g" >/dev/null || { echo "run.sh: unknown group: $g" >&2; exit 2; }
done

rm -rf "$hive/clients/xoners"
cp -r "$here/xoners" "$hive/clients/xoners"
cp "$bin" "$hive/clients/xoners/xone"
cd "$hive"
[ -x ./hive ] || go build .

common=(--client xoners --sim.parallelism 2 --client.checktimelimit 300s)
over=0
run() {
  local sim=$1 limit rc=0 started
  limit=$(budget "$sim")
  started=$SECONDS
  # GNU timeout is a hard stop above hive's own --sim.timelimit; without it (a stock macOS) hive's
  # limit still applies. Both are set from the same budget.
  if command -v timeout >/dev/null; then
    timeout --foreground --kill-after=30s "$limit" \
      ./hive --sim "$sim" "${common[@]}" --sim.timelimit "$((limit - 60))s" "${extra[@]+"${extra[@]}"}" || rc=$?
  else
    ./hive --sim "$sim" "${common[@]}" --sim.timelimit "$((limit - 60))s" "${extra[@]+"${extra[@]}"}" || rc=$?
  fi
  echo "run.sh: $sim exit=$rc after $((SECONDS - started))s (budget ${limit}s)"
  case "$rc" in
    0) ;;
    124|137) echo "run.sh: BUDGET EXCEEDED: $sim was stopped at its ${limit}s budget" >&2; over=1 ;;
    *) echo "run.sh: $sim exited $rc; whatever result Hive wrote is the gate's evidence" >&2 ;;
  esac
}
for g in "${groups[@]}"; do
  for sim in $(sims "$g"); do
    sim_args "$sim"
    run "$sim"
  done
done
exit "$over"
