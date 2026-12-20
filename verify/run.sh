#!/usr/bin/env bash
# Re-runs every invariant check: the ledger and inventory (no build; each is skipped when its script is not in
# the tree), the TLA+ models with their mutants, and the Kani harnesses.
# Usage: verify/run.sh [--no-kani] [kani crate ...]
# Tools: verify/setup.sh. Kani takes 20-60 min for all crates; one crate: verify/run.sh xone-consensus.
set -u
cd "$(dirname "$0")/.."
kani=1
[ "${1:-}" = "--no-kani" ] && { kani=0; shift; }
rc=0
step() { echo; echo "### $1"; shift; "$@" || rc=1; }
skip() { echo; echo "### $1"; echo "$1: skipped, $2 is not in this tree"; }
if [ -f ci/invariants-ledger-check.sh ]; then step "ledger" ci/invariants-ledger-check.sh; else skip "ledger" ci/invariants-ledger-check.sh; fi
if [ -f verify/inventory.py ]; then step "inventory" python3 verify/inventory.py --check; else skip "inventory" verify/inventory.py; fi
step "TLA+ models and mutants" verify/tla/run.sh
[ $kani = 1 ] && step "Kani" ci/kani.sh "$@"
echo; [ $rc = 0 ] && echo "verify: all checks give their expected result" || echo "verify: FAILED (see above)"
exit $rc
