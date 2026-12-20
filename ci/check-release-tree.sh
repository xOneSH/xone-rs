#!/usr/bin/env bash
# Release artifact check: the shipped `xone` has no fault hooks, mutants, lab or
# test-only code, and carries a real version stamp.
#   (a) `cargo tree -p xone -e normal,build,features` names no forbidden feature or test-only crate
#   (b) the release binary has no symbol or string from the test-only crates
#   (d) the stripped binary is at most XONE_SIZE_BUDGET bytes (default 52570056, the 47790960-byte default-features glibc release of v0.2.7 plus 10 percent)
#   (e) `cargo tree -p xone -e normal` names no proptest, arbitrary or quickcheck
#   (g) neither the host nor the CBOM target tree contains a lab PQ library
#   (c) `xone --version` is not `unknown`, and has no `-dirty` on a clean tree
# Build with `-p xone` only: a whole-workspace build unifies `fault-injection` onto xone-db for sim.
# RELEASE_TREE_REQUIRE_CLEAN=1 (CI) fails on a dirty tree instead of expecting `-dirty`.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
say() { echo "$*"; }

forbidden='fault-injection|mutants|account-ext|pq-lab|eip8483-reg|pq_lab|pq-profiles-lab|xone-pq-profile|xone-sim|xone-sweep|pq-devnet'
tree=$(cargo tree --locked -p xone -e normal,build,features --prefix none)
if hits=$(grep -nE "(feature \"($forbidden)\")|^($forbidden) v" <<<"$tree"); then
  say "FAIL (a): forbidden feature or crate in the release tree:"; say "$hits"; fail=1
else
  say "ok   (a) cargo tree -p xone -e normal,build,features: no forbidden feature or test-only crate"
fi

# (f) the default release uses jemalloc: the system allocator kept freed memory (5-7 GB RSS in a full sync)
if grep -q '^tikv-jemallocator v' <<<"$(cargo tree --locked -p xone -e normal --prefix none)"; then
  say "ok   (f) cargo tree -p xone -e normal: tikv-jemallocator is in the default build"
else
  say "FAIL (f): tikv-jemallocator is not in the default build"; fail=1
fi

# (e) no property-test or fuzz-input crate in the normal (non-dev) dependency tree of the binary
normal=$(cargo tree --locked -p xone -e normal --prefix none)
if hits=$(grep -nE '^(proptest|arbitrary|quickcheck)[a-z_-]* v' <<<"$normal"); then
  say "FAIL (e): test-only crate in the normal dependency tree:"; say "$hits"; fail=1
else
  say "ok   (e) cargo tree -p xone -e normal: no proptest, arbitrary or quickcheck"
fi

# (g) Keep these prefixes equal to FORBIDDEN in labs/pq/tests/no_ship.rs, excluding pq-lab from (a).
pq_libraries='xone-pq-profile|ml-dsa|ml-kem|slh-dsa|fips203|fips204|fips205|pqcrypto|fn-dsa|oqs|libcrux|pqc_|lean_xmss|lean_vm|lean_sphincs|leansig|xmss|keccak256'
# crypto-assets.toml keeps one key per line. Read target only from its scope table.
cbom_target=$(awk '
  /^\[/ { in_scope = ($0 == "[scope]") }
  in_scope && /^target[[:space:]]*=/ { split($0, fields, "\""); print fields[2]; exit }
' ci/crypto-assets.toml)
if [ -z "$cbom_target" ]; then
  say "FAIL (g): missing CBOM release target"
  exit 1
fi

check_pq_tree() {
  local scope="$1" pq_tree hits hit
  shift
  pq_tree=$(cargo tree --locked -p xone -e normal,build --prefix none "$@")
  if ! grep -q '^xone v' <<<"$pq_tree"; then
    say "FAIL (g): $scope release tree has no xone root"
    fail=1
  elif hits=$(grep -E "^($pq_libraries)[A-Za-z0-9_-]* v" <<<"$pq_tree"); then
    while IFS= read -r hit; do
      say "FAIL (g): PQ library in the $scope release tree: $hit"
    done <<<"$hits"
    fail=1
  else
    say "ok   (g) $scope release tree: no PQ libraries"
  fi
}
check_pq_tree host
check_pq_tree "$cbom_target" --target "$cbom_target"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
cargo build --locked --release -p xone
bin="${CARGO_TARGET_DIR:-target}/release/xone"
if [ ! -x "$bin" ]; then
  say "FAIL (b): release binary $bin is missing after the build"; say "check-release-tree: FAIL"; exit 1
fi

syms='xone_sim|pq_lab|xone_sweep|xone_db::fault|xone_db\.\.fault|MemDir|xone_fault'
if hits=$( { nm -C "$bin" 2>/dev/null || true; strings -a "$bin"; } | grep -E "$syms" | sort -u | head -10) && [ -n "$hits" ]; then
  say "FAIL (b): test-only symbols in $bin:"; say "$hits"; fail=1
else
  say "ok   (b) nm and strings on $bin: none of $syms"
fi

size=$(stat -c %s "$bin"); budget="${XONE_SIZE_BUDGET:-52570056}"
if [ "$size" -gt "$budget" ]; then say "FAIL (d): $bin is $size bytes, budget $budget"; fail=1; else say "ok   (d) $bin is $size bytes, budget $budget"; fi

stamp=$("$bin" --version)
say "     stamp: $stamp"
if [[ "$stamp" == *unknown* ]]; then say "FAIL (c): stamp contains 'unknown'"; fail=1; fi
if [ -z "$(git status --porcelain)" ]; then
  if [[ "$stamp" == *-dirty* ]]; then say "FAIL (c): clean tree but stamp is -dirty"; fail=1; else say "ok   (c) clean tree, stamp has no unknown and no -dirty"; fi
elif [ "${RELEASE_TREE_REQUIRE_CLEAN:-0}" = 1 ]; then
  say "FAIL (c): dirty tree"; fail=1
elif [[ "$stamp" == *-dirty* ]]; then
  say "note (c): tree is dirty and the stamp says -dirty; the clean-tree assertion was NOT exercised (commit, or set RELEASE_TREE_REQUIRE_CLEAN=1 in CI)"
else
  say "FAIL (c): dirty tree but stamp lacks -dirty"; fail=1
fi
[ "$fail" -eq 0 ] && say "check-release-tree: PASS" || { say "check-release-tree: FAIL"; exit 1; }
