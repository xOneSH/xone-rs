#!/usr/bin/env bash
# NIST ACVP gate for the PQ binaries: ci/acvp.sh
#
# 1. Linked-code check: the ML-DSA and SLH-DSA crates in the normal dependency tree of each PQ binary
#    (xone --features pq-devnet,rlpx-pq: QNet, chain 5051; xone --features pq-profiles-lab: the
#    profile chains such as 5060 and 5061) must be exactly the versions the ACVP tests below run
#    (ml-dsa 0.1.2, fips205 0.5.0), so a binary cannot ship a signature crate the vectors never saw.
#    fn-dsa (Falcon, FIPS 206 not published) and lean_xmss (not a NIST scheme) have no ACVP vectors;
#    the check prints them as such.
# 2. The ACVP tests, each through the ci/gate.sh disk guard:
#    - crates/xone-evm/tests/acvp_fips204_fips205.rs (ML-DSA-44/65/87 and the twelve SLH-DSA sets,
#      keyGen, sigGen, sigVer, the crate and the EVM verifier rows of a pq-devnet build);
#    - crates/xone-pq-profile/tests/mldsa65_acvp.rs (ML-DSA-65 through ml-dsa and fips204);
#    - the pq-lab ACVP tests (ML-DSA, SLH-DSA, ML-KEM, digest options, reserved ids).
#
# The vector files and the tests that read them stay in the private tree (ci/public-snapshot-exclude.txt).
# In a tree without them the gate fails, unless XONE_ACVP_PUBLIC_TREE=1, which skips step 2 and says so.
# ACVP_PROFILE=release (default) or debug. Exit 0 only when every step passed.
# Passing these public vectors is self-tested conformance; it is not a CAVP validation or a CMVP certificate.
set -euo pipefail
cd "$(dirname "$0")/.."

profile=${ACVP_PROFILE:-release}
case $profile in release) pflag=(--release) ;; debug) pflag=() ;; *) echo "ci/acvp.sh: ACVP_PROFILE must be release or debug" >&2; exit 2 ;; esac

fail() { echo "ACVP GATE FAILED: $*" >&2; exit 1; }

# ---- 1. linked-code check
want_mldsa="ml-dsa v0.1.2"
want_slh="fips205 v0.5.0"
for features in "pq-devnet,rlpx-pq" "pq-profiles-lab"; do
  tree=$(cargo tree --locked -p xone --features "$features" -e normal --prefix none --format '{p}' | sed 's/ (.*//' | sort -u)
  for crate in ml-dsa fips205; do
    got=$(grep -E "^$crate v" <<<"$tree" || true)
    want=$want_mldsa; [ "$crate" = fips205 ] && want=$want_slh
    if [ -n "$got" ] && [ "$got" != "$want" ]; then
      fail "xone --features $features links '$(tr '\n' ' ' <<<"$got")', the ACVP tests run '$want'"
    fi
    echo "acvp: xone --features $features: ${got:-no $crate} (tested: $want)"
  done
  for crate in fips204 slh-dsa libcrux-ml-dsa pqcrypto-mldsa oqs; do
    if grep -qE "^$crate v" <<<"$tree"; then
      fail "xone --features $features links $crate, a signature crate the gate does not cover"
    fi
  done
  for crate in fn-dsa lean_xmss; do
    got=$(grep -E "^$crate v" <<<"$tree" | tr '\n' ' ' || true)
    [ -z "$got" ] || echo "acvp: xone --features $features: $got: no NIST ACVP vectors exist (not a FIPS 204/205 scheme)"
  done
done

# ---- 2. the ACVP tests
evm_test=crates/xone-evm/tests/acvp_fips204_fips205.rs
if [ ! -f "$evm_test" ]; then
  [ "${XONE_ACVP_PUBLIC_TREE:-0}" = 1 ] || fail "$evm_test is missing (public tree? set XONE_ACVP_PUBLIC_TREE=1 to skip the vector tests)"
  echo "acvp: vector tests SKIPPED (XONE_ACVP_PUBLIC_TREE=1: the vectors are private-tree only)"
  exit 0
fi

run() { echo "acvp: $*"; ci/gate.sh -- "$@"; }
run cargo test --locked "${pflag[@]}" -p xone-evm --features pq-devnet --test acvp_fips204_fips205 -- --nocapture --test-threads 4
run cargo test --locked "${pflag[@]}" -p xone-pq-profile --test mldsa65_acvp
for t in acvp_mldsa acvp_mlkem digest_options reserved_id_vectors; do
  [ -f "labs/pq/tests/$t.rs" ] || fail "labs/pq/tests/$t.rs is missing"
  run cargo test --locked "${pflag[@]}" -p pq-lab --test "$t"
done
[ -f labs/pq/tests/slh_dsa_acvp.rs ] || fail "labs/pq/tests/slh_dsa_acvp.rs is missing"
# keyGen and signing of that file are ignored in a plain test run (slow unoptimised); a release gate runs them too.
ignored=(); [ "$profile" = release ] && ignored=(--include-ignored)
run cargo test --locked "${pflag[@]}" -p pq-lab --test slh_dsa_acvp -- "${ignored[@]}"
echo "acvp: PASS (self-tested against NIST ACVP sample vectors; not a CAVP validation)"
