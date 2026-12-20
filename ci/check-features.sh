#!/usr/bin/env bash
# Build each optional feature that no default build touches, so operator-documented code
# (docs/ops/remote-signer.md) cannot stop compiling unseen. clippy -D warnings on xone-signer, xone, xone-evm (pq-devnet) and the pq-profiles-lab crates and the lab binary. No softhsm needed.
#   ci/check-features.sh
set -euo pipefail
cd "$(dirname "$0")/.."
for f in pkcs11 aws-kms gcp-kms; do
  echo "check-features: xone-signer --features $f"
  cargo clippy --locked -p xone-signer --features "$f" --all-targets -- -D warnings
done
for f in ledger profiling; do
  echo "check-features: xone --features $f"
  cargo clippy --locked -p xone --features "$f" --all-targets -- -D warnings
done
echo "check-features: xone-evm --features pq-devnet"
cargo clippy --locked -p xone-evm --features pq-devnet --all-targets -- -D warnings
echo "check-features: xone-pq-profile"
cargo clippy --locked -p xone-pq-profile --all-targets -- -D warnings
echo "check-features: xone-chainspec --features pq-profiles-lab"
cargo clippy --locked -p xone-chainspec --features pq-profiles-lab --all-targets -- -D warnings
for c in xone-signer xone-primitives xone-consensus xone-builder xone-node; do
  echo "check-features: $c --features pq-profiles-lab"
  cargo clippy --locked -p "$c" --features pq-profiles-lab --all-targets -- -D warnings
done
# The lab build of the binary needs bin/xone/src/cmd/pq_profile_audit.rs (mod.rs and pq.rs name it under the feature).
# The public tree leaves that file out and lists it in ci/public-snapshot-exclude.txt: skip then, and only then.
# Absent and not listed is a broken tree, never a skip.
audit=bin/xone/src/cmd/pq_profile_audit.rs
if [ -f "$audit" ]; then
  echo "check-features: xone --features pq-profiles-lab"
  cargo clippy --locked -p xone --features pq-profiles-lab --all-targets -- -D warnings
elif sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//' ci/public-snapshot-exclude.txt | grep -qxF -- "$audit"; then
  echo "check-features: SKIPPED xone --features pq-profiles-lab: $audit is left out of this tree (listed in ci/public-snapshot-exclude.txt)"
else
  echo "check-features: FAIL: $audit is missing and is not listed in ci/public-snapshot-exclude.txt" >&2
  exit 1
fi
echo "check-features: xone-net --features rlpx-pq"
cargo clippy --locked -p xone-net --features rlpx-pq --all-targets -- -D warnings
echo "check-features: xone-node --features rlpx-pq,xone-evm/pq-devnet"
cargo clippy --locked -p xone-node --features rlpx-pq,xone-evm/pq-devnet --all-targets -- -D warnings
echo "check-features: xone --profile profiling --features profiling"
cargo check --locked --profile profiling -p xone --features profiling
echo "check-features: PASS"
