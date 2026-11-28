#!/usr/bin/env bash
# #2983 lab run: leanXMSS sign/verify (this crate) and leanVM aggregation proofs for 8, 21, 73 and
# 108 signers, both at the pq-devnet-0 leanVM pin. Needs Rust >= 1.95 (leanVM uses cfg_select); the
# repo toolchain is older, so run it with RUSTUP_TOOLCHAIN=stable.
# Usage: labs/pq/leanvm/run.sh <out-dir> [leanVM checkout]   (the checkout is cloned if absent)
set -euo pipefail
out=${1:?out dir}; lv=${2:-${TMPDIR:-/tmp}/leanVM}
rev=c5ee9d239e42d0bc8113eb4aee3e2cae5faf1764
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
[ -d "$lv" ] || git clone -q https://github.com/leanEthereum/leanVM "$lv"
git -C "$lv" checkout -q "$rev"
tgt=${CARGO_TARGET_DIR:-$lv/target}
(cd "$lv" && CARGO_TARGET_DIR=$tgt cargo build -q --release -p leanvm-bench)
(cd "$here" && CARGO_TARGET_DIR=$tgt cargo build -q --release)
{ uname -srm; nproc; grep -m1 'model name' /proc/cpuinfo; rustc --version; echo "leanVM $rev"; } > "$out/host.txt"
"$tgt/release/pq-lab-leanvm" 200 | tee "$out/xmss.jsonl"
for prover in stable experimental; do
  for n in 8 21 73 108; do
    echo "=== $prover xmss=$n ===" | tee -a "$out/aggregate.txt"
    "$tgt/release/leanvm-bench" --prover "$prover" aggregate --xmss "$n" --log-inv-rate 2 --repeat 3 --cooldown 2 2>&1 | tee -a "$out/aggregate.txt"
  done
done
