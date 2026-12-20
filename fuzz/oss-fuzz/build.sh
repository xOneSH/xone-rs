#!/bin/bash -eu
# OSS-Fuzz / ClusterFuzzLite build: every cargo-fuzz target in fuzz/Cargo.toml,
# with its seed corpus and dictionary, into $OUT. Runs in base-builder-rust ($SRC/xoners holds the
# repository); locally: OUT=<dir> SRC=<parent of the checkout> fuzz/oss-fuzz/build.sh
set -euo pipefail
cd "$SRC/xoners/fuzz"
cargo fuzz build -O --debug-assertions
bin="${CARGO_TARGET_DIR:-../target}/x86_64-unknown-linux-gnu/release"
seeds=$(mktemp -d)
python3 -I keystore_seeds.py "$seeds/keystore_decrypt" >/dev/null
for t in $(cargo fuzz list); do
  cp "$bin/$t" "$OUT/"
  for c in "corpus/$t" "$seeds/$t"; do
    if [ -d "$c" ] && [ -n "$(ls -A "$c")" ]; then
      (cd "$c" && zip -qr "$OUT/${t}_seed_corpus.zip" .)
    fi
  done
  case "$t" in
    rpc_params|genesis_json|engine_payload|keystore_decrypt) d=json ;;
    enr_record|enrtree_entry|bootstrap_pins|pq_mldsa_diff|pq_hybrid_decode|pq_precompile_verify|pq_slhdsa_diff|pq_falcon_precompile) d="" ;;
    *) d=rlp ;;
  esac
  [ -z "$d" ] || cp "dict/$d.dict" "$OUT/$t.dict"
done
rm -rf "$seeds"
