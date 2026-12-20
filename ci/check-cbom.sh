#!/usr/bin/env bash
# CBOM drift check. Fails when a crate version in ci/crypto-assets.toml differs from the lockfile
# or the bin/xone cargo tree, when a crypto crate version of the tree (names in gen-cbom.py) has no row or
# [[exempt]] entry, or when a TLS Policy group list differs from the file. Run from
# the repo root. The generated CBOM must also be valid CycloneDX 1.7 (ci/validate-cbom.py, vendored
# schemas in ci/schemas/cyclonedx, no network; PYTHON names an interpreter with fastjsonschema).
# Env (for ci/test-check-cbom.sh): CRYPTO_ASSETS=<toml>, CBOM_TREE=<tree file>, CBOM_SCHEMAS=<dir>.
# Limit: one target, default features. A new call site of a crate already listed is not found here;
# ci/check-tls-builders.sh finds a rustls config built outside xone-tls, and code review covers the rest.
set -euo pipefail
cd "$(dirname "$0")/.."
export CRYPTO_ASSETS=$(realpath "${CRYPTO_ASSETS:-ci/crypto-assets.toml}")
cbom=$(mktemp); tmp=("$cbom"); trap 'rm -f "${tmp[@]}"' EXIT
tree=${CBOM_TREE:-}
if [ -z "$tree" ]; then
  tree=$(mktemp); tmp+=("$tree")
  target=$(python3 -c 'import tomllib,sys;print(tomllib.load(open(sys.argv[1],"rb"))["scope"]["target"])' "$CRYPTO_ASSETS")
  # the release tree: the default build and the -pq build (ci/release.sh)
  { cargo tree --locked -p xone -e normal --prefix none --target "$target"
    cargo tree --locked -p xone -e normal --prefix none --target "$target" --features pq-devnet,rlpx-pq; } | sort -u > "$tree"
fi
python3 ci/gen-cbom.py --assets "$CRYPTO_ASSETS" --tree "$tree" --check \
  || { echo "check-cbom: drift or missing row; fix $CRYPTO_ASSETS" >&2; exit 1; }
python3 ci/gen-cbom.py --assets "$CRYPTO_ASSETS" --tree "$tree" > "$cbom"
# the schema check needs fastjsonschema; without it the check is skipped with a warning, not failed
if ! "${PYTHON:-python3}" -c 'import fastjsonschema' 2>/dev/null; then
  echo "check-cbom: WARNING: fastjsonschema is not installed for ${PYTHON:-python3}; skipping the CycloneDX 1.7 schema check (pip install fastjsonschema==2.22.3, or set PYTHON)" >&2
else
  "${PYTHON:-python3}" ci/validate-cbom.py "$cbom" ${CBOM_SCHEMAS:+--schemas "$CBOM_SCHEMAS"} \
    || { echo "check-cbom: the generated CBOM is not valid CycloneDX 1.7; fix ci/gen-cbom.py or $CRYPTO_ASSETS" >&2; exit 1; }
fi
[ -n "${CBOM_SKIP_GROUPS:-}" ] || cargo test --locked -q -p pq-lab --test tls_groups \
  || { echo "check-cbom: TLS group or id drift; fix $CRYPTO_ASSETS" >&2; exit 1; }
echo "check-cbom: ok"
