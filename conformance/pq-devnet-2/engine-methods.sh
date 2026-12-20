#!/usr/bin/env bash
# engine-methods.sh <lighthouse-ref> [--repo DIR]
# Static Engine API check (gate G4, static half): every engine_* method a Lighthouse ref can call is
# served by xOneRS (registered in crates/xone-rpc/src/engine.rs), and every method the PQ path needs is
# advertised by engine_exchangeCapabilities on a chain that does not schedule Bogota.
# The PQ path (Gloas, Pq forks in http.rs): newPayloadV5, getPayloadV6, forkchoiceUpdatedV4 (attributes V4:
# V5 needs an inclusion list, Heze only), plus the fork-independent calls below.
# Exit 0 pass, 1 a method is missing or gated, 2 usage or read error. It does not replace a live run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
repo=${LH_REPO:-}; ref=""
while [ $# -gt 0 ]; do case $1 in --repo) repo=$2; shift 2 ;; *) ref=$1; shift ;; esac; done
[ -n "$ref" ] && [ -n "$repo" ] || { echo "usage: engine-methods.sh <lighthouse-ref> [--repo DIR]" >&2; exit 2; }
src=$root/crates/xone-rpc/src/engine.rs
http=beacon_node/execution_layer/src/engine_api/http.rs
git -C "$repo" cat-file -e "$ref:$http" 2>/dev/null || { echo "engine-methods.sh: $http not in $ref" >&2; exit 2; }
used=$(git -C "$repo" show "$ref:$http" | sed -n 's/^pub const ENGINE_[A-Z0-9_]*: &str = "\(engine_[A-Za-z0-9]*\)";/\1/p' | sort -u)
registered=$(sed -n 's/^ *r\.add("\(engine_[A-Za-z0-9]*\)".*/\1/p' "$src" | sort -u)
# the exchangeCapabilities registration puts the name on its own line
registered=$(printf '%s\n%s\n' "$registered" "$(grep -o '^ *"engine_exchangeCapabilities"' "$src" | tr -d ' "')" | sort -u)
bogota=$(awk '/^const BOGOTA/,/^\];/' "$src" | sed -n 's/^ *"\(engine_[A-Za-z0-9]*\)",/\1/p' | sort -u)
need="engine_newPayloadV5 engine_getPayloadV6 engine_forkchoiceUpdatedV4 engine_exchangeCapabilities engine_getClientVersionV1 engine_getBlobsV2"
[ -n "$used" ] && [ -n "$registered" ] || { echo "engine-methods.sh: could not read the method lists" >&2; exit 2; }
rc=0
echo "lighthouse $(git -C "$repo" rev-parse --short=8 "$ref"): $(echo "$used" | wc -l) methods; xOneRS registers $(echo "$registered" | wc -l); Bogota-gated: $(tr "\n" " " <<<"$bogota")"
for m in $used; do grep -qx "$m" <<<"$registered" || { echo "MISSING $m"; rc=1; }; done
for m in $need; do
  grep -qx "$m" <<<"$used" || echo "note: $m is no longer in the Lighthouse call set"
  grep -qx "$m" <<<"$bogota" && { echo "GATED $m (needed on the PQ path, hidden without Bogota)"; rc=1; }
  grep -qx "$m" <<<"$registered" || { echo "MISSING $m"; rc=1; }
done
[ $rc -eq 0 ] && echo "engine-methods: pass"
exit $rc
