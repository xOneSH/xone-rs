#!/usr/bin/env bash
# pair.sh <network> [--render-only]
# Pair xOneRS with the Lighthouse build of one manifest entry in a local Kurtosis devnet and write a
# pass/fail record to records/pair-<network>-<UTC stamp>.md.
#   --render-only  print the rendered ethereum-package args file and exit (no host needed).
# Run needs: kurtosis, docker, a host with >= 4 cores, >= 12 GB RAM and >= 20 GB free disk (about 90 min),
# XONE_IMAGE = the xOneRS image under test (binary at /opt/xone/xone). PACKAGE_DIR (optional) = where
# prepare-package.sh puts the package checkout with the xone launcher; default under PQ2_CACHE.
# The enclave is removed at the end, pass or fail; KEEP=1 keeps it for debugging.
# Exit 0 pass, 1 fail, 2 usage or manifest error, 3 host or tool floor not met (nothing was started).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
m() { "$here/manifest.py" "$@"; }
net=${1:-}; mode=${2:-run}
[ -n "$net" ] && { [ "$mode" = run ] || [ "$mode" = --render-only ]; } || { echo "usage: pair.sh <network> [--render-only]" >&2; exit 2; }
m get "$net" cl_branch >/dev/null || exit 2
repo=$(m meta lighthouse_image_repo); tag=$(m get "$net" image_tag)
digest=$(m get "$net" image_digest 2>/dev/null) || { echo "pair.sh: $net has no image_digest in the manifest" >&2; exit 2; }
max=$(m meta max_validators)
per=$((max / 3 / 8 * 8))
render() {
  sed -e "s|__CL_IMAGE__|$repo:$tag@$digest|g" -e "s|__XONE_IMAGE__|${XONE_IMAGE:-xone:latest}|g" \
      -e "s|__VALIDATORS__|$per|g" "$here/kurtosis/template.yaml"
}
if [ "$mode" = --render-only ]; then render; exit 0; fi

stamp=$(date -u +%Y%m%dT%H%M%SZ)
rec=$here/records/pair-$net-$stamp.md
record() { # result detail
  { echo "# pair $net, $(date -u '+%Y-%m-%d %H:%M UTC')"; echo
    echo "- result: $1"; echo "- detail: $2"
    echo "- lighthouse head: $(m get "$net" head_sha)"; echo "- lighthouse image: $repo:$tag@$digest"
    echo "- xOneRS image: ${XONE_IMAGE:-unset}"; echo "- validators: $((per * 3))"; } > "$rec"
  echo "$rec"
}
need() { command -v "$1" >/dev/null || { record "not run" "missing tool: $1"; echo "pair.sh: missing tool $1" >&2; exit 3; }; }
need kurtosis; need docker
cores=$(nproc); mem_gb=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
disk_gb=$(df -BG --output=avail "${TMPDIR:-/tmp}" | tail -1 | tr -dc 0-9)
if [ "$cores" -lt 4 ] || [ "$mem_gb" -lt 12 ] || [ "$disk_gb" -lt 20 ]; then
  record "not run" "below the host floor: ${cores} cores, ${mem_gb} GB available RAM, ${disk_gb} GB free disk (need 4, 12, 20)"
  echo "pair.sh: below the host floor" >&2; exit 3
fi
PACKAGE_DIR=${PACKAGE_DIR:-${PQ2_CACHE:-$HOME/.cache/pq-devnet-2}/ethereum-package}
"$here/prepare-package.sh" "$PACKAGE_DIR" >/dev/null || { record "not run" "package checkout failed"; exit 3; }
[ -n "${XONE_IMAGE:-}" ] || { record "not run" "XONE_IMAGE unset"; echo "pair.sh: set XONE_IMAGE" >&2; exit 3; }

enclave=pq2${net#pq-devnet-2}; enclave=${enclave//[^a-z0-9-]/-}
args=$(mktemp); render > "$args"
cleanup() { [ "${KEEP:-0}" = 1 ] || kurtosis enclave rm -f "$enclave" >/dev/null 2>&1 || true; rm -f "$args"; }
trap cleanup EXIT
logs=${PQ2_CACHE:-$HOME/.cache/pq-devnet-2}/logs; mkdir -p "$logs"
kurtosis enclave rm -f "$enclave" >/dev/null 2>&1 || true
if ! kurtosis run --image-download always --enclave "$enclave" "$PACKAGE_DIR" --args-file "$args" >"$logs/kurtosis-$enclave.log" 2>&1; then
  record fail "kurtosis run failed, first errors: $(grep -m3 -iE 'error|caused by' "$logs/kurtosis-$enclave.log" | tr '\n\t' '  ')"; exit 1
fi
# Pass: the first xOneRS node's beacon API reports a finalized epoch of at least 4, both xOneRS nodes
# built (getPayload ok) and imported (newPayload ok) payloads, and their head agrees with the geth node.
port() { kurtosis port print "$enclave" "$1" "$2" 2>/dev/null | sed 's|^[a-z]*://||'; }
bn=$(port cl-1-lighthouse-xone http); el1=$(port el-1-xone-lighthouse rpc); el2=$(port el-2-xone-lighthouse rpc)
el3=$(port el-3-geth-lighthouse rpc); m1=$(port el-1-xone-lighthouse metrics); m2=$(port el-2-xone-lighthouse metrics)
[ -n "$bn" ] && [ -n "$el1" ] && [ -n "$el2" ] && [ -n "$el3" ] && [ -n "$m1" ] || { record fail "service ports not found: $(kurtosis enclave inspect "$enclave" 2>&1 | grep -E '^[0-9a-f]{12} ' | awk '{print $2}' | tr '\n' ' ')"; exit 1; }
rpc() { curl -fsS --max-time 5 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "http://$1" 2>/dev/null; }
num() { rpc "$1" eth_blockNumber '[]' | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))' 2>/dev/null || echo 0; }
hash_at() { rpc "$1" eth_getBlockByNumber "[\"$(printf '0x%x' "$2")\",false]" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["hash"])' 2>/dev/null || echo none; }
calls() { curl -fsS --max-time 5 "http://$1/metrics" 2>/dev/null | sed -n 's/^xone_rpc_requests_total{method="\(engine_[A-Za-z0-9]*\)",outcome="\([a-z]*\)"} \([0-9]*\)$/\1 \2 \3/p' | awk '$3>0'; }
ok_of() { calls "$1" | awk -v m="$2" '$1==m && $2=="ok" {print $3}' | grep . || echo 0; }
end=$((SECONDS + 5400)); fin=0; b1=0
while [ $SECONDS -lt $end ]; do
  fin=$(curl -fsS --max-time 5 "http://$bn/eth/v1/beacon/states/head/finality_checkpoints" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["finalized"]["epoch"])' 2>/dev/null || echo 0)
  b1=$(num "$el1")
  [ "$fin" -ge 4 ] && break
  sleep 30
done
b2=$(num "$el2"); b3=$(num "$el3"); low=$(( b1 < b3 ? b1 : b3 )); low=$(( low < b2 ? low : b2 )); probe=$(( low > 2 ? low - 2 : low ))
h1=$(hash_at "$el1" "$probe"); h2=$(hash_at "$el2" "$probe"); h3=$(hash_at "$el3" "$probe")
built=$(( $(ok_of "$m1" engine_getPayloadV6) + $(ok_of "$m2" engine_getPayloadV6) ))
imported=$(( $(ok_of "$m1" engine_newPayloadV5) + $(ok_of "$m2" engine_newPayloadV5) ))
{ echo; echo "## Engine calls served by xOneRS (method outcome count)"; echo; echo '```'
  echo "el-1:"; calls "$m1"; echo "el-2:"; calls "$m2"; echo '```'; } > "$rec.calls"
detail="finalized epoch $fin; heads el-1 $b1, el-2 $b2, geth $b3; block $probe hash xone ${h1:0:12} ${h2:0:12} geth ${h3:0:12}; xOneRS getPayloadV6 ok $built, newPayloadV5 ok $imported"
if [ "$fin" -ge 4 ] && [ "$h1" = "$h3" ] && [ "$h2" = "$h3" ] && [ "$h1" != none ] && [ "$built" -gt 0 ] && [ "$imported" -gt 0 ]; then
  record pass "$detail"; cat "$rec.calls" >> "$rec"; rm -f "$rec.calls"; exit 0
fi
kurtosis service logs "$enclave" el-1-xone-lighthouse 2>/dev/null | tail -200 > "$logs/el1-$enclave-$stamp.log" || true
record fail "$detail"; cat "$rec.calls" >> "$rec"; rm -f "$rec.calls"; exit 1
