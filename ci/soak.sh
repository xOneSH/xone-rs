#!/usr/bin/env bash
# Dev-network soak with random valid transactions.
# Usage: ci/soak.sh <xone-binary> [minutes]
# Starts `xone --dev` (loopback RPC only), sends tx-fuzz `livefuzzer spam` transactions (random
# calldata and contract code from the dev chain's funded test key) for <minutes>, and checks that
# the node stays live: the head keeps moving, RPC answers, and the log has no panic. Then it stops
# the node and re-executes every block it made (`xone db re-execute`), which compares gas and
# every receipt with a fresh run, so a second executor agrees with the chain. Exit 1 on any failure.
set -euo pipefail
xone=$(realpath "${1:?xone binary}"); minutes=${2:-30}
TXFUZZ_COMMIT=${TXFUZZ_COMMIT:-486fa7f13d78980e84a9b8cd3d1d480a4ef624bd}
work=${WORK:-$(mktemp -d)}; dd="$work/dev"; mkdir -p "$work/bin" "$dd"
port=$((20000 + RANDOM % 20000)); rpc="http://127.0.0.1:$port"
# The public test key of the test-junk mnemonic, which --dev funds (not a secret).
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
[ -x "$work/bin/livefuzzer" ] || GOBIN="$work/bin" go install "github.com/MariusVanDerWijden/tx-fuzz/cmd/livefuzzer@$TXFUZZ_COMMIT"

call() { curl -s -m 3 -H 'content-type: application/json' "$rpc" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[]}"; }
head_n() { call eth_blockNumber | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))' 2>/dev/null || echo -1; }

"$xone" --dev --dev.period 1 --datadir "$dd" --http.addr 127.0.0.1 --http.port "$port" --port 0 \
  --rpc.bucket.burst 1000000 --rpc.bucket.rate 1000000 --rpc.bucket.global.burst 1000000 --rpc.bucket.global.rate 1000000 >"$work/node.log" 2>&1 &
node=$!
fz=
trap 'kill $node $fz 2>/dev/null || true' EXIT
for _ in $(seq 60); do [ "$(head_n)" -ge 0 ] && break; sleep 1; done
[ "$(head_n)" -ge 0 ] || { echo "soak: the dev node did not answer RPC" >&2; exit 1; }

"$work/bin/livefuzzer" spam --rpc "$rpc" --sk "$KEY" --seed "${SEED:-$RANDOM}" --no-al >"$work/fuzz.log" 2>&1 &
fz=$!
end=$((SECONDS + minutes * 60)); last=$(head_n); fail=0
while [ $SECONDS -lt $end ]; do
  sleep 30
  kill -0 "$node" 2>/dev/null || { echo "soak: the node exited" >&2; fail=1; break; }
  now=$(head_n)
  [ "$now" -gt "$last" ] || { echo "soak: head stuck at $last" >&2; fail=1; break; }
  last=$now
done
kill "$fz" 2>/dev/null || true
txs=$(grep -c . "$work/fuzz.log" || true)
kill -INT "$node" 2>/dev/null || true; wait "$node" 2>/dev/null || true
if grep -Eq 'panicked|SIGSEGV' "$work/node.log"; then echo "soak: panic in the node log" >&2; fail=1; fi
echo "soak: head $last after $minutes min, fuzzer log $txs lines"
[ "$fail" = 0 ] || { echo "logs in $work" >&2; exit 1; }
"$xone" db re-execute --datadir "$dd" --genesis "$dd/dev/genesis.json" --chainspec "$dd/dev/forks.json" --from 1 --to "$last" --tasks 4 | tail -3
echo "soak: OK, $last blocks re-executed with the same gas and receipts"
