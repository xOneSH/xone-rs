#!/usr/bin/env bash
# The cryo extractor reads every block-range dataset from a dev node.
# Usage: ci/extractor-compat.sh <xone-binary> [--update]
# Starts `xone --dev` (loopback RPC with eth, trace and debug), sends the fixed transaction set of
# ci/extractor-compat-txs.py, runs a pinned cryo for each dataset over the blocks it made and
# compares the row counts with ci/extractor-compat.expected.json. --update writes the counts.
# Needs cryo (CRYO, default: cargo install at CRYO_REV) and python3 with eth-account (PYTHON).
set -euo pipefail
xone=$(realpath "${1:?xone binary}"); update=${2:-}
here=$(cd "$(dirname "$0")" && pwd)
CRYO_REV=${CRYO_REV:-80eedf5355ca7b141d48123126515e6c9dd7d290}
PYTHON=${PYTHON:-python3}
work=${WORK:-$(mktemp -d)}; mkdir -p "$work"
CRYO=${CRYO:-$work/cryo/bin/cryo}
[ -x "$CRYO" ] || cargo install -q --git https://github.com/paradigmxyz/cryo --rev "$CRYO_REV" cryo_cli --root "$work/cryo"
port=$((20000 + RANDOM % 20000)); rpc="http://127.0.0.1:$port"
"$xone" --dev --dev.period 1 --datadir "$work/dev" --http.addr 127.0.0.1 --http.port "$port" \
  --http.api eth,net,web3,trace,debug --port 0 --rpc.bucket.burst 1000000 --rpc.bucket.rate 1000000 --rpc.bucket.global.burst 1000000 --rpc.bucket.global.rate 1000000 \
  >"$work/node.log" 2>&1 &
node=$!
trap 'kill $node 2>/dev/null || true' EXIT
for _ in $(seq 60); do
  curl -s -m 2 -H 'content-type: application/json' "$rpc" \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | grep -q result && break
  sleep 1
done
# each transaction waits for its receipt, so each is alone in its block; the dev chain makes
# empty blocks in between at its own pace, so only these blocks are read
read -r -a blocks < <("$PYTHON" "$here/extractor-compat-txs.py" "$rpc")
[ "${#blocks[@]}" = 6 ] || { echo "extractor-compat: blocks ${blocks[*]}, want one per transaction" >&2; exit 1; }
echo "transactions in blocks ${blocks[*]}"
# Every dataset cryo collects from a block range alone. Datasets that need addresses or calls
# (balances, codes, nonces, slots, erc20_*/erc721_metadata, eth_calls, trace_calls,
# javascript_traces) are not listed: they read the same eth_* methods the others cover.
DATASETS="blocks transactions logs traces contracts native_transfers address_appearances
  balance_diffs code_diffs nonce_diffs storage_diffs balance_reads code_reads nonce_reads
  storage_reads vm_traces geth_calls geth_balance_diffs geth_code_diffs geth_nonce_diffs
  geth_storage_diffs geth_opcodes four_byte_counts erc20_transfers erc20_approvals erc721_transfers"
got="$work/counts.json"; echo "{" >"$got"; sep=""
for ds in $DATASETS; do
  rc=0
  "$CRYO" "$ds" --rpc "$rpc" --blocks "${blocks[@]}" --json -o "$work/out/$ds" --no-report \
    >"$work/$ds.log" 2>&1 || rc=$?
  # cryo exits 0 with errored chunks; a chunk error is a decode failure
  grep -q '^- Failed' "$work/$ds.log" && rc=1
  n=$(python3 -c 'import glob,json,sys; print(sum(len(json.load(open(f))) for f in glob.glob(sys.argv[1] + "/*.json")))' "$work/out/$ds")
  [ "$rc" = 0 ] || { n=-1; grep '^- Failed' "$work/$ds.log" | head -2 >&2 || true; }
  printf '%s  "%s": %s' "$sep" "$ds" "$n" >>"$got"; sep=$',\n'
  echo "$ds: $n rows"
done
printf '\n}\n' >>"$got"
want="$here/extractor-compat.expected.json"
if [ "$update" = "--update" ]; then cp "$got" "$want"; echo "wrote $want"; exit 0; fi
python3 - "$want" "$got" <<'PY'
import json, os, sys
want, got = (json.load(open(p)) for p in sys.argv[1:3])
rows = ["| dataset | rows | expected |", "|---|---:|---:|"]
bad = []
for ds in sorted(set(want) | set(got)):
    w, g = want.get(ds), got.get(ds)
    rows.append(f"| {ds} | {g} | {w} |")
    if g is None or g < 0 or w != g:
        bad.append(ds)
text = "\n".join(rows)
print(text)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text + "\n")
if bad:
    sys.exit(f"extractor-compat: {', '.join(bad)} failed or differ from the expected counts")
PY
