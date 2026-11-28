#!/usr/bin/env bash
# Records exp-result.json and exp-alloc.json of every vector with the pinned geth-XDC `evm`
# (conformance/PIN, built with `go build ./cmd/evm`). Usage: record.sh EVM_BIN
set -euo pipefail
evm=$1; cd "$(dirname "$0")"
for d in */; do
  d=${d%/}; a=$d/args.json
  fork=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['fork'])" "$a")
  cid=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['chainid'])" "$a")
  "$evm" t8n --input.alloc "$d/alloc.json" --input.env "$d/env.json" --input.txs "$d/txs.rlp" \
    --state.fork "$fork" --state.chainid "$cid" --state.reward -1 \
    --output.basedir "$d" --output.result exp-result.json --output.alloc exp-alloc.json 2>/dev/null
  echo "$d: recorded"
done
