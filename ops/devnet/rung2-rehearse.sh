#!/bin/bash
# Local rehearsal of the rung-2 collector (docs/ops/rung2-run-record.md) on the Gate D devnet (gate-d.sh): the xone
# validator x among three geth-XDC validators (the producer fence needs 3 peers), a sample before and after a
# kill -9 and before and after a clean restart. Loopback only, throwaway keys, no public peer.
#   rung2-rehearse.sh WORKDIR XONE_BIN GETH_BIN
set -eu
W=$(realpath -m "$1"); here=$(cd "$(dirname "$0")" && pwd); g="$here/gate-d.sh"
RPC=http://127.0.0.1:12471; MET=http://127.0.0.1:12481/metrics
trap '"$g" down "$W" >/dev/null 2>&1 || true' EXIT
head() { curl -s -m 3 "$RPC" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | python3 -c 'import json,sys;print(int(json.load(sys.stdin)["result"],16))' 2>/dev/null || echo 0; }
waitfor() { until [ "$(head)" -ge "$1" ]; do sleep 1; done; }
"$g" up "$W" "$2" "$3" >/dev/null
ME=$(python3 -c "import json;print(json.load(open('$W/chain/chain.json'))['masternodes'][0])")
sample() { python3 "$here/rung2_collect.py" "$W" "$RPC" "$MET" "$W/x" "$ME" 31 30 "$1"; }
rm -f "$W/rung2.jsonl"; waitfor 40
sample pre-kill9; n=$(head); "$g" kill9 "$W" x; "$g" start "$W" x; "$g" mesh "$W"; waitfor "$(( n + 4 ))"; sample post-kill9
sample pre-restart; n=$(head); "$g" stop "$W" x; "$g" start "$W" x; "$g" mesh "$W"; waitfor "$(( n + 4 ))"; sample post-restart
echo "--- rows"; wc -l < "$W/rung2.jsonl"
python3 - "$W/rung2.jsonl" <<'P'
import json, sys
for l in open(sys.argv[1]):
    r = json.loads(l); t = r["turns"]
    print(r["label"], "head", r["head"], "rounds", t["rounds"], "eligible", t["eligible"], "sealed", t["sealed"], "missed", t["missed"],
          "safety_hvr", r["safety"]["highest_voted_round"], "forensics", r["counters"]["xone_forensics_proofs_total"],
          "missed_rounds", t["missed_rounds"], "timeouts_by_leader", len(t["timeouts_by_leader"]))
P
