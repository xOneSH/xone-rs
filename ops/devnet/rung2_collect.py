#!/usr/bin/env python3
"""Rung-2 sample for docs/ops/mainnet-signing-ladder.md: appends one JSON line to WORK/rung2.jsonl.

    rung2_collect.py WORK RPC_URL METRICS_URL DATADIR VALIDATOR FROM_BLOCK EPOCH [LABEL]

Read-only. One row has: the time, the head, the counters that must be read (seals, missed eligible turns,
timeouts, forensics proofs), the newest safety record (record.py, read from the datadir; take a sample before
and after every restart and pass LABEL such as `pre-kill9`, `post-kill9`, `pre-update`, `post-update`), and the
turn table from FROM_BLOCK to the head from chain data only (turns.py): the validator's seals and misses and the
timeouts of every other leader, which give the missed-turn rate of the other masternodes. It dials only the two
URLs you give it; point them at a local node. Apothem is embargoed until 2026-12-16 00:05 IST, and a real seat
needs the owner's approval for that run.
"""
import json, subprocess, sys, time, urllib.request
from pathlib import Path

work, rpc, metrics, datadir, me, lo, epoch = sys.argv[1:8]  # EPOCH: 900 on Apothem and mainnet, 30 on the Gate D devnet
label = sys.argv[8] if len(sys.argv) > 8 else ""
here = Path(__file__).resolve().parent
WANT = ("xone_built_blocks_total", "xone_missed_eligible_turns_total", "xone_timeouts_total",
        "xone_forensics_proofs_total")


def sh(*a):
    return subprocess.run([sys.executable, str(here / a[0]), *a[1:]], check=True, capture_output=True, text=True).stdout


counters = {k: None for k in WANT}  # None: the node did not export it (a gauge that never fired)
for line in urllib.request.urlopen(metrics, timeout=10).read().decode().splitlines():
    k, _, v = line.partition(" ")
    if k in counters:
        counters[k] = float(v)
q = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}).encode()
head = int(json.load(urllib.request.urlopen(urllib.request.Request(rpc, q, {"content-type": "application/json"}), timeout=10))["result"], 16)
row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "label": label, "head": head,
       "counters": counters, "safety": json.loads(sh("record.py", datadir)),
       "turns": json.loads(sh("turns.py", rpc, me, lo, str(head), epoch).splitlines()[-1])}
with open(Path(work) / "rung2.jsonl", "a") as f:
    f.write(json.dumps(row) + "\n")
print(json.dumps({k: row[k] for k in ("ts", "label", "head", "counters")}))
