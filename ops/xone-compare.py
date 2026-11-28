#!/usr/bin/env python3
"""Read-only comparison of an old follower and an xone node before a cutover (issue #711).
  xone-compare.py --old URL --new URL [--samples 8] [--max-lag 50]
Checks, with eth_chainId, eth_getBlockByNumber and eth_blockNumber only (no key, no write):
 1. both nodes report the same chain id and the same genesis hash;
 2. at `samples` heights up to the lower head, both nodes report the same block hash;
 3. the new node is at most --max-lag blocks behind the old one.
Exit 0 only when all pass: that is the condition to move your application to the new endpoint.
Rollback is the reverse change of the application endpoint; this script changes nothing on either node."""
import argparse, json, sys, urllib.request

def call(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        j = json.load(r)
    if "error" in j:
        raise RuntimeError(f"{method}: {j['error'].get('message')}")
    return j["result"]

def block_hash(url, n):
    b = call(url, "eth_getBlockByNumber", [hex(n), False])
    return b["hash"] if b else None

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--old", required=True)
    a.add_argument("--new", required=True)
    a.add_argument("--samples", type=int, default=8)
    a.add_argument("--max-lag", type=int, default=50)
    o = a.parse_args()
    bad = []
    try:
        ci = [call(u, "eth_chainId", []) for u in (o.old, o.new)]
        hs = [int(call(u, "eth_blockNumber", []), 16) for u in (o.old, o.new)]
        if ci[0] != ci[1]:
            bad.append(f"chain id differs: old {ci[0]}, new {ci[1]}")
        g = [block_hash(u, 0) for u in (o.old, o.new)]
        if g[0] != g[1]:
            bad.append(f"genesis hash differs: old {g[0]}, new {g[1]}")
        top = min(hs)
        if top > 0 and not bad:
            step = max(top // o.samples, 1)
            for n in sorted({top, *range(step, top, step)}):
                h = [block_hash(u, n) for u in (o.old, o.new)]
                if h[0] != h[1]:
                    bad.append(f"block {n} differs: old {h[0]}, new {h[1]}")
                    break
        if hs[0] - hs[1] > o.max_lag:
            bad.append(f"new node is {hs[0] - hs[1]} blocks behind (limit {o.max_lag})")
    except Exception as e:
        bad.append(f"query failed: {e}")
    for b in bad:
        print("FAIL", b)
    if not bad:
        print(f"ok same chain {ci[0]}, same hashes at {o.samples} heights up to {top}, lag {hs[0] - hs[1]}")
    return 1 if bad else 0

sys.exit(main())
