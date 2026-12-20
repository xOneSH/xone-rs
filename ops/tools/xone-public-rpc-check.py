#!/usr/bin/env python3
"""Check the public RPC link of every xOne chain: https://rpc.xone.sh/<chainId>.

  xone-public-rpc-check.py [--base https://rpc.xone.sh] [--chains 50,51,5051-5060] [--expect-unserved 5061]
                           [--max-age 30] [--timeout 10] [--json]

For each chain id it sends four read-only JSON-RPC calls to <base>/<id>: eth_chainId, eth_blockNumber,
eth_getBlockByNumber("latest") and web3_clientVersion. A chain passes when the answer's chain id equals the path, the
latest block is at most --max-age seconds old and the client version names xOne. A chain listed in --expect-unserved
passes when it does NOT answer with that chain id (not served yet). Exit 0 when every chain passes, 1 otherwise, 2 on a
usage error. Standard library only; nothing is written.
"""
import argparse
import json
import sys
import time
import urllib.request

DEFAULT_CHAINS = "50,51,5051-5060"


def chain_list(spec):
    out = []
    for part in filter(None, (p.strip() for p in spec.split(","))):
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if b < a:
                raise ValueError(f"bad range {part}")
            out += range(a, b + 1)
        else:
            out.append(int(part))
    return out


def call(url, method, params, timeout):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json",
                                                          "user-agent": "xone-public-rpc-check/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error'].get('message', out['error'])}")
    return out["result"]


def check(base, chain, max_age, timeout, now=time.time):
    url = f"{base.rstrip('/')}/{chain}"
    row = {"chain": chain, "url": url}
    try:
        row["chain_id"] = int(call(url, "eth_chainId", [], timeout), 16)
        row["head"] = int(call(url, "eth_blockNumber", [], timeout), 16)
        latest = call(url, "eth_getBlockByNumber", ["latest", False], timeout)
        row["age_s"] = round(now() - int(latest["timestamp"], 16), 1)
        row["client"] = call(url, "web3_clientVersion", [], timeout)
    except Exception as e:  # noqa: BLE001 - one failing chain is a row with an error, not a crash
        row["error"] = str(e)[:200]
    problems = []
    if "error" in row:
        problems.append(row["error"])
    else:
        if row["chain_id"] != chain:
            problems.append(f"eth_chainId {row['chain_id']} != {chain}")
        if row["age_s"] > max_age:
            problems.append(f"latest block {row['age_s']} s old (max {max_age})")
        if "xone" not in str(row["client"]).lower():
            problems.append(f"client {row['client']!r} is not xOne")
    row["problems"] = problems
    return row


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--base", default="https://rpc.xone.sh")
    p.add_argument("--chains", default=DEFAULT_CHAINS)
    p.add_argument("--expect-unserved", default="5061")
    p.add_argument("--max-age", type=float, default=30)
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        served, unserved = chain_list(a.chains), chain_list(a.expect_unserved)
    except ValueError as e:
        print(f"xone-public-rpc-check: {e}", file=sys.stderr)
        return 2
    rows = []
    for c in served:
        r = check(a.base, c, a.max_age, a.timeout)
        r["expect"] = "served"
        r["pass"] = not r["problems"]
        rows.append(r)
    for c in unserved:
        r = check(a.base, c, a.max_age, a.timeout)
        r["expect"] = "unserved"
        r["pass"] = r.get("chain_id") != c
        rows.append(r)
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        print(f"{'chain':>6} {'expect':8} {'result':6} {'head':>10} {'age_s':>7}  client / problems")
        for r in rows:
            note = "; ".join(r["problems"]) if r["expect"] == "served" and r["problems"] else r.get("client", r.get("error", ""))
            print(f"{r['chain']:>6} {r['expect']:8} {'PASS' if r['pass'] else 'FAIL':6} {r.get('head', '-'):>10} "
                  f"{r.get('age_s', '-'):>7}  {str(note)[:100]}")
    return 0 if all(r["pass"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
