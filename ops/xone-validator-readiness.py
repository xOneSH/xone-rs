#!/usr/bin/env python3
"""xone-validator-readiness.py (#626): a read-only report of what stands between this node and
validating on an XDC network. It never unlocks a key, submits a transaction or starts mining.

    ops/xone-validator-readiness.py --network apothem --rpc http://127.0.0.1:8545 \\
        --datadir /data/xone/NAME [--etherbase 0xADDR] [--password FILE] [--xone PATH] [--json]

Checks, each `ok`, `fail` or `unavailable` (data the node did not give; never assumed good):
  chain     genesis hash over RPC equals `xone genesis-hash --network NETWORK`
  sync      eth_syncing is false and the head is less than 60 s old
  key       `xone account roles` (prints no secret): a validator address is configured, its
            keystore file and password file exist
  member    the address is in XDPoS_getMasternodesByNumber("latest")
  signing   eth_mining (reported only; this tool does not change it)
Verdict: FOLLOWER (no --etherbase), NOT READY (a check is not ok), NOT QUALIFIED (mainnet:
validating on chain 50 is not qualified for xone, whatever the checks say) or READY TO REQUEST
(the checks pass; enabling signing stays a separate, explicit operator action on an eligible
network, docs/ops/keys.md). Exit 0 only for READY TO REQUEST; 1 otherwise; 2 bad usage.
"""
import argparse
import json
import re
import subprocess
import sys
import time
import urllib.request

NETWORKS = {"mainnet": "mainnet", "xdcmainnet": "mainnet", "apothem": "apothem", "devnet": "devnet", "net2040": "net2040"}


def rpc(url, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(out["error"].get("message", "error"))
    return out["result"]


def check(a):
    res = {}

    def put(name, state, detail):
        res[name] = {"state": state, "detail": detail}

    try:
        want = subprocess.run([a.xone, "genesis-hash", "--network", NETWORKS[a.network]], capture_output=True, text=True, timeout=30)
        want = want.stdout.strip() if want.returncode == 0 else None
    except OSError as e:
        want = None
        put("chain", "unavailable", f"cannot run {a.xone}: {e}")
    try:
        g = rpc(a.rpc, "eth_getBlockByNumber", ["0x0", False])["hash"]
        if want is None:
            res.setdefault("chain", {"state": "unavailable", "detail": f"no expected genesis for {a.network}"})
        elif g.lower() == want.lower():
            put("chain", "ok", f"{a.network} genesis {g}")
        else:
            put("chain", "fail", f"node genesis {g} is not {a.network} ({want})")
        sync = rpc(a.rpc, "eth_syncing")
        head = rpc(a.rpc, "eth_getBlockByNumber", ["latest", False])
        age = int(time.time()) - int(head["timestamp"], 16)
        if sync is not False and int(sync["currentBlock"], 16) < int(sync["highestBlock"], 16):
            put("sync", "fail", f"syncing {int(sync['currentBlock'], 16)}/{int(sync['highestBlock'], 16)}")
        elif age > 60:
            put("sync", "fail", f"head {int(head['number'], 16)} is {age} s old")
        else:
            put("sync", "ok", f"head {int(head['number'], 16)}, {age} s old")
        try:
            put("signing", "ok", f"eth_mining={rpc(a.rpc, 'eth_mining')} (reported only)")
        except Exception as e:  # noqa: BLE001
            put("signing", "unavailable", str(e))
    except Exception as e:  # noqa: BLE001
        for n in ("chain", "sync", "signing"):
            res.setdefault(n, {"state": "unavailable", "detail": f"RPC {a.rpc}: {e}"})

    if not a.etherbase:
        put("key", "fail", "no validator address configured (--etherbase): this node is a follower")
    else:
        cmd = [a.xone, "account", "roles", "--etherbase", a.etherbase]
        cmd += ["--datadir", a.datadir] if a.datadir else []
        cmd += ["--password", a.password] if a.password else []
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            text = (r.stdout + r.stderr).strip()
            lines = [l for l in text.splitlines() if not l.startswith("p2p node identity")]
            bad = r.returncode != 0 or re.search(r"not found|missing|no keystore|not configured|refus", text, re.I)
            put("key", "fail" if bad else "ok", " | ".join(lines))
        except OSError as e:
            put("key", "unavailable", f"cannot run {a.xone}: {e}")
    if a.etherbase:
        try:
            mn = rpc(a.rpc, "XDPoS_getMasternodesByNumber", ["latest"])
            nodes = [x.lower() for x in (mn.get("Masternodes") or mn.get("masternodes") or [])] if isinstance(mn, dict) else []
            if a.etherbase.lower() in nodes:
                put("member", "ok", f"in the masternode set of block {mn.get('Number', 'latest')}")
            else:
                put("member", "fail", f"not in the masternode set ({len(nodes)} members): apply as a candidate first")
        except Exception as e:  # noqa: BLE001
            put("member", "unavailable", f"masternode set not readable: {e}")
    else:
        put("member", "unavailable", "no address to look up")

    if not a.etherbase:
        verdict = "FOLLOWER"
    elif NETWORKS[a.network] == "mainnet":
        verdict = "NOT QUALIFIED"
    elif all(res[n]["state"] == "ok" for n in ("chain", "sync", "key", "member")):
        verdict = "READY TO REQUEST"
    else:
        verdict = "NOT READY"
    return {"version": 1, "network": a.network, "verdict": verdict, "checks": res,
            "note": "read-only: no key unlocked, no transaction sent, mining not changed"}


def main():
    p = argparse.ArgumentParser(description="read-only validator readiness report")
    p.add_argument("--network", required=True, choices=sorted(NETWORKS))
    p.add_argument("--rpc", default="http://127.0.0.1:8545")
    p.add_argument("--datadir")
    p.add_argument("--etherbase")
    p.add_argument("--password")
    p.add_argument("--xone", default="xone")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.etherbase and not re.fullmatch(r"0x[0-9a-fA-F]{40}", a.etherbase):
        p.error("--etherbase must be a 0x address")
    r = check(a)
    if a.json:
        print(json.dumps(r, indent=1))
    else:
        for n, c in r["checks"].items():
            print(f"{n:<8} {c['state']:<12} {c['detail']}")
        print(f"verdict: {r['verdict']}  ({r['note']})")
    sys.exit(0 if r["verdict"] == "READY TO REQUEST" else 1)


if __name__ == "__main__":
    main()
