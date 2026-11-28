#!/usr/bin/env python3
"""Read-only validator readiness report (#626). It reads; it never signs, mines, sends a transaction or opens a key.

  xone-validator-readiness.py [--rpc http://127.0.0.1:8545] [--datadir DIR] [--address 0x...]

Reports chain identity, sync, whether a keystore file and a password FILE exist (their contents are not read), and
whether --address is in the candidate list when the node serves it. Missing data is printed as "unavailable".
The verdict is always "follower" unless every check passes, and even then it says only "candidate": enabling the
signer is a separate owner decision, and mainnet (chain id 50) stays unsupported in this build.
"""
import json, os, sys, urllib.request

SUPPORTED = {51: "Apothem (testnet)", 2040: "net2040 (private test chain)"}


def verdict(chain_id, syncing, key_present, pw_present, in_list):
    n = []
    if chain_id is None:
        n.append("chain identity unavailable")
    elif chain_id == 50:
        n.append("mainnet (50) is unsupported for signing in this build")
    elif chain_id not in SUPPORTED:
        n.append(f"chain {chain_id} is not a qualified network")
    if syncing is None:
        n.append("sync state unavailable")
    elif syncing:
        n.append("node is still syncing")
    if not key_present:
        n.append("no keystore file found")
    if not pw_present:
        n.append("no password file found")
    if in_list is None:
        n.append("candidate list unavailable")
    elif not in_list:
        n.append("address is not in the candidate list")
    if n:
        return "follower", n
    return "candidate", ["all checks pass; this report cannot enable signing. Signing starts only by an owner decision"]


def rpc(url, method, params=()):
    rq = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(),
                                {"content-type": "application/json"})
    try:
        r = json.load(urllib.request.urlopen(rq, timeout=5))
        return None if "error" in r else r["result"]
    except Exception:
        return None


def main(argv):
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--")}
    url, dd, addr = o.get("rpc", "http://127.0.0.1:8545"), o.get("datadir"), (o.get("address") or "").lower()
    cid = rpc(url, "eth_chainId")
    cid = int(cid, 16) if cid else None
    sy = rpc(url, "eth_syncing")
    syncing = None if sy is None and cid is None else sy not in (False, None)
    head = rpc(url, "eth_blockNumber")
    ks = bool(dd) and os.path.isdir(os.path.join(dd, "keystore")) and bool(os.listdir(os.path.join(dd, "keystore")))
    pw = bool(dd) and os.path.isfile(os.path.join(dd, "miner.password"))
    cands = rpc(url, "XDPoS_getCandidates", ["latest"])
    in_list = None
    if cands is not None and addr:
        names = cands.keys() if isinstance(cands, dict) else cands
        in_list = addr in {str(x).lower() for x in names}
    print(f"chain id : {cid if cid is not None else 'unavailable'} {SUPPORTED.get(cid, '')}")
    print(f"head     : {int(head, 16) if head else 'unavailable'}")
    print(f"syncing  : {'unavailable' if syncing is None else syncing}")
    print(f"keystore : {'present' if ks else 'absent or datadir not given'}; password file: {'present' if pw else 'absent'}")
    print(f"candidate: {'unavailable' if in_list is None else in_list}")
    v, notes = verdict(cid, syncing, ks, pw, in_list)
    print("verdict  :", v)
    for x in notes:
        print(" -", x)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
