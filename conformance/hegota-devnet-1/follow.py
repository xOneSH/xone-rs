#!/usr/bin/env python3
"""Follow one xOneRS node on a hegota devnet for a fixed time and write the receipt (the devnet-1 run).

Runs on the fleet server next to the node (the EL HTTP RPC and the CL REST API stay on 127.0.0.1). It only reads:
JSON-RPC and REST GETs, the EL log and the datadir's invalid-block evidence directory. It starts and stops nothing.

  follow.py --el http://127.0.0.1:8555 --cl http://127.0.0.1:5062 --public https://rpc.hegota-devnet-0.ethpandaops.io \
            --genesis-hash 0x5007...a758 --datadir /root/hegota-devnet-0/el --log /root/hegota-devnet-0/el/xone.log \
            --duration 3600 --interval 30 --receipt /root/hegota-devnet-0/receipt.md

Pass (the "done when" of the devnet-1 run): block 0 is the published genesis; the EL reached the public head (within --max-lag
blocks) and, from then on, every sample stayed within --max-lag of the public head, every sampled local block hash
equals the public node's hash at that height, no invalid-block evidence or bad-block log line appeared, the CL reported
itself synced, and the followed time is at least --duration. Anything else is FAIL, with the reason.
Standard library only.
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.request

BAD_LINE = re.compile(r"(invalid block|bad block|invalid payload)", re.I)


def rpc(url, method, params=None, timeout=10):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def rest(url, path, timeout=10):
    with urllib.request.urlopen(url.rstrip("/") + path, timeout=timeout) as r:
        return json.load(r)


def block(url, number):
    b = rpc(url, "eth_getBlockByNumber", [hex(number) if isinstance(number, int) else number, False])
    return (int(b["number"], 16), b["hash"]) if b else None


def invalid_count(datadir):
    d = os.path.join(datadir, "invalid") if datadir else None
    return len(os.listdir(d)) if d and os.path.isdir(d) else 0


def bad_log_lines(path, offset):
    """New bad-block lines since offset, and the new offset."""
    if not path or not os.path.exists(path):
        return [], offset
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read()
    lines = [l for l in data.decode("utf-8", "replace").splitlines() if BAD_LINE.search(l)]
    return lines, offset + len(data)


def sample(a, log_offset):
    s = {"t": time.time(), "errors": []}
    try:
        s["local"] = block(a.el, "latest")
        s["peers"] = int(rpc(a.el, "net_peerCount"), 16)
    except Exception as e:  # noqa: BLE001 - a failed probe is a sample with an error, not a crash
        s["errors"].append(f"el: {e}")
    try:
        s["public"] = int(rpc(a.public, "eth_blockNumber"), 16)
        if s.get("local"):
            pub = block(a.public, s["local"][0])
            s["public_hash"] = pub[1] if pub else None
    except Exception as e:  # noqa: BLE001
        s["errors"].append(f"public: {e}")
    if a.cl:
        try:
            d = rest(a.cl, "/eth/v1/node/syncing")["data"]
            s["cl_synced"] = not d.get("is_syncing", True) and not d.get("el_offline", False)
        except Exception as e:  # noqa: BLE001
            s["errors"].append(f"cl: {e}")
    s["invalid"] = invalid_count(a.datadir)
    s["bad_lines"], log_offset = bad_log_lines(a.log, log_offset)
    return s, log_offset


def verdict(a, genesis_ok, samples):
    """(pass, reasons, at_head_since) over the samples."""
    reasons = []
    if not genesis_ok:
        reasons.append("block 0 is not the published genesis")
    at_head = None
    for s in samples:
        lag = s["public"] - s["local"][0] if s.get("local") and "public" in s else None
        ok = lag is not None and lag <= a.max_lag and not s["errors"]
        if at_head is None:
            if ok:
                at_head = s["t"]
            continue
        if s["errors"]:
            reasons.append(f"probe error at +{s['t'] - at_head:.0f} s: {'; '.join(s['errors'])}")
        elif lag > a.max_lag:
            reasons.append(f"lag {lag} blocks at +{s['t'] - at_head:.0f} s (max {a.max_lag})")
        if s.get("local") and s.get("public_hash") and s["public_hash"] != s["local"][1]:
            reasons.append(f"block {s['local'][0]}: local {s['local'][1]} != public {s['public_hash']}")
        if a.cl and s.get("cl_synced") is False:
            reasons.append(f"CL not synced at +{s['t'] - at_head:.0f} s")
    if samples and samples[-1]["invalid"] > samples[0]["invalid"]:
        reasons.append(f"invalid-block evidence: {samples[0]['invalid']} -> {samples[-1]['invalid']} entries")
    bad = [l for s in samples for l in s["bad_lines"]]
    if bad:
        reasons.append(f"{len(bad)} bad-block log lines, first: {bad[0][:200]}")
    if at_head is None:
        reasons.append("never reached the public head")
    elif samples[-1]["t"] - at_head < a.duration:
        reasons.append(f"followed {samples[-1]['t'] - at_head:.0f} s at head, less than {a.duration} s")
    return not reasons, reasons, at_head


def receipt(a, version, genesis, ok, reasons, at_head, samples):
    ts = lambda t: time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))  # noqa: E731
    peers = [s["peers"] for s in samples if "peers" in s]
    lags = [s["public"] - s["local"][0] for s in samples if s.get("local") and "public" in s]
    last = next((s for s in reversed(samples) if s.get("local")), None)
    out = [
        f"<!-- MEASURED by follow.py: {ts(samples[0]['t'])} to {ts(samples[-1]['t'])}, {len(samples)} samples every {a.interval} s. -->",
        "",
        f"# {a.net} follow receipt: {'PASS' if ok else 'FAIL'}",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| client | {version} |",
        f"| genesis (block 0) | {genesis} (expected {a.genesis_hash}) |",
        f"| at public head since | {ts(at_head) if at_head else 'never'} |",
        f"| head reached | {last['local'][0] if last else 'none'} {last['local'][1] if last else ''} |",
        f"| peers min / max | {min(peers) if peers else 'n/a'} / {max(peers) if peers else 'n/a'} |",
        f"| lag to public head, max after reaching it | {max(lags) if lags else 'n/a'} blocks (limit {a.max_lag}) |",
        f"| invalid-block evidence entries | {samples[0]['invalid']} -> {samples[-1]['invalid']} |",
        f"| bad-block log lines | {sum(len(s['bad_lines']) for s in samples)} |",
        "",
    ]
    out += ["## Reasons", ""] + [f"- {r}" for r in reasons] + [""] if reasons else []
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--el", default="http://127.0.0.1:8555")
    p.add_argument("--cl", default="http://127.0.0.1:5062", help="CL REST API; empty to skip the CL check")
    p.add_argument("--public", required=True, help="the devnet's public EL RPC")
    p.add_argument("--genesis-hash", required=True)
    p.add_argument("--net", default="hegota-devnet-0")
    p.add_argument("--datadir", default="")
    p.add_argument("--log", default="")
    p.add_argument("--duration", type=float, default=3600, help="seconds to follow at head (default 1 hour)")
    p.add_argument("--interval", type=float, default=30)
    p.add_argument("--max-lag", type=int, default=2)
    p.add_argument("--sync-timeout", type=float, default=6 * 3600, help="give up when the head is not reached by then")
    p.add_argument("--receipt", required=True)
    a = p.parse_args(argv)
    try:
        version = rpc(a.el, "web3_clientVersion")
        genesis = block(a.el, 0)[1]
    except Exception as e:  # noqa: BLE001
        print(f"follow.py: EL not answering at {a.el}: {e}", file=sys.stderr)
        return 2
    genesis_ok = genesis.lower() == a.genesis_hash.lower()
    samples, offset, start, at_head = [], 0, time.time(), None
    if a.log and os.path.exists(a.log):
        offset = os.path.getsize(a.log)
    while True:
        s, offset = sample(a, offset)
        samples.append(s)
        lag = s["public"] - s["local"][0] if s.get("local") and "public" in s else None
        if at_head is None and lag is not None and lag <= a.max_lag and not s["errors"]:
            at_head = s["t"]
        print(f"{time.strftime('%H:%M:%S')} local={s.get('local', ('?',))[0]} public={s.get('public', '?')} "
              f"peers={s.get('peers', '?')} cl_synced={s.get('cl_synced', '?')} errors={len(s['errors'])}", flush=True)
        if at_head is not None and s["t"] - at_head >= a.duration:
            break
        if at_head is None and s["t"] - start > a.sync_timeout:
            break
        time.sleep(a.interval)
    ok, reasons, at_head = verdict(a, genesis_ok, samples)
    text = receipt(a, version, genesis, ok, reasons, at_head, samples)
    with open(a.receipt, "w") as f:
        f.write(text)
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
