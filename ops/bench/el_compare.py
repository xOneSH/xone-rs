#!/usr/bin/env python3
"""Execution-client comparison harness (#1498). Read-only: JSON-RPC reads, /proc and du.

  el_compare.py sample --name NAME --rpc URL --datadir DIR [--pid PID] [--metrics URL]
                       [--minutes M] [--interval S] --out FILE.json
  el_compare.py report FILE.json [FILE.json ...] [--mainnet-gas GAS] [--md OUT.md]

`sample` watches one running execution client (xone, reth or nethermind; any client that serves
eth_blockNumber and eth_getBlockByNumber) for a window while it syncs or follows. It records the
head and the gas of every block it imported in the window, RSS of the pid, the datadir size before
and after, and, when --metrics points at an xone /metrics endpoint, the engine_newPayload latency
quantiles of the window (engine_newPayload* rows of xone_rpc_request_duration_seconds, the end
minus the start snapshot). `report` puts several samples (one per client, same
host, same network, same block window) side by side and projects the time to sync mainnet from the
measured gas per second: projected = mainnet gas to execute / measured gas per second.

Only the hardware run is left: run `sample` for each client on the same host (docs/ops/el-compare.md).
"""
import argparse, json, os, subprocess, sys, time, urllib.request

# Cumulative gas used by Ethereum mainnet blocks 0..~23.8M (late 2026), rounded. Pass --mainnet-gas
# with a fresh figure (sum of gasUsed) for a precise projection; the default is an estimate.
MAINNET_GAS_DEFAULT = 2.6e15


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def head(url):
    return int(rpc(url, "eth_blockNumber", []), 16)


def block_gas(url, n):
    b = rpc(url, "eth_getBlockByNumber", [hex(n), False])
    return int(b["gasUsed"], 16), int(b["timestamp"], 16)


def rss_kib(pid):
    if not pid:
        return None
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


def du_bytes(path):
    try:
        out = subprocess.run(["du", "-sb", path], capture_output=True, text=True, check=True).stdout
        return int(out.split()[0])
    except (OSError, subprocess.CalledProcessError, ValueError, IndexError):
        return None


def quantile_from_histogram(buckets, q):
    """Prometheus-style quantile from cumulative (upper_bound, count) buckets; None when empty."""
    buckets = sorted(buckets)
    if not buckets or buckets[-1][1] == 0:
        return None
    total = buckets[-1][1]
    rank = q * total
    prev_ub, prev_c = 0.0, 0
    for ub, c in buckets:
        if c >= rank:
            if ub == float("inf"):
                return prev_ub
            span = c - prev_c
            return prev_ub + (ub - prev_ub) * ((rank - prev_c) / span if span else 0)
        prev_ub, prev_c = ub, c
    return prev_ub


def parse_histogram(text, name, method_prefix=None):
    """Cumulative (upper_bound, count) buckets of `name`, summed over the label sets whose `method`
    starts with `method_prefix` (all rows when None)."""
    acc = {}
    for line in text.splitlines():
        if not line.startswith(name + "_bucket{"):
            continue
        labels = line[len(name) + 8:].split("}", 1)[0]
        if method_prefix is not None and f'method="{method_prefix}' not in labels:
            continue
        le = labels.split('le="', 1)[1].split('"', 1)[0]
        ub = float("inf") if le == "+Inf" else float(le)
        acc[ub] = acc.get(ub, 0.0) + float(line.rsplit(" ", 1)[1])
    return sorted(acc.items())


def histogram_delta(after, before):
    b = dict(before)
    return [(ub, c - b.get(ub, 0.0)) for ub, c in after]


NEW_PAYLOAD = ("xone_rpc_request_duration_seconds", "engine_newPayload")


def scrape(url):
    if not url:
        return None
    with urllib.request.urlopen(url, timeout=10) as r:
        return parse_histogram(r.read().decode(), *NEW_PAYLOAD)


def summarize(name, blocks, wall_s, rss, du0, du1, latency=None):
    """blocks: [(number, gas_used)] imported in the window."""
    gas = sum(g for _, g in blocks)
    return {
        "name": name,
        "blocks": len(blocks),
        "first": blocks[0][0] if blocks else None,
        "last": blocks[-1][0] if blocks else None,
        "gas": gas,
        "wall_s": wall_s,
        "mgas_per_s": gas / wall_s / 1e6 if wall_s > 0 else 0.0,
        "blocks_per_s": len(blocks) / wall_s if wall_s > 0 else 0.0,
        "rss_kib_max": max([r for r in rss if r is not None], default=None),
        "datadir_bytes_before": du0,
        "datadir_bytes_after": du1,
        "new_payload_s": latency,
    }


def projection_days(mainnet_gas, mgas_per_s):
    return None if mgas_per_s <= 0 else mainnet_gas / (mgas_per_s * 1e6) / 86400


def sample(a):
    du0 = du_bytes(a.datadir)
    h0 = scrape(a.metrics)
    start = head(a.rpc)
    t0 = time.monotonic()
    rss = [rss_kib(a.pid)]
    while time.monotonic() - t0 < a.minutes * 60:
        time.sleep(a.interval)
        rss.append(rss_kib(a.pid))
    end = head(a.rpc)
    wall = time.monotonic() - t0
    blocks = [(n, block_gas(a.rpc, n)[0]) for n in range(start + 1, end + 1)]
    latency = None
    h1 = scrape(a.metrics)
    if h1:
        h = histogram_delta(h1, h0 or [])
        latency = {q: quantile_from_histogram(h, float(q)) for q in ("0.5", "0.99")}
    s = summarize(a.name, blocks, wall, rss, du0, du_bytes(a.datadir), latency)
    with open(a.out, "w") as f:
        json.dump(s, f, indent=1)
    print(json.dumps(s, indent=1))


def fmt(v, spec):
    return "-" if v is None else format(v, spec)


def report_md(samples, mainnet_gas):
    rows = ["| client | blocks | Mgas/s | blocks/s | newPayload p50 / p99 (s) | RSS max (GiB) | datadir growth (GiB) | projected mainnet sync (days) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for s in samples:
        lat = s.get("new_payload_s") or {}
        grow = None
        if s.get("datadir_bytes_before") is not None and s.get("datadir_bytes_after") is not None:
            grow = (s["datadir_bytes_after"] - s["datadir_bytes_before"]) / 2**30
        rss = s["rss_kib_max"] / 2**20 if s.get("rss_kib_max") else None
        rows.append(f"| {s['name']} | {s['blocks']} ({fmt(s['first'], 'd')}..{fmt(s['last'], 'd')}) | "
                    f"{s['mgas_per_s']:.1f} | {s['blocks_per_s']:.2f} | {fmt(lat.get('0.5'), '.3f')} / {fmt(lat.get('0.99'), '.3f')} | "
                    f"{fmt(rss, '.1f')} | {fmt(grow, '.2f')} | {fmt(projection_days(mainnet_gas, s['mgas_per_s']), '.1f')} |")
    rows.append("")
    rows.append(f"Projection: {mainnet_gas:.3g} gas of mainnet history / measured gas per second (execution only; "
                "download, state root and disk limits on a different host change it).")
    return "\n".join(rows) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--name", required=True)
    s.add_argument("--rpc", required=True)
    s.add_argument("--datadir", required=True)
    s.add_argument("--pid", type=int, default=int(os.environ.get("EL_PID", "0")) or None)
    s.add_argument("--metrics")
    s.add_argument("--minutes", type=float, default=30)
    s.add_argument("--interval", type=float, default=10)
    s.add_argument("--out", required=True)
    r = sub.add_parser("report")
    r.add_argument("files", nargs="+")
    r.add_argument("--mainnet-gas", type=float, default=MAINNET_GAS_DEFAULT)
    r.add_argument("--md")
    a = p.parse_args(argv)
    if a.cmd == "sample":
        sample(a)
    else:
        md = report_md([json.load(open(f)) for f in a.files], a.mainnet_gas)
        if a.md:
            open(a.md, "w").write(md)
        sys.stdout.write(md)


if __name__ == "__main__":
    main()
