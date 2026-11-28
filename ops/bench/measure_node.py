"""Before and after measurement of a running xone node (#259, #200). Called by measure-node.sh.

    measure-node.sh DATADIR RPC_URL MINUTES [--pid PID] [--log FILE] [--out DIR] [--samples N] [--with-host]

Records at the start and at the end of the window: RPC latency percentiles for a fixed read set
(failed calls are counted with their error reason and kept out of the percentiles, #1222),
I/O counters and memory of the process, and the size of the datadir; and over the window the block
import time from the node's `Slow block` lines (start the node with `--debug.logslowblock 0` so every
block is logged). Writes `measure-<unix time>.json` and `.md` in --out. It only reads: it sends read
RPC calls, opens /proc/<pid>/io and /proc/<pid>/status, and walks the datadir. Nothing is claimed here:
the numbers are those of the host it ran on. The host name and the datadir and RPC addresses are left
out of the files, so a posted file does not give them away; `--with-host` adds the host name.
"""
import argparse, json, math, os, platform, sys, time, urllib.request

# The fixed read set. Each entry is (name, method, params); "latest" blocks move with the head.
READS = [
    ("blockNumber", "eth_blockNumber", []),
    ("chainId", "eth_chainId", []),
    ("getBlockByNumber", "eth_getBlockByNumber", ["latest", False]),
    ("getBlockByNumberFull", "eth_getBlockByNumber", ["latest", True]),
    ("getBlockReceipts", "eth_getBlockReceipts", ["latest"]),
    ("getBalance", "eth_getBalance", ["0x0000000000000000000000000000000000000089", "latest"]),
    ("gasPrice", "eth_gasPrice", []),
]


def pct(sorted_vals, permille):
    return sorted_vals[max(0, -(-permille * len(sorted_vals) // 1000) - 1)]


def stats(vals):
    v = sorted(vals)
    if not v:
        return None
    return {"n": len(v), "p50": pct(v, 500), "p95": pct(v, 950), "p99": pct(v, 990), "max": v[-1], "mean": sum(v) / len(v)}


def rpc(url, method, params, timeout=30.0):
    """Return (latency_ms, error_reason). error_reason is None when the call succeeded."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
        ms = (time.perf_counter() - t0) * 1000.0
        err = data.get("error")
        if err is None and "result" in data:
            return ms, None
        if isinstance(err, dict):
            code = err.get("code", "?")
            message = err.get("message", err)
            return ms, f"{code}: {message}"
        return ms, "rpc error" if err is None else str(err)
    except Exception as e:
        ms = (time.perf_counter() - t0) * 1000.0
        return ms, f"{type(e).__name__}: {e}"


def latencies(url, samples):
    out = {}
    for name, method, params in READS:
        ms, reasons = [], {}
        for _ in range(samples):
            t, why = rpc(url, method, params)
            if why is None:
                ms.append(t)
            else:
                reasons[why] = reasons.get(why, 0) + 1
        s = stats(ms) or {"n": 0, "p50": None, "p95": None, "p99": None, "max": None, "mean": None}
        s["errors"] = sum(reasons.values())
        s["error_reasons"] = reasons
        out[name] = s
    return out


def read_kv(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                k, _, v = line.partition(":")
                out[k.strip()] = v.strip()
    except OSError:
        return None
    return out


def proc_sample(root, pid):
    if pid is None:
        return {"skipped": "no pid given"}
    io = read_kv(f"{root}/{pid}/io")
    st = read_kv(f"{root}/{pid}/status")
    if io is None or st is None:
        return {"skipped": f"cannot read {root}/{pid}"}

    def kb(key):
        v = st.get(key, "")
        return int(v.split()[0]) * 1024 if v and v.split()[0].isdigit() else None

    return {
        "io": {k: int(io[k]) for k in ("rchar", "wchar", "read_bytes", "write_bytes") if k in io and io[k].isdigit()},
        "rss_bytes": {"vm_rss": kb("VmRSS"), "rss_anon": kb("RssAnon"), "rss_file": kb("RssFile"), "vm_hwm": kb("VmHWM")},
    }


def tree_bytes(path):
    total = 0
    for d, _, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(d, f)).st_size
            except OSError:
                pass
    return total


def snapshot(args):
    return {
        "unix": time.time(),
        "rpc_ms": latencies(args.rpc, args.samples),
        "proc": proc_sample(args.proc_root, args.pid),
        "datadir_bytes": tree_bytes(args.datadir),
    }


def head_number(url):
    try:
        req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return int(json.loads(r.read())["result"], 16)
    except Exception:
        return None


def slow_blocks(log, offset):
    rows = []
    if not log:
        return {"skipped": "no --log given"}
    try:
        with open(log, "rb") as f:
            f.seek(offset)
            for line in f.read().decode("utf-8", "replace").splitlines():
                i = line.find("{")
                if i < 0:
                    continue
                try:
                    j = json.loads(line[i:])
                except ValueError:
                    continue
                if j.get("msg") == "Slow block":
                    rows.append(j)
    except OSError as e:
        return {"skipped": f"cannot read {log}: {e}"}
    t = lambda key: [r["timing"][key] for r in rows if key in r.get("timing", {})]
    return {
        "blocks_logged": len(rows),
        "tx_total": sum(r["block"].get("tx_count", 0) for r in rows),
        "gas_total": sum(r["block"].get("gas_used", 0) for r in rows),
        "total_ms": stats(t("total_ms")),
        "execution_ms": stats(t("execution_ms")),
        "commit_ms": stats(t("commit_ms")),
        "verify_ms": stats(t("verify_ms")),
    }


def delta(before, after, window_s):
    b, a = before["proc"], after["proc"]
    if "io" not in b or "io" not in a:
        return {"skipped": "no process counters"}
    d = {k: a["io"][k] - b["io"][k] for k in a["io"] if k in b["io"]}
    d["per_second"] = {k: (v / window_s if window_s > 0 else None) for k, v in d.items() if isinstance(v, int)}
    return d


def fmt(v):
    return "n/a" if v is None else (f"{v:,.2f}" if isinstance(v, float) else f"{v:,}")


def markdown(r):
    L = [f"# Node measurement {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(r['started_unix']))}", ""]
    name = f"{r['host']['node']} " if "node" in r["host"] else ""
    L += [f"- Host: {name}({r['host']['machine']}, {r['host']['cpus']} CPUs), kernel {r['host']['release']}",
          f"- Client: {r['client_version']}", f"- Window: {r['window_s']:.0f} s; head {fmt(r['head_before'])} to {fmt(r['head_after'])}",
          f"- Datadir: {fmt(r['before']['datadir_bytes'])} bytes before, {fmt(r['after']['datadir_bytes'])} after", ""]
    L += ["## RPC latency (ms)", "", "| call | phase | n | p50 | p95 | p99 | max | errors |", "|---|---|---|---|---|---|---|---|"]
    for name, _, _ in READS:
        for ph in ("before", "after"):
            s = r[ph]["rpc_ms"][name]
            L.append(f"| {name} | {ph} | {s['n']} | {fmt(s['p50'])} | {fmt(s['p95'])} | {fmt(s['p99'])} | {fmt(s['max'])} | {s['errors']} |")
    reasons = []
    for name, _, _ in READS:
        for ph in ("before", "after"):
            for why, n in (r[ph]["rpc_ms"][name].get("error_reasons") or {}).items():
                reasons.append(f"- {name} ({ph}): {n}× {why}")
    if reasons:
        L += ["", "Failed calls are omitted from the percentiles.", ""] + reasons
    L += ["", "## Process", ""]
    for ph in ("before", "after"):
        p = r[ph]["proc"]
        if "rss_bytes" in p:
            L.append(f"- {ph}: RSS {fmt(p['rss_bytes']['vm_rss'])} B (anon {fmt(p['rss_bytes']['rss_anon'])}, file {fmt(p['rss_bytes']['rss_file'])}), peak {fmt(p['rss_bytes']['vm_hwm'])} B")
        else:
            L.append(f"- {ph}: {p['skipped']}")
    d = r["io_delta"]
    L.append("- I/O over the window: " + ("; ".join(f"{k} {fmt(v)}" for k, v in d.items() if k != "per_second") if "skipped" not in d else d["skipped"]))
    L += ["", "## Block import (Slow block lines)", ""]
    s = r["import"]
    if "skipped" in s:
        L.append(s["skipped"])
    else:
        L.append(f"- Blocks logged: {s['blocks_logged']}, transactions {s['tx_total']}, gas {s['gas_total']}")
        for k in ("total_ms", "execution_ms", "commit_ms", "verify_ms"):
            v = s[k]
            L.append(f"- {k}: " + ("none" if v is None else f"n {v['n']}, p50 {fmt(v['p50'])}, p95 {fmt(v['p95'])}, p99 {fmt(v['p99'])}, max {fmt(v['max'])}"))
    L += ["", "Only the host that ran this is described; a number here is a measurement, not a target."]
    return "\n".join(L) + "\n"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("datadir")
    ap.add_argument("rpc")
    ap.add_argument("minutes", type=float)
    ap.add_argument("--pid", type=int, default=int(os.environ["XONE_PID"]) if os.environ.get("XONE_PID", "").isdigit() else None)
    ap.add_argument("--log", default=os.environ.get("XONE_LOG"))
    ap.add_argument("--out", default="measure-out")
    ap.add_argument("--samples", type=int, default=50)
    ap.add_argument("--with-host", action="store_true", help="also record the host name (left out by default)")
    ap.add_argument("--proc-root", default="/proc", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if not (math.isfinite(a.minutes) and a.minutes >= 0) or a.samples < 1:
        ap.error("minutes must be >= 0 and samples >= 1")
    if not os.path.isdir(a.datadir):
        ap.error(f"{a.datadir} is not a directory")
    os.makedirs(a.out, exist_ok=True)
    offset = os.path.getsize(a.log) if a.log and os.path.exists(a.log) else 0
    started = time.time()
    h0 = head_number(a.rpc)
    cv = "unknown"
    try:
        req = urllib.request.Request(a.rpc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "web3_clientVersion", "params": []}).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            cv = json.loads(r.read()).get("result", "unknown")
    except Exception:
        pass
    before = snapshot(a)
    time.sleep(a.minutes * 60.0)
    after = snapshot(a)
    window = after["unix"] - before["unix"]
    r = {
        "schema": "xone-measure-v1",
        "started_unix": started,
        "window_s": window,
        "pid": a.pid,
        "client_version": cv,
        "host": {**({"node": platform.node()} if a.with_host else {}), "machine": platform.machine(), "release": platform.release(), "cpus": os.cpu_count()},
        "head_before": h0,
        "head_after": head_number(a.rpc),
        "before": before,
        "after": after,
        "io_delta": delta(before, after, window),
        "import": slow_blocks(a.log, offset),
    }
    base = os.path.join(a.out, f"measure-{int(started)}")
    with open(base + ".json", "w") as f:
        json.dump(r, f, indent=2, allow_nan=False)
        f.write("\n")
    with open(base + ".md", "w") as f:
        f.write(markdown(r))
    print(base + ".json")
    print(base + ".md")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
