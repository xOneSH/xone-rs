"""Compare two RPC endpoints on one pinned request set.

Run as: python3 -I bench/rpc/compare.py URL_A URL_B REQUESTS.jsonl --rate R[,R2,...] [--duration S]
        [--baseline PREVIOUS.json] [--threshold 0.20] [--slo-ms 1000] [--out FILE.json] [--md FILE.md]
Both nodes must be synced to the same height (same block window) and read-only; point it at localhost
RPC of each, never at a validator or producer. Three steps:
  1. Result check: every distinct request goes once to A and once to B. Results are compared as JSON with
     hex strings case-insensitive and nothing else normalised (as conformance/rpc-parity does). A request
     that failed on both nodes (JSON-RPC errors of any code, or transport failures) is not an answer
     and never counts as equal: it is reported as "both_failed", with examples, and is left out of
     "checked". A request that failed on one node only is "different". A mismatch is reported per
     method and the exit status is 1; --max-both-failed N (default 0 = report only) also gives 1 when
     more than N requests failed on both. The timing below is still printed, and it says nothing about
     a method that returned different results.
  2. Timing: for each rate, bench/replay/replay.py (open loop, latency from the scheduled time) sends
     rate x duration requests (the set repeated as needed) to A, then to B. Per method it reports n,
     errors, p50, p95, p99 and the A/B p95 ratio.
  3. Sustainable rate: the highest listed rate at which a method had no errors and p99 within --slo-ms,
     per endpoint (a list of rates, e.g. 50,100,200,400, finds it; one rate only tests that rate).
Regression rule: with --baseline (the --out of an earlier run), A's p95 of a method more than
--threshold (default 20 percent) above the baseline's A p95 at the same rate fails with status 3.
State-changing methods never reach a node (replay skips them). The result is JSON on stdout (or --out).
"""
import argparse, importlib.util, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("replay", os.path.join(HERE, "..", "replay", "replay.py"))
replay = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(replay)


def same(a, b):
    """The result compare of conformance/rpc-parity: exact, except that 0x strings ignore case."""
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, str) and isinstance(b, str) and a.startswith("0x") and b.startswith("0x"):
        return a.lower() == b.lower()
    return a == b and type(a) is type(b)


def answer(url, method, params, timeout):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = replay.urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        with replay.urllib.request.urlopen(req, timeout=timeout) as r:
            out = json.loads(r.read())
    except Exception as e:
        return ("transport", str(e)[:80])
    if "error" in out:
        return ("error", (out["error"] or {}).get("code"))
    return ("result", out.get("result"))


def parity(reqs, url_a, url_b, timeout=60.0):
    """Per method, over distinct requests: checked = equal + different (both sides answered, or one
    failed); both_failed (neither side answered) is counted apart. Keeps the first three examples."""
    seen, res = set(), {}
    for m, p in reqs:
        key = json.dumps([m, p], sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        a, b = answer(url_a, m, p, timeout), answer(url_b, m, p, timeout)
        e = res.setdefault(m, {"checked": 0, "equal": 0, "both_failed": 0, "different": 0,
                               "examples": [], "both_failed_examples": []})
        if a[0] != "result" and b[0] != "result":
            e["both_failed"] += 1
            if len(e["both_failed_examples"]) < 3:
                e["both_failed_examples"].append({"params": p, "a": a, "b": b})
            continue
        e["checked"] += 1
        if a[0] == "result" and b[0] == "result" and same(a[1], b[1]):
            e["equal"] += 1
        else:
            e["different"] += 1
            if len(e["examples"]) < 3:
                e["examples"].append({"params": p, "a": a[0], "b": b[0]})
    return res


def spread(reqs, n):
    return [reqs[i % len(reqs)] for i in range(n)]


def sustainable(runs, side, slo_ms):
    """Highest rate per method with no errors and p99 within the slo (None when no rate passed)."""
    out = {}
    for r in runs:
        for m, s in r[side]["methods"].items():
            ok = s["errors"] == 0 and s["p99"] <= slo_ms
            if ok:
                out[m] = max(out.get(m, 0), r["rate"])
            else:
                out.setdefault(m, None)
    return out


def regressions(runs, baseline, threshold):
    """Methods whose A p95 rose above the baseline's A p95 at the same rate by more than threshold."""
    old = {r["rate"]: r["a"]["methods"] for r in baseline.get("runs", [])}
    bad = []
    for r in runs:
        for m, s in r["a"]["methods"].items():
            was = old.get(r["rate"], {}).get(m)
            if was and was["p95"] > 0 and s["p95"] > was["p95"] * (1 + threshold):
                bad.append({"rate": r["rate"], "method": m, "p95_before": was["p95"], "p95_now": s["p95"]})
    return bad


def render(report):
    """A Markdown table for bench/report/: one row per method and rate."""
    lines = ["| method | checked | equal | both failed | different |", "|---|---:|---:|---:|---:|"]
    for m, e in sorted(report["parity"].items()):
        lines.append(f"| {m} | {e['checked']} | {e['equal']} | {e['both_failed']} | {e['different']} |")
    lines += ["", "| rate/s | method | A p50 | A p95 | A p99 | A err | B p50 | B p95 | B p99 | B err | A/B p95 |",
             "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in report["runs"]:
        for m in sorted(r["a"]["methods"]):
            a, b = r["a"]["methods"][m], r["b"]["methods"].get(m)
            if b is None:
                continue
            ratio = f"{a['p95'] / b['p95']:.2f}" if b["p95"] > 0 else "n/a"
            lines.append(
                f"| {r['rate']:g} | {m} | {a['p50']:.2f} | {a['p95']:.2f} | {a['p99']:.2f} | {a['errors']} "
                f"| {b['p50']:.2f} | {b['p95']:.2f} | {b['p99']:.2f} | {b['errors']} | {ratio} |")
    return "\n".join(lines) + "\n"


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("url_a"); p.add_argument("url_b"); p.add_argument("requests")
    p.add_argument("--rate", required=True)
    p.add_argument("--duration", type=float, default=30.0)
    p.add_argument("--baseline"); p.add_argument("--threshold", type=float, default=0.20)
    p.add_argument("--slo-ms", type=float, default=1000.0)
    p.add_argument("--max-both-failed", type=int, default=0)
    p.add_argument("--out"); p.add_argument("--md")
    a = p.parse_args(argv)
    rates = [float(x) for x in a.rate.split(",")]
    reqs, skipped = replay.load(a.requests)
    if not reqs:
        raise SystemExit("no requests")
    par = parity(reqs, a.url_a, a.url_b)
    runs = []
    for rate in rates:
        batch = spread(reqs, max(1, int(rate * a.duration)))
        runs.append({"rate": rate, "a": replay.replay(batch, a.url_a, rate), "b": replay.replay(batch, a.url_b, rate)})
    report = {
        "requests": len(reqs), "skipped_state_changing": skipped, "parity": par, "runs": runs,
        "sustainable_per_s": {"a": sustainable(runs, "a", a.slo_ms), "b": sustainable(runs, "b", a.slo_ms)},
    }
    if a.baseline:
        with open(a.baseline) as f:
            report["regressions"] = regressions(runs, json.load(f), a.threshold)
    text = json.dumps(report, allow_nan=False, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    else:
        print(text)
    if a.md:
        with open(a.md, "w") as f:
            f.write(render(report))
    if any(e["different"] for e in par.values()):
        return 1
    if a.max_both_failed and sum(e["both_failed"] for e in par.values()) > a.max_both_failed:
        return 1
    return 3 if report.get("regressions") else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
