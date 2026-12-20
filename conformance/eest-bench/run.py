#!/usr/bin/env python3
"""Run the EEST benchmark fixtures with `xone evm blocktest --state.eth`.

Usage: run.py <xone> [--dir D] [--jobs N] [--out results.json] [--update]
              [--compare old.json] [--slowdown PCT] [--backend revm|evm2]

Each fixture file runs on its own; the time is the wall time of that run (decode, genesis and
the blocks), and the gas is the sum of gasUsed of the file's blocks, so Mgas/s is a lower bound
on the block execution speed. Fails on a failed case, on fewer passes than baseline.json for a
gas value, or (with --compare) on a file whose Mgas/s fell more than --slowdown percent (files
under 0.5 s are not compared: too noisy).
"""
import argparse, json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.abspath(__file__))


def gas_of(path):
    with open(path) as f:
        doc = json.load(f)
    total = 0
    for t in doc.values():
        if isinstance(t, dict):
            for b in t.get("blocks", []):
                h = b.get("blockHeader")
                if h and "gasUsed" in h:
                    total += int(h["gasUsed"], 16)
    return total


def one(xone, path, backend="revm"):
    gas = gas_of(path)
    t0 = time.monotonic()
    p = subprocess.run([xone, "evm", "blocktest", "--state.eth", "--exec.backend", backend, path],
                       capture_output=True, text=True)
    secs = time.monotonic() - t0
    try:
        rows = json.loads(p.stdout.strip().splitlines()[0]) if p.stdout.strip() else []
    except (json.JSONDecodeError, IndexError):
        rows = []
    failed = [r["name"] for r in rows if not r.get("pass")]
    err = p.stderr.strip()[-400:]
    return {"cases": len(rows), "passed": len(rows) - len(failed), "failed": failed,
            "gas": gas, "secs": round(secs, 3), "mgas": round(gas / 1e6 / max(secs, 1e-9), 1),
            "error": err if not rows or failed else ""}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("xone")
    ap.add_argument("--dir", default=os.path.join(ROOT, "fixtures", "blockchain_tests"))
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--out", default="")
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--compare", default="")
    ap.add_argument("--slowdown", type=float, default=25.0)
    ap.add_argument("--backend", default="revm", choices=["revm", "evm2"],
                    help="engine of the block executor's transactions (evm2 needs --features evm2-backend)")
    a = ap.parse_args()
    files = sorted(os.path.join(d, f) for d, _, fs in os.walk(a.dir) for f in fs if f.endswith(".json"))
    if not files:
        sys.exit(f"no fixture under {a.dir}; run conformance/eest-bench/fetch.sh")
    # --jobs 1 by default: parallel runs share cores and skew the times
    with ThreadPoolExecutor(max(1, a.jobs)) as ex:
        res = dict(zip(files, ex.map(lambda p: one(a.xone, p, a.backend), files)))
    results = {os.path.relpath(p, a.dir): r for p, r in res.items()}
    groups = {}
    for rel, r in results.items():
        g = groups.setdefault(rel.split(os.sep)[0], {"run": 0, "passed": 0, "gas": 0, "secs": 0.0})
        g["run"] += r["cases"]; g["passed"] += r["passed"]; g["gas"] += r["gas"]; g["secs"] += r["secs"]
    print("| gas value | run | passed | Mgas/s (all files) |\n|---|---:|---:|---:|")
    for g, v in sorted(groups.items()):
        print(f"| {g} | {v['run']} | {v['passed']} | {v['gas'] / 1e6 / max(v['secs'], 1e-9):.0f} |")
    slow = sorted((r["mgas"], rel) for rel, r in results.items() if r["cases"])[:10]
    print("\nslowest files (Mgas/s):")
    for m, rel in slow:
        print(f"  {m:>8.1f}  {rel}")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(results, f, indent=1, sort_keys=True)
    bad = []
    for rel, r in results.items():
        for n in r["failed"]:
            bad.append(f"failed: {rel}: {n}")
        if not r["cases"]:
            bad.append(f"no case ran: {rel}: {r['error']}")
    base_path = os.path.join(ROOT, "baseline.json")
    base = json.load(open(base_path)) if os.path.exists(base_path) else {}
    if a.update:
        base = {g: {"run": v["run"], "passed": v["passed"]} for g, v in sorted(groups.items())}
        with open(base_path, "w") as f:
            json.dump(base, f, indent=2); f.write("\n")
    for g, v in base.items():
        if g in groups and groups[g]["passed"] < v["passed"]:
            bad.append(f"{g}: {groups[g]['passed']} passed, baseline {v['passed']}")
    if a.compare:
        old = json.load(open(a.compare))
        for rel, r in results.items():
            o = old.get(rel)
            if o and o["secs"] >= 0.5 and r["mgas"] < o["mgas"] * (1 - a.slowdown / 100):
                bad.append(f"slower: {rel}: {r['mgas']} Mgas/s, was {o['mgas']}")
    for b in bad:
        print(b, file=sys.stderr)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
