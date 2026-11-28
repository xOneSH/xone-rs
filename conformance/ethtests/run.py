#!/usr/bin/env python3
"""ethereum/tests gate (#2668): BlockchainTests and LegacyTests (Constantinople, Cancun) under --state.eth.

Usage: run.py <xone-binary> [--update] [--jobs N]   (fixtures from fetch.sh)

Suites: BlockchainTests/{ValidBlocks,InvalidBlocks}, LegacyTests/{Constantinople,Cancun}/BlockchainTests/*
(`xone evm blocktest`, one process per file) and LegacyTests/Constantinople/GeneralStateTests
(`xone evm statetest`, one process per directory). The rules are those of conformance/eest/ci.py:
the run fails when a suite runs no case, passes fewer cases than baseline.json, fails a case no
`allow` entry covers (an entry's `match` is a substring of `<file>::<case>`), keeps an entry no
failure uses, or has more entries than `allow_max`. Skipped cases (an unsupported network, a
proof-of-work seal) are listed with their reason and never count as a pass.
"""
import json, os, re, subprocess, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
BASE = os.path.join(HERE, "baseline.json")
TIMEOUT = 600
BLOCK = ["BlockchainTests/ValidBlocks", "BlockchainTests/InvalidBlocks"] + [
    f"LegacyTests/{f}/BlockchainTests/{s}"
    for f, subs in (("Constantinople", ("GeneralStateTests", "InvalidBlocks", "ValidBlocks")),
                    ("Cancun", ("GeneralStateTests", "InvalidBlocks", "TransitionTests", "ValidBlocks")))
    for s in subs
]
STATE = ["LegacyTests/Constantinople/GeneralStateTests"]


def shards(suite):
    d = os.path.join(FIX, suite)
    if not os.path.isdir(d):
        return []
    if suite in STATE:
        return sorted(os.path.join(d, x) for x in os.listdir(d) if os.path.isdir(os.path.join(d, x)))
    return sorted(os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs if f.endswith(".json"))


def run(xone, suite, path):
    cmd = "statetest" if suite in STATE else "blocktest"
    rel = os.path.relpath(path, FIX)
    try:
        p = subprocess.run([xone, "evm", cmd, "--state.eth", path], capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return (0, 0), [f"{rel}::TIMEOUT"], Counter(), ""
    m = re.search(r"(\d+) case\(s\) run, (\d+) passed, (\d+) failed", p.stderr)
    if not m:
        return None, [], Counter(), p.stderr[-300:]
    skips = Counter()
    for n, why in re.findall(rf"^{cmd}: skipped (\d+) x (.*)$", p.stderr, re.M):
        skips[why] += int(n)
    rows = json.loads(p.stdout.strip() or "[]")
    return (int(m[1]), int(m[2])), [f"{rel}::{r['name']}" for r in rows if not r["pass"]], skips, ""


def main():
    xone, update = sys.argv[1], "--update" in sys.argv
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else os.cpu_count() or 1
    base = json.load(open(BASE)) if os.path.exists(BASE) else {"counts": {}, "allow": [], "allow_max": 0}
    allow = base["allow"]
    work = [(s, p) for s in BLOCK + STATE for p in shards(s)]
    with ThreadPoolExecutor(jobs) as ex:
        done = list(ex.map(lambda w: run(xone, *w), work))
    bad, used, skipped = [], set(), Counter()
    table = ["| suite | run | passed | failed | baseline |", "|---|---:|---:|---:|---:|"]
    for suite in BLOCK + STATE:
        part = [r for w, r in zip(work, done) if w[0] == suite]
        if not part:
            bad.append(f"{suite}: no fixtures (run fetch.sh)")
            continue
        if any(r[0] is None for r in part):
            bad.append(f"{suite}: no summary line ({'; '.join(r[3] for r in part if r[0] is None)[:300]})")
            continue
        ran, passed = sum(r[0][0] for r in part), sum(r[0][1] for r in part)
        for r in part:
            skipped.update(r[2])
        want = base["counts"].get(suite, {}).get("passed", 0)
        table.append(f"| {suite} | {ran} | {passed} | {ran - passed} | {want} |")
        if update:
            base["counts"][suite] = {"run": ran, "passed": passed}
        if ran == 0:
            bad.append(f"{suite}: no case ran")
        if passed < want:
            bad.append(f"{suite}: passed {passed} < baseline {want}")
        for name in (n for r in part for n in r[1]):
            hit = [i for i, a in enumerate(allow) if a["match"] in name]
            used.update(hit)
            if not hit:
                bad.append(f"not in allowlist: {name}")
    for i, a in enumerate(allow):
        if i not in used:
            bad.append(f"allowlist entry no failure uses (remove it): {a['match']} #{a['issue']}")
    cap = base.get("allow_max", len(allow))
    if len(allow) > cap:
        bad.append(f"allowlist has {len(allow)} entries > allow_max {cap}; fix the failures instead")
    print("\n".join(table))
    print("\n| skipped (never a pass) | cases |\n|---|---:|")
    for why, n in skipped.most_common():
        print(f"| {why} | {n} |")
    if update:
        base["pin"] = open(os.path.join(HERE, "PIN")).read().split("tests_commit: ")[1].split()[0][:8]
        base["allow_max"] = min(cap, len(allow)) if "allow_max" in base else len(allow)
        json.dump(base, open(BASE, "w"), indent=2)
        open(BASE, "a").write("\n")
    for b in bad[:200]:
        print("FAIL", b)
    if len(bad) > 200:
        print(f"FAIL ... and {len(bad) - 200} more")
    sys.exit(1 if bad and not update else 0)


main()
