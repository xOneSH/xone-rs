#!/usr/bin/env python3
"""EEST gate: run state_tests, blockchain_tests and transaction_tests under --state.eth.

Every fork and fork-transition directory of the pinned release runs, Frontier to Amsterdam.

Usage: ci.py <xone-binary> [--update] [--jobs N] [--baseline FILE] [--fixtures DIR]
  (fixtures from conformance/eest/fixtures, see fetch.sh)
--baseline defaults to baseline.json (pin tests@v21.0.3). The Hegota devnet gate is
  ci.py <xone> --baseline conformance/eest/baseline-hegota.json --fixtures conformance/eest/hegota/fixtures
after EEST_PIN=hegota fetch.sh. A baseline with a "forks" list runs only those fork directories,
and every listed fork must have a row (an extracted directory outside the list is not run).
Fails when a suite runs no case, passes fewer cases than baseline.json records, fails a
case that no allowlist entry covers, keeps an allowlist entry no failure uses, or grows the
allowlist past allow_max (a ratchet). --update rewrites the counts; the allowlist is edited by hand.
Prints a markdown table of counts (also appended to $GITHUB_STEP_SUMMARY).
"""
import json, os, subprocess, sys, re
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "baseline.json")
FIXTURES = os.path.join(HERE, "fixtures")
TIMEOUT = 300  # seconds per xone process
SUITES = {"state_tests": "statetest", "blockchain_tests": "blocktest", "transaction_tests": "t9n"}


def run(xone, suite, d):
    try:
        p = subprocess.run([xone, "evm", SUITES[suite], "--state.eth", d], capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:  # a hung file is a failure of its own, not a hung job
        return (0, 0), [f"TIMEOUT {os.path.relpath(d, FIXTURES)}"], ""
    m = re.search(r"(\d+) case\(s\) run, (\d+) passed, (\d+) failed", p.stderr)
    if not m:
        return None, [], p.stderr[-300:]
    out = p.stdout.strip()
    try:
        rows = json.loads(out) if out else []
    except ValueError as e:  # an unreadable row list fails that shard, it does not stop the gate
        return None, [], f"stdout is not JSON ({e}) for {os.path.relpath(d, FIXTURES)}"
    return (int(m[1]), int(m[2])), [r["name"] for r in rows if not r["pass"]], ""


def forks(suite):
    """The for_* directories of a suite in the extracted fixtures."""
    d = os.path.join(FIXTURES, suite)
    return sorted(f[4:] for f in os.listdir(d) if f.startswith("for_")) if os.path.isdir(d) else []


def shards(suite, fork):
    """State tests: one process per fork. Blockchain tests: one per fixture file (a hang costs one file, and the load balances)."""
    d = os.path.join(FIXTURES, suite, f"for_{fork}")
    if suite in ("state_tests", "transaction_tests"):
        return [d]
    return sorted(os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs if f.endswith(".json"))


def opt(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def main():
    global BASE, FIXTURES
    xone, update = sys.argv[1], "--update" in sys.argv
    jobs = int(opt("--jobs", os.cpu_count() or 1))
    BASE = os.path.abspath(opt("--baseline", BASE))
    FIXTURES = os.path.abspath(opt("--fixtures", FIXTURES))
    base = json.load(open(BASE))
    allow = base["allow"]
    used, bad, table = set(), [], ["| suite | fork | run | passed | failed | baseline |", "|---|---|---:|---:|---:|---:|"]
    only = base.get("forks")  # a gate scoped to some fork directories of its release
    pairs = [(s, f) for s in SUITES for f in forks(s) if only is None or f in only]
    print(f"pin {base.get('pin')}, baseline {os.path.relpath(BASE)}, fixtures {FIXTURES}")
    # a baseline row whose directory was not extracted would otherwise pass unseen
    for key in sorted(set(base["counts"]) - {f"{s}/{f}" for s, f in pairs}):
        bad.append(f"{key}: in baseline.json but no fixtures were extracted")
    work = [(s, f, d) for s, f in pairs for d in shards(s, f)]
    with ThreadPoolExecutor(jobs) as ex:  # at most --jobs xone processes at once
        done = list(ex.map(lambda w: run(xone, w[0], w[2]), work))
    results = []
    for suite, fork in pairs:
        part = [r for w, r in zip(work, done) if w[:2] == (suite, fork)]
        if any(r[0] is None for r in part):
            results.append((None, [], "; ".join(r[2] for r in part if r[0] is None)))
        else:
            results.append(((sum(r[0][0] for r in part), sum(r[0][1] for r in part)), [n for r in part for n in r[1]], ""))
    for (suite, fork), (counts, failed, err) in zip(pairs, results):
        key = f"{suite}/{fork}"
        if counts is None:
            bad.append(f"{key}: no summary line ({err})")
            continue
        ran, passed = counts
        want = base["counts"].get(key, {}).get("passed", 0)
        table.append(f"| {suite} | {fork} | {ran} | {passed} | {ran - passed} | {want} |")
        if update:
            base["counts"][key] = {"run": ran, "passed": passed}
        if ran == 0:
            bad.append(f"{key}: no case ran")
        if passed > want and not update:
            print(f"note: {key} passes {passed - want} more than baseline; run ci.py --update")
        if passed < want:
            bad.append(f"{key}: passed {passed} < baseline {want}")
        for name in failed:
            hit = [i for i, a in enumerate(allow) if a["match"] in name and a["suite"] in ("*", suite)]
            used.update(hit)
            if not hit:
                bad.append(f"{key}: not in allowlist: {name}")
    if os.environ.get("EEST_FAILURES"):  # every failed case, for writing the allowlist
        open(os.environ["EEST_FAILURES"], "w").write("\n".join(f"{s}/{f}\t{n}" for (s, f), r in zip(pairs, results) for n in r[1]) + "\n")
    # Ratchet: an entry no failure uses fails the gate (prune it), and the list may only
    # shrink: `allow_max` is the size --update last recorded and never rises
    for i, a in enumerate(allow):
        if i not in used:
            bad.append(f"allowlist entry no failure uses (remove it): {a['match']} #{a['issue']}")
    cap = base.get("allow_max", len(allow))
    if len(allow) > cap:
        bad.append(f"allowlist has {len(allow)} entries > allow_max {cap}; fix the failures instead")
    if update:
        base["allow_max"] = min(cap, len(allow))
    text = "\n".join(table)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text + "\n")
    if update:
        json.dump(base, open(BASE, "w"), indent=2)
        open(BASE, "a").write("\n")
    for b in bad:
        print("FAIL", b)
    sys.exit(1 if bad and not update else 0)


main()
