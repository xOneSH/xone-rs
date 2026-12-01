#!/usr/bin/env python3
"""Hive regression gate (part of the Hive rpc-compat, engine and devp2p runs): compare Hive suite results with a baseline.

Usage: gate.py <hive-logs-dir> [--update]
Reads every Hive suite result (`<hive>/workspace/logs/*.json`, the libhive TestSuite JSON:
`name` and `testCases[id].{name, summaryResult.pass}`). For each suite named in
expected-failures.json it fails when:
  - the suite did not run or ran no case,
  - fewer cases passed than the recorded baseline count,
  - a case failed that no expected-failure entry (substring `match`, with an `issue`) covers.
--update rewrites the passed counts and adds a suite that ran but is not in the file (its passed
count, no expected failure); the expected failures are edited by hand, each with an issue.
Prints first the suites expected but not run and the suites run but not expected, then a
markdown table (also appended to $GITHUB_STEP_SUMMARY).
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED = HERE / "expected-failures.json"


def results(logs):
    """Suite name -> (cases run, cases passed, names of failed cases), merged over files."""
    out = {}
    for f in sorted(Path(logs).glob("*.json")):
        try:
            data = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or "testCases" not in data:
            continue
        ran, passed, failed = out.get(data.get("name", ""), (0, 0, []))
        for case in (data.get("testCases") or {}).values():
            ran += 1
            if (case.get("summaryResult") or {}).get("pass"):
                passed += 1
            else:
                failed.append(case.get("name", ""))
        out[data.get("name", "")] = (ran, passed, failed)
    return out


def coverage(got, expected):
    """(suites expected but not run, suites run but not expected), each sorted."""
    want = set(expected["suites"])
    return sorted(want - set(got)), sorted(set(got) - want)


def gate(logs, expected, update=False):
    """Returns (problems, markdown rows, notes); with update, expected['suites'] counts change."""
    got = results(logs)
    bad, notes = [], []
    rows = ["| suite | run | passed | failed | baseline |", "|---|---:|---:|---:|---:|"]
    _, extra = coverage(got, expected)
    for suite in extra:
        ran, passed, _ = got[suite]
        rows.append(f"| {suite} (not in the baseline) | {ran} | {passed} | {ran - passed} | - |")
        if update:
            expected["suites"][suite] = {"passed": passed, "expected": []}
            notes.append(f"{suite}: added with passed {passed}; list its failures with their issues")
    for suite, cfg in list(expected["suites"].items()):
        allow = cfg.get("expected", [])
        want = cfg.get("passed", 0)
        if suite not in got:
            bad.append(f"{suite}: no result")
            continue
        ran, passed, failed = got[suite]
        rows.append(f"| {suite} | {ran} | {passed} | {ran - passed} | {want} |")
        if update:
            cfg["passed"] = passed
        if ran == 0:
            bad.append(f"{suite}: no case ran")
        if passed < want:
            bad.append(f"{suite}: passed {passed} < baseline {want}")
        used = set()
        for name in failed:
            hit = [i for i, a in enumerate(allow) if a["match"] in name]
            used.update(hit)
            if not hit:
                bad.append(f"{suite}: unexpected failure: {name}")
        for i, a in enumerate(allow):
            if i not in used:
                notes.append(f"{suite}: expected failure now passes (prune it): {a['match']} ({a['issue']})")
    return bad, rows, notes


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    update = "--update" in argv
    expected = json.loads(EXPECTED.read_text())
    missing, extra = coverage(results(argv[1]), expected)
    print("expected but not run:", ", ".join(missing) or "none")
    print("run but not expected:", ", ".join(extra) or "none")
    bad, rows, notes = gate(argv[1], expected, update)
    text = "\n".join(rows)
    print(text)
    for n in notes:
        print("note:", n)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(text + "\n")
    if update:
        EXPECTED.write_text(json.dumps(expected, indent=2) + "\n")
    for b in bad:
        print("FAIL", b)
    return 1 if bad and not update else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
