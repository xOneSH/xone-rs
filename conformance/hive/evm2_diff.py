#!/usr/bin/env python3
"""Compare Hive results of the two xoners engine images (evm2-diff.yaml).

Usage: evm2_diff.py [--since <unix-time>] <hive-logs-dir> [revm-client evm2-client]
Reads every libhive TestSuite JSON under the directory (`testCases[id].{name, summaryResult.pass,
clientInfo[*].name}`), files modified at or after --since only. A test is keyed by suite and name,
with either client name removed from the name (simulators often append it). The client under test
is the one named in the test name. A helper client listed beside it in clientInfo (a sync source,
for example) does not change that. When the name names neither image, the test counts only if
clientInfo lists exactly one of them. Prints one line per suite (tests on both, passed on each)
and every test whose result differs or that ran on one engine only. Exit 1 on any difference,
2 when no test ran on both.
"""
import json
import sys
from pathlib import Path

REVM, EVM2 = "xoners_revm", "xoners_evm2"


def load(logs, since=0.0, clients=(REVM, EVM2)):
    """(suite, test name) -> {client: pass}."""
    out = {}
    for f in sorted(Path(logs).glob("*.json")):
        if f.stat().st_mtime < since:
            continue
        try:
            data = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or "testCases" not in data:
            continue
        suite = data.get("name", "")
        for case in (data.get("testCases") or {}).values():
            name = case.get("name", "")
            named = [c for c in clients if c in name]
            present = {(c or {}).get("name") for c in (case.get("clientInfo") or {}).values()}
            mine = [c for c in clients if c in present]
            # The name says which image is under test. clientInfo may also list the other
            # image when the test starts it as a helper (a sync source). That helper is not
            # a second result.
            if len(named) == 1:
                primary = named[0]
            elif len(mine) == 1:
                primary = mine[0]
            else:
                continue
            for c in clients:
                name = name.replace(c, "")
            key = (suite, " ".join(name.split()))
            out.setdefault(key, {})[primary] = bool((case.get("summaryResult") or {}).get("pass"))
    return out


def diff(results, clients=(REVM, EVM2)):
    """(per-suite rows, differences, tests compared on both)."""
    a, b = clients
    rows, bad, both = {}, [], 0
    for (suite, name), r in sorted(results.items()):
        row = rows.setdefault(suite, [0, 0, 0])
        if a in r and b in r:
            both += 1
            row[0] += 1
            row[1] += r[a]
            row[2] += r[b]
            if r[a] != r[b]:
                bad.append(f"{suite}: {name}: {a} {'pass' if r[a] else 'fail'}, {b} {'pass' if r[b] else 'fail'}")
        else:
            only = a if a in r else b
            bad.append(f"{suite}: {name}: ran on {only} only")
    return rows, bad, both


def main(argv):
    since = 0.0
    if argv[:1] == ["--since"]:
        since, argv = float(argv[1]), argv[2:]
    if len(argv) not in (1, 3):
        print(__doc__, file=sys.stderr)
        return 2
    clients = tuple(argv[1:3]) if len(argv) == 3 else (REVM, EVM2)
    rows, bad, both = diff(load(argv[0], since, clients), clients)
    print(f"| suite | on both | {clients[0]} passed | {clients[1]} passed |")
    print("|---|---:|---:|---:|")
    for suite, (n, pa, pb) in rows.items():
        print(f"| {suite} | {n} | {pa} | {pb} |")
    for line in bad:
        print(f"DIFF {line}")
    print(f"evm2_diff: {both} test(s) on both engines, {len(bad)} difference(s)")
    if both == 0:
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
