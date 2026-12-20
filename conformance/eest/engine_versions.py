#!/usr/bin/env python3
"""Engine API method versions an EEST engine-fixture tree uses, checked against what xOneRS serves.

Usage: engine_versions.py <fixtures-dir> [--forks bogota,amsterdamtobogotaattime15k] [--json OUT]
Reads blockchain_tests_engine, blockchain_tests_engine_x and blockchain_tests_sync under <fixtures-dir>
(each payload's newPayloadVersion and forkchoiceUpdatedVersion) and counts the files and cases of
blockchain_tests_engine_reorg (its steps carry no version field). Prints one markdown row per suite
and fork directory. Exits 1 when a version the fixtures use is not registered in
crates/xone-rpc/src/engine.rs, or when no case was read. This reads fixtures and source: it is not a
run and proves nothing about the answers; the Hive consume simulators do (conformance/hive/run-hegota.sh).
Standard library only.
"""
import collections, json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENGINE_RS = ROOT / "crates" / "xone-rpc" / "src" / "engine.rs"
SUITES = ("blockchain_tests_engine", "blockchain_tests_engine_x", "blockchain_tests_engine_reorg", "blockchain_tests_sync")


def served(src=ENGINE_RS):
    """Engine methods registered with r.add in engine.rs."""
    return set(re.findall(r'r\.add\(\s*"(engine_[A-Za-z]+V\d+)"', Path(src).read_text()))


def scan(fixtures, forks=None):
    """[(suite, fork, files, cases, Counter{(newPayload, forkchoiceUpdated): payloads})]."""
    rows = []
    for suite in SUITES:
        d = Path(fixtures) / suite
        if not d.is_dir():
            continue
        for fd in sorted(x.name for x in d.iterdir() if x.name.startswith("for_")):
            if forks and fd[4:] not in forks:
                continue
            files = cases = 0
            seen = collections.Counter()
            for r, _, fs in os.walk(d / fd):
                for f in fs:
                    if not f.endswith(".json"):
                        continue
                    files += 1
                    for k, t in json.loads(Path(r, f).read_text()).items():
                        if k.startswith("_") or not isinstance(t, dict):
                            continue
                        cases += 1
                        for p in t.get("engineNewPayloads") or []:
                            seen[(p.get("newPayloadVersion"), p.get("forkchoiceUpdatedVersion"))] += 1
            rows.append((suite, fd[4:], files, cases, seen))
    return rows


def main(argv):
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    forks = set(argv[argv.index("--forks") + 1].split(",")) if "--forks" in argv else None
    rows, have, bad = scan(argv[1], forks), served(), []
    out = ["| suite | fork | files | cases | newPayload / forkchoiceUpdated (payloads) |", "|---|---|---:|---:|---|"]
    for suite, fork, files, cases, seen in rows:
        vs = ", ".join(f"V{n} / V{f} ({c})" for (n, f), c in sorted(seen.items(), key=str)) or "no version field"
        out.append(f"| {suite} | {fork} | {files} | {cases} | {vs} |")
        for n, f in seen:
            for m in (f"engine_newPayloadV{n}", f"engine_forkchoiceUpdatedV{f}"):
                if m not in have:
                    bad.append(f"{suite}/{fork}: {m} is used by the fixtures and not served")
    if not any(r[3] for r in rows):
        bad.append("no case read")
    print("\n".join(out))
    if "--json" in argv:
        Path(argv[argv.index("--json") + 1]).write_text(json.dumps(
            [{"suite": s, "fork": f, "files": n, "cases": c, "versions": {f"V{a}/V{b}": k for (a, b), k in v.items()}} for s, f, n, c, v in rows],
            indent=2) + "\n")
    for b in sorted(set(bad)):
        print("FAIL", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
