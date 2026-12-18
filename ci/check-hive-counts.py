#!/usr/bin/env python3
"""Hive conformance counts in README.md must equal the baseline gate.py enforces.
Reads conformance/hive/expected-failures.json and the tree's `## Conformance` table in README.md
and fails when a row quotes a passed count that differs from the suite's baseline, so the docs and
the gate cannot drift apart silently.
Usage: check-hive-counts.py [repo-root]"""
import json
import os
import re
import sys

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
base = json.load(open(os.path.join(root, "conformance/hive/expected-failures.json"), encoding="utf-8"))["suites"]
readme = open(os.path.join(root, "README.md"), encoding="utf-8").read()

# README row label prefix -> the baseline suites that row quotes.
ROWS = {
    "Hive `ethereum/rpc-compat`": ["rpc-compat"],
    "Hive `ethereum/graphql`": ["graphql"],
    "Hive `ethereum/engine`": ["engine-api"],
    "Hive `devp2p`": ["discv4", "discv5", "eth", "snap", "snap2"],
}

bad = []
for line in readme.splitlines():
    if not line.startswith("| "):
        continue
    cells = line.split("|")
    label = cells[1].strip()
    suites = next((v for k, v in ROWS.items() if label.startswith(k)), None)
    if suites is None:
        continue
    text = cells[2]
    for suite in suites:
        # A row for one suite leads with its fraction; a combined row names each suite beside its own.
        pattern = r"(\d+)/(\d+)" if len(suites) == 1 else rf"\b{re.escape(suite)} (\d+)/(\d+)"
        m = re.search(pattern, text)
        if m is None:
            bad.append(f"README.md: {label} quotes no passed count for {suite}")
        elif int(m.group(1)) != base[suite]["passed"]:
            bad.append(f"README.md: {suite} is {m.group(1)}/{m.group(2)} there, baseline {base[suite]['passed']}")

for b in bad:
    print(b)
sys.exit(1 if bad else 0)
