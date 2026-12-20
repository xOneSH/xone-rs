#!/usr/bin/env python3
"""Fill each fixture's post `hash` (state root) from `xone evm statetest`, the runner that must agree
with it. Usage: fill-roots.py <path to the xone binary>. A rejected case's root is the untouched
pre-state's. The roots are this client's own, not a second client's (no second client was available)."""
import json, pathlib, subprocess, sys

xone = sys.argv[1]
for f in sorted(pathlib.Path(__file__).parent.glob("*.json")):
    d = json.loads(f.read_text())
    (name, t), = d.items()
    out = subprocess.run([xone, "evm", "statetest", "--state.eth", str(f)], capture_output=True, text=True).stdout
    row = json.loads(out.splitlines()[0])[0]
    assert row["name"] == name, (row, name)
    t["post"]["Bogota"][0]["hash"] = row["stateRoot"]
    f.write_text(json.dumps(d, indent=2) + "\n")
    print(f.name, row["stateRoot"])
