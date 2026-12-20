#!/usr/bin/env python3
"""Every dated nightly pinned in .github/workflows and ci/ can build the workspace.

A nightly is the stable release due 12 weeks later: Rust ships a stable every 6 weeks from
1.0 on 2015-05-15, so the nightly named for date d carries 1.(n + 2) with n the number of
whole 6-week cycles since then. A pin whose version is below `rust-version` in Cargo.toml
fails here, as cargo would refuse it. Usage: ci/check-nightly-pins.py [root]
"""
import datetime
import pathlib
import re
import sys
import tomllib

ONE_ZERO = datetime.date(2015, 5, 15)
PIN = re.compile(r"nightly-(\d{4})-(\d{2})-(\d{2})")


def nightly_minor(d: datetime.date) -> int:
    return (d - ONE_ZERO).days // 42 + 2


def check(root: pathlib.Path) -> list[str]:
    ws = tomllib.loads((root / "Cargo.toml").read_text())
    need = int(ws["workspace"]["package"]["rust-version"].split(".")[1])
    files = sorted((root / ".github" / "workflows").glob("*.y*ml")) + sorted((root / "ci").glob("*.sh"))
    bad = []
    for f in files:
        for n, line in enumerate(f.read_text().splitlines(), 1):
            for m in PIN.finditer(line):
                minor = nightly_minor(datetime.date(*map(int, m.groups())))
                if minor < need:
                    bad.append(f"{f.relative_to(root)}:{n}: {m.group(0)} is 1.{minor}, below rust-version 1.{need}")
    return bad


if __name__ == "__main__":
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1])
    bad = check(root)
    for b in bad:
        print(b)
    print("nightly pins: ok" if not bad else f"nightly pins: {len(bad)} below rust-version")
    sys.exit(1 if bad else 0)
