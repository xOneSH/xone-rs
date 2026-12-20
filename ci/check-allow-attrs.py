#!/usr/bin/env python3
"""Expect-only crates: no #[allow(...)] lint attribute anywhere in the crate (src, tests, benches).
An #[allow] stays silent after the code it excused is gone. Unneeded unwrap/expect allows piled up
in test code that every crate's clippy.toml already allows. An #[expect] fails clippy -D warnings
(unfulfilled_lint_expectations) as soon as the lint stops firing. Crates join EXPECT_ONLY one at a
time, once their allows are converted.
Usage: check-allow-attrs.py   Prints one line per attribute and exits 1 on any."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECT_ONLY = [
    "crates/xone-rpc-client",
    "crates/xone-snap",
    "crates/xone-tls",
    "crates/xone-xdcx-precompiles",
]
ALLOW = re.compile(r"#!?\[\s*(cfg_attr\(.*,\s*)?allow\s*\(")
FIX = ('use #[expect(<lint>)] (the reason in a trailing comment), so clippy fails once the lint no longer fires '
       "(the crate is expect-only in ci/check-allow-attrs.py)")


def offences(crate):
    for path in sorted((ROOT / crate).rglob("*.rs")):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if ALLOW.search(line.split("//", 1)[0]):
                yield f"{path.relative_to(ROOT)}:{n}: {FIX}"


def main():
    bad = [b for crate in EXPECT_ONLY for b in offences(crate)]
    for b in bad:
        print(b)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
