#!/usr/bin/env python3
"""Print the geth-XDC flag rows of docs/compat/geth-xdc-flags.md from a cmd/utils/flags.go.

Usage: ci/geth-xdc-flags.py <path to cmd/utils/flags.go>

Reads only each flag's Name, Aliases and value type (the source is LGPL: no code or help text is
copied). The xone column is left empty; `UPDATE_DOCS=1 cargo test -p xone --bin xone
geth_xdc_flag_table` fills it from the code and fails for a row that has no mapping.
"""
import re
import sys


def rows(src: str):
    for m in re.finditer(r"\w+\s*=\s*&(?:cli|flags)\.(\w+)Flag\{(.*?)\n\t\}", src, re.S):
        kind, body = m.group(1), m.group(2)
        name = re.search(r'Name:\s*"([^"]+)"', body)
        if not name:
            continue
        al = re.search(r"Aliases:\s*\[\]string\{([^}]*)\}", body)
        aliases = re.findall(r'"([^"]+)"', al.group(1)) if al else []
        yield name.group(1), aliases, kind


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        src = f.read()
    for name, aliases, kind in rows(src):
        al = ", ".join(f"`--{a}`" for a in aliases)
        print(f"| `--{name}` | {al} | {kind} |  |")


if __name__ == "__main__":
    main()
