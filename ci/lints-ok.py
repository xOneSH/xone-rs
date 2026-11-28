#!/usr/bin/env python3
"""Lint tables of a rule crate (ci/check-fixtures.sh). A crate passes when it has `[lints] workspace = true`, or when
its own `[lints.clippy]` table has every clippy lint of `[workspace.lints.clippy]` at the same level and its own
`[lints.rust]` table has every rust lint of the workspace at the same level, except that `unsafe_code = "forbid"`
may be `"deny"` (a crate that needs one reasoned `#[allow(unsafe_code)]`, for example xone-executor, #863).
Usage: lints-ok.py <crate Cargo.toml> <root Cargo.toml>. Prints the reason and exits 1 on failure."""
import sys
import tomllib


def check(crate, root):
    c = crate.get("lints", {})
    if c.get("workspace") is True:
        return None
    w = root["workspace"]["lints"]
    for table in ("clippy", "rust"):
        have = c.get(table, {})
        for name, level in w.get(table, {}).items():
            got = have.get(name)
            if got == level or (table == "rust" and name == "unsafe_code" and level == "forbid" and got == "deny"):
                continue
            return f"[lints.{table}] {name} is {got!r}, the workspace has {level!r}"
    return None


if __name__ == "__main__":
    with open(sys.argv[1], "rb") as a, open(sys.argv[2], "rb") as b:
        err = check(tomllib.load(a), tomllib.load(b))
    if err:
        print(err)
        sys.exit(1)
