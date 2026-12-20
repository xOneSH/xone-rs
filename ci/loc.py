#!/usr/bin/env python3
"""Per-crate lines-of-code and dependency report with ceilings.

  ci/loc.py                      table of lines and normal-dependency count per crate
  ci/loc.py --base REF           add before/after/delta columns against REF
  ci/loc.py --budget FILE        fail when a crate named in FILE is above its ceiling
  ci/loc.py --root DIR           count another tree (default: the repo)
Lines = non-blank, non-comment Rust lines under crates/*/src, without `#[cfg(test)]` items,
`tests.rs` files, generated/ directories, feature-gated test support (testkit, fault-injection;
counted as test lines) and evm2_* files (other lane; printed under the table). # ponytail: brace counting ignores braces in strings.
"""
import json, os, subprocess, sys, tempfile, tomllib

# Feature-gated test support: built only by dev-dependencies, `sim` and `tests/fault`, never in a release.
TEST_FEATURES = ('feature = "testkit"', 'feature = "fault-injection"')
TEST_DIRS = {"crates/xone-sync/src/testkit"}
TEST_FILES = {"crates/xone-executor/src/test_env.rs", "crates/xone-sync/src/xdc.rs", "crates/xone-snap/src/testkit.rs",
              "crates/xone-state/src/testkit.rs", "crates/xone-consensus/src/testkit.rs",
              "crates/xone-snap/src/server/memory.rs", "crates/xone-db/src/fault.rs"}

def is_gate(s):
    return s.startswith("#[cfg(") and (s.startswith("#[cfg(test)]") or any(f in s for f in TEST_FEATURES))

def count(path):
    """(prod, test-support) lines. A cfg(test) or test-feature item goes to test-support."""
    n = t = 0
    seeking, depth, opened = False, 0, False
    for line in open(path, encoding="utf-8", errors="replace"):
        s = line.strip()
        if seeking:
            if s.startswith(("#[", "//")) and not opened:
                continue
            if s:
                t += 1
            depth += line.count("{") - line.count("}")
            opened = opened or "{" in line
            if (opened and depth <= 0) or (not opened and s.endswith(";")):
                seeking = False
            continue
        if is_gate(s) and not s.startswith("#[cfg(not"):
            seeking, depth, opened = True, 0, False
            continue
        if s and not s.startswith("//"):
            n += 1
    return n, t

def lines(root):
    """{crate: prod lines} without evm2_* files; also the test-support and evm2 totals."""
    out, test, evm2 = {}, 0, 0
    for crate in sorted(os.listdir(os.path.join(root, "crates"))):
        total = 0
        for d, dirs, files in os.walk(os.path.join(root, "crates", crate, "src")):
            dirs[:] = [x for x in dirs if x not in ("generated", "tests")]
            for f in files:
                if not f.endswith(".rs") or f == "tests.rs":
                    continue
                path = os.path.join(d, f)
                rel = os.path.relpath(path, root)
                n, t = count(path)
                if rel in TEST_FILES or any(rel.startswith(x + "/") for x in TEST_DIRS):
                    test += n + t
                elif f.startswith("evm2_"):
                    evm2 += n
                else:
                    total += n
                    test += t
        out[crate] = total
    return out, test, evm2

def deps(root):
    m = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"], cwd=root,
        stderr=subprocess.DEVNULL))
    return {p["name"]: len({d["name"] for d in p["dependencies"] if d["kind"] is None})
            for p in m["packages"] if "/crates/" in p["manifest_path"]}

def snapshot(root):
    cl, test, evm2 = lines(root)
    return cl, deps(root), test, evm2

def main(argv):
    root, base, budget = os.getcwd(), None, None
    while argv:
        a = argv.pop(0)
        if a == "--root": root = argv.pop(0)
        elif a == "--base": base = argv.pop(0)
        elif a == "--budget": budget = argv.pop(0)
        else: sys.exit(__doc__)
    cl, cd, ct, ce = snapshot(root)
    bl = bd = None
    if base:
        with tempfile.TemporaryDirectory() as t:
            tar = subprocess.Popen(["git", "-C", root, "archive", base], stdout=subprocess.PIPE)
            subprocess.check_call(["tar", "-x", "-C", t], stdin=tar.stdout)
            bl, bd, bt, be = snapshot(t)
    print("| crate | lines | deps |" + (" lines before | delta | deps before | delta |" if base else ""))
    print("| --- | ---: | ---: |" + (" ---: | ---: | ---: | ---: |" if base else ""))
    for c in cl:
        row = f"| {c} | {cl[c]} | {cd.get(c, 0)} |"
        if base:
            l0, d0 = bl.get(c, 0), bd.get(c, 0)
            row += f" {l0} | {cl[c]-l0:+d} | {d0} | {cd.get(c,0)-d0:+d} |"
        print(row)
    print(f"\nTest lines (cfg(test) items, testkit and fault-injection support; not in the table): {ct}"
          + (f" (before {bt}, delta {ct-bt:+d})" if base else ""))
    print(f"Excluded from the table, evm2_* files (other lane): {ce}"
          + (f" (before {be}, delta {ce-be:+d})" if base else ""))
    if budget:
        ceil = tomllib.load(open(budget, "rb"))["ceiling"]
        bad = [f"{c}: {cl.get(c, 0)} lines > ceiling {v}" for c, v in ceil.items() if cl.get(c, 0) > v]
        for b in bad: print("OVER BUDGET", b, file=sys.stderr)
        if bad: sys.exit(1)
        print("loc-budget: PASS")

main(sys.argv[1:])
