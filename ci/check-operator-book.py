#!/usr/bin/env python3
"""The operator book (issue #2696) over docs/ops, docs/cli and docs/rpc; `mdbook build` itself is not
needed. docs/operator/SUMMARY.md is generated from the pages by this script (the groups below order
the first chapters; every other page follows in name order), so a new page or CLI command cannot be
left out. Fails when SUMMARY.md is not what the pages generate, or a relative link inside a page
points at a file that does not exist.
Usage: check-operator-book.py [--write] [repo-root]"""
import os, re, sys

args = [a for a in sys.argv[1:] if a != "--write"]
write = "--write" in sys.argv[1:]
root = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(__file__), ".."))
docs = os.path.join(root, "docs")
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
GROUPS = [
    ("Getting started", ["first-node.md", "first-follow.md", "first-mint-local.md", "macos-arm64.md", "nix.md", "measure.md"]),
    ("Ethereum", ["ethereum.md", "migrate-from-geth-reth.md", "el-compare.md", "hoodi-follow.md", "hoodi-follow-fleet.md", "rpc-consensus.md"]),
    ("XDC networks", ["migrate-from-geth-xdc.md", "apothem-follow.md", "apothem-datadir.md", "net2040-follow.md", "net2040-sync-modes.md"]),
]

def md(d):
    return sorted(f for f in os.listdir(os.path.join(docs, d)) if f.endswith(".md"))

def title(p, default):
    for l in open(p, encoding="utf-8"):
        if l.startswith("# "):
            return l[2:].strip().replace("[", "(").replace("]", ")")
    return default

def summary():
    ops = md("ops")
    out = ["# Summary\n\n", "[xone operator book](README.md)\n"]
    used = set()
    for g, fs in GROUPS:
        out.append(f"\n# {g}\n\n")
        for f in fs:
            if f in ops:
                used.add(f)
                out.append(f"- [{title(os.path.join(docs, 'ops', f), f)}](ops/{f})\n")
    out.append("\n# Operations\n\n")
    out += [f"- [{title(os.path.join(docs, 'ops', f), f)}](ops/{f})\n" for f in ops if f not in used]
    out.append("\n# CLI reference\n\n- [Node flags](cli/flags.md)\n- [Subcommands](cli/commands.md)\n")
    out += [f"  - [{title(os.path.join(docs, 'cli', 'commands', f), f)}](cli/commands/{f})\n" for f in md("cli/commands")]
    out.append("\n# JSON-RPC reference\n\n- [Overview](rpc/README.md)\n")
    out += [f"  - [{title(os.path.join(docs, 'rpc', f), f)}](rpc/{f})\n" for f in md("rpc") if f != "README.md"]
    return "".join(out)

def links(path):
    text = re.sub(r"```.*?```", "", open(path, encoding="utf-8").read(), flags=re.S)
    text = re.sub(r"`[^`\n]*`", "", text)
    for m in LINK.finditer(text):
        t = m.group(1).split("#")[0]
        if t and not re.match(r"[a-z]+:", t):
            yield t

bad = []
path = os.path.join(docs, "operator", "SUMMARY.md")
want = summary()
if write:
    open(path, "w", encoding="utf-8").write(want)
elif open(path, encoding="utf-8").read() != want:
    bad.append("docs/operator/SUMMARY.md is stale: run python3 ci/check-operator-book.py --write")
pages = [os.path.join(docs, "operator", "README.md")]
for d in ("ops", "cli", "rpc"):
    for dp, _, fs in os.walk(os.path.join(docs, d)):
        pages += [os.path.join(dp, f) for f in fs if f.endswith(".md")]
for p in sorted(pages):
    for t in links(p):
        if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(p), t))):
            bad.append(f"{os.path.relpath(p, root)}: broken link {t}")
print("\n".join(bad) if bad else f"operator book ok: {len(pages)} pages")
sys.exit(1 if bad else 0)
