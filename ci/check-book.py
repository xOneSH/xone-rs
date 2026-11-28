#!/usr/bin/env python3
"""Link check of the mdBook over spec/ and docs/adr/ (issue #591); `mdbook build` itself is not needed.
Fails when a page is missing from docs/book/SUMMARY.md, a SUMMARY link has no file, or a relative
link inside a page points at a file that does not exist. Usage: check-book.py [repo-root]"""
import os, re, sys

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
bad = []

def links(path):
    text = re.sub(r"```.*?```", "", open(path, encoding="utf-8").read(), flags=re.S)
    for m in LINK.finditer(text):
        t = m.group(1).split("#")[0]
        if t and not re.match(r"[a-z]+:", t):
            yield t

book = os.path.join(root, "docs", "book")
listed = set()
for t in links(os.path.join(book, "SUMMARY.md")):
    f = os.path.normpath(os.path.join(book, t))
    listed.add(os.path.realpath(f))
    if not os.path.exists(f):
        bad.append(f"SUMMARY.md: no file {t}")
pages = []
for d in ("spec", os.path.join("docs", "adr")):
    for dp, _, fs in os.walk(os.path.join(root, d)):
        pages += [os.path.join(dp, f) for f in fs if f.endswith(".md")]
for p in sorted(pages):
    rel = os.path.relpath(p, root)
    if os.path.realpath(p) not in listed:
        bad.append(f"{rel}: not in docs/book/SUMMARY.md")
    for t in links(p):
        # a link that leaves spec/ and docs/adr/ is outside the book; the file must still exist
        if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(p), t))):
            bad.append(f"{rel}: broken link {t}")
print("\n".join(bad) if bad else f"book ok: {len(pages)} pages")
sys.exit(1 if bad else 0)
