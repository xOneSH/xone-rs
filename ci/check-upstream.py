#!/usr/bin/env python3
"""Every upstream spec, fixture set or harness that a gate pins has a row in conformance/UPSTREAM.md.

Offline and deterministic: it reads the tracked tree only (git ls-files when there is a git
directory, else a walk), never the network.

Fails when:
  - a pin file (a tracked file named PIN, or a .toml manifest under conformance/ other than
    Cargo.toml) is named by no row;
  - a gate file (.github/workflows/*.yml, ci/*.sh, Makefile, and the .sh, .py, .yml and .yaml
    files under conformance/, tests and fixtures left out) sets a pin variable
    (NAME_COMMIT, NAME_REV, NAME_TAG, NAME_VERSION or NAME_HEAD) to a literal commit or dotted
    version that no row names as `path:NAME`;
  - a gate file fetches a GitHub repository (git clone, go install, cargo install --git, a release
    download or a codeload tarball, owner and name written out) that no row names;
  - a row names a source that does not exist, or its pin differs from the value in that source.

Ledger rows are the Markdown table rows of UPSTREAM.md. In the "Pins" table, the first cell names
the repository (`owner/name`), the first code span of the second cell is the pin, and the code
spans of the third cell are its sources: `path` (a file whose only value is the pin, or a manifest
named as a whole) or `path:KEY` (the line `KEY: value`, `KEY=value`, `KEY=${KEY:-value}` or
`KEY = "value"`, once in the file). The "Not tracked" table lists repositories and `path:KEY`
pins the scan finds that are build or lint tools, not upstream specs or harnesses.
Usage: ci/check-upstream.py [root]
"""
import pathlib
import re
import subprocess
import sys

LEDGER = "conformance/UPSTREAM.md"
CODE = re.compile(r"`([^`]+)`")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PINVAR = re.compile(
    r"\b([A-Z][A-Z0-9_]*_(?:COMMIT|REV|TAG|VERSION|HEAD))\s*[:=]\s*[\"']?(?:\$\{\1:-)?([0-9A-Za-z][\w.@+-]*)")
# a pin-shaped literal: a hex commit (7 to 40 digits) or a dotted version; `${X:0:12}` and counters are not pins
PINVALUE = re.compile(r"[0-9a-f]{7,40}|\S*\d+\.\d+\S*")
FETCH = [
    re.compile(r"git clone\s+(?:-\S+\s+)*https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?=[\s\"']|$)"),
    re.compile(r"go install\s+[\"']?github\.com/([\w.-]+/[\w.-]+)/\S*@"),
    re.compile(r"cargo install\b.*--git\s+https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?=[\s\"']|$)"),
    re.compile(r"github\.com/([\w.-]+/[\w.-]+)/releases/download/"),
    re.compile(r"codeload\.github\.com/([\w.-]+/[\w.-]+)/"),
]


def tracked(root: pathlib.Path) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
        names = [n for n in out.stdout.decode().split("\0") if n]
        if names:
            return sorted(names)
    except (OSError, subprocess.CalledProcessError):
        pass
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts)


def pin_files(files: list[str]) -> list[str]:
    return [f for f in files if pathlib.PurePosixPath(f).name == "PIN"
            or (f.startswith("conformance/") and f.endswith(".toml") and not f.endswith("Cargo.toml"))]


def gate_files(files: list[str]) -> list[str]:
    out = []
    for f in files:
        p = pathlib.PurePosixPath(f)
        if f.startswith("ci/tests/") or "tests" in p.parts[:-1] or "fixtures" in p.parts[:-1]:
            continue
        if (f.startswith(".github/workflows/") and p.suffix == ".yml") or f == "Makefile" \
                or (f.startswith("ci/") and len(p.parts) == 2 and p.suffix == ".sh") \
                or (f.startswith("conformance/") and p.suffix in (".sh", ".py", ".yml", ".yaml")):
            out.append(f)
    return out


def tables(text: str) -> dict[str, list[list[str]]]:
    """Rows of each table under a `## ` heading, header and separator dropped."""
    out, head, rows = {}, None, None
    for line in text.splitlines():
        if line.startswith("## "):
            head = line[3:].strip()
            rows = out.setdefault(head, [])
            continue
        s = line.strip()
        if rows is None or not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if all(re.fullmatch(r":?-+:?", c) for c in cells):
            rows.pop()  # the header row read just before
            continue
        rows.append(cells)
    return out


def value_of(text: str, key: str | None) -> str | None:
    """The pin in a source file: the value of KEY, or the whole file when it is one bare word."""
    if key is None:
        words = [l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        return words[0] if len(words) == 1 and " " not in words[0] else None
    found = []
    for line in text.splitlines():
        m = re.match(r"^\s*(?:export\s+)?" + re.escape(key) + r"\s*[:=]\s*(.*)$", line)
        if not m:
            continue
        v = re.sub(r"\s+#.*$", "", m.group(1)).strip()
        d = re.fullmatch(r"\$\{\w+:-(.*)\}", v)
        found.append((d.group(1) if d else v).strip("\"'"))
    return found[0] if len(found) == 1 else None


def check(root: pathlib.Path) -> list[str]:
    ledger = root / LEDGER
    if not ledger.is_file():
        return [f"{LEDGER}: missing"]
    t = tables(ledger.read_text())
    pins, skip = t.get("Pins", []), t.get("Not tracked", [])
    if not pins:
        return [f"{LEDGER}: no `## Pins` table"]
    bad, repos, sources = [], set(), set()
    for row in pins:
        if len(row) < 6:
            bad.append(f"{LEDGER}: row {row[0]} has {len(row)} cells, want 6 (upstream, pin, source, read, used by, owner)")
            continue
        what = row[0]
        names = [c for c in CODE.findall(row[0]) if REPO.match(c)]
        pin = CODE.findall(row[1])
        if not names:
            bad.append(f"{LEDGER}: row {what} names no `owner/repo`")
        if not re.search(r"\d{4}-\d{2}-\d{2}", row[3]):
            bad.append(f"{LEDGER}: row {what} has no read date (YYYY-MM-DD)")
        if not row[5]:
            bad.append(f"{LEDGER}: row {what} has no owner")
        repos.update(n.lower() for n in names)
        # a row may leave the pin cell without a code span only when every source is a manifest
        # named as a whole that holds several values (one per network, say)
        need_pin = not CODE.findall(row[2])
        for src in CODE.findall(row[2]):
            path, _, key = src.partition(":")
            if path == LEDGER:
                need_pin = True
                continue
            f = root / path
            if not f.is_file():
                bad.append(f"{LEDGER}: row {what}: source {path} does not exist")
                continue
            sources.update((src, path))
            got = value_of(f.read_text(), key or None)
            if key and got is None:
                bad.append(f"{LEDGER}: row {what}: {path} sets {key} not exactly once")
                continue
            if got is not None:
                need_pin = True
                if pin and got != pin[0]:
                    bad.append(f"{LEDGER}: row {what}: pin {pin[0]} but {src} has {got}")
        if need_pin and not pin:
            bad.append(f"{LEDGER}: row {what} has no pin in a code span")
    for row in skip:
        for c in CODE.findall(" ".join(row)):
            (repos.add(c.lower()) if REPO.match(c) else sources.add(c))
    files = tracked(root)
    for f in pin_files(files):
        if f not in sources and not any(s.startswith(f + ":") for s in sources):
            bad.append(f"{f}: pin file named by no row of {LEDGER}")
    for f in gate_files(files):
        try:
            lines = (root / f).read_text().splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for n, line in enumerate(lines, 1):
            for m in PINVAR.finditer(line):
                if PINVALUE.fullmatch(m.group(2)) and f"{f}:{m.group(1)}" not in sources:
                    bad.append(f"{f}:{n}: {m.group(1)}={m.group(2)} has no row in {LEDGER} (source `{f}:{m.group(1)}`)")
            for rx in FETCH:
                for m in rx.finditer(line):
                    if "$" not in m.group(1) and m.group(1).lower() not in repos:
                        bad.append(f"{f}:{n}: fetches {m.group(1)}, which has no row in {LEDGER}")
    return bad


if __name__ == "__main__":
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1])
    bad = check(root)
    for b in bad:
        print(b)
    print("upstream ledger: ok" if not bad else f"upstream ledger: {len(bad)} problem(s)")
    sys.exit(1 if bad else 0)
