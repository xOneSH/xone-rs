#!/usr/bin/env python3
"""Rules for test code a change adds. Only added lines are checked, so code already on main does
not fail it. Test code is a file under a tests/ directory, a *tests.rs file, or a line below the
file's first #[cfg(test)]. Each rule's message names the fix.
Usage: check-added-tests.py [BASE]   (default origin/main; compares merge-base(BASE, HEAD) with the
work tree)."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOW = 4


def temp_dir_from_pid(lines, i):
    """Tests run on threads of one process, so two tests that pass the same tag open and delete the
    same directory at once (MDBX error 77 in the snapstate tests, and the builder tests)."""
    n, text = lines[i]
    if "process::id()" not in text:
        return False
    return any("temp_dir()" in t for m, t in lines[max(0, i - WINDOW):i + WINDOW + 1] if abs(m - n) <= WINDOW)


RULES = [
    (temp_dir_from_pid, lambda path: True,
     "use tempfile::tempdir() (or tempfile::Builder::new().prefix(tag).tempdir(); add tempfile = \"3\" "
     "to the crate's [dev-dependencies]) and keep the TempDir alive for the test; a temp_dir() path "
     "named from a tag and the pid is shared by every test in the process that uses the tag"),
]


def is_test_file(path):
    p = Path(path)
    return "tests" in p.parts or p.name.endswith("tests.rs")


def cfg_test_line(path):
    try:
        for i, line in enumerate((ROOT / path).read_text().splitlines(), 1):
            if line.strip() == "#[cfg(test)]":
                return i
    except OSError:
        pass
    return None


def added_lines(base):
    diff = subprocess.run(["git", "diff", "-U0", "--no-color", base, "--", "*.rs"], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout
    path, line, out = None, 0, {}
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@"):
            line = int(re.search(r"\+(\d+)", raw).group(1))
        elif path and raw.startswith("+"):
            out.setdefault(path, []).append((line, raw[1:]))
            line += 1
    return out


def offences(added):
    for path, lines in added.items():
        start = 1 if is_test_file(path) else cfg_test_line(path)
        if start is None:
            continue
        lines = [(n, t) for n, t in lines if n >= start and not t.lstrip().startswith("//")]
        for i, (n, _) in enumerate(lines):
            for hit, applies, fix in RULES:
                if applies(path) and hit(lines, i):
                    yield f"{path}:{n}: {fix}"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
    merge_base = subprocess.run(["git", "merge-base", base, "HEAD"], cwd=ROOT, capture_output=True,
                                text=True, check=True).stdout.strip()
    bad = list(offences(added_lines(merge_base)))
    for b in bad:
        print(b)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
