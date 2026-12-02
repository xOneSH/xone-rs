"""Check a CodeQL SARIF against the dismissals in docs/security/codeql-triage.md.

    python3 -I ci/codeql_triage.py <lang.sarif> <triage.md> <lang> [--root DIR]
    python3 -I ci/codeql_triage.py --digest <lang.sarif>

A dismissal row is `| rule | path:line | fingerprint | reason |`. It is keyed on (rule, path, fingerprint), not on
the line: the fingerprint is the SARIF partialFingerprints primaryLocationLineHash (a hash of the flagged line's
text and its neighbours, plus an occurrence index), so a row survives code moving up or down the file. A result
without that fingerprint is keyed on `text:` + the first 16 hex digits of sha256 of its stripped source line
(read under --root). The line in the Location column is where the result was when it was reviewed; it is not
matched.

Exit 1 on an error-level result that no row dismisses, or on a row for this language that matches no result
(a stale row: the code changed, so the row is removed or re-reviewed). Warnings that no row covers are counted
as open.

--digest prints the sha256 of the sorted (rule, path, line, fingerprint) of every result and the result count: a
digest of what was found that does not depend on where the tree was checked out (the SARIF bytes do).
"""
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

ROW = re.compile(r"\|\s*`?([\w/.-]+)`?\s*\|\s*`?([^|`]+?):(\d+)`?\s*\|\s*`?([^|`]+?)`?\s*\|")


def rows(triage):
    """(rule, path, fingerprint) -> [doc line numbers] for every dismissal row."""
    out = collections.defaultdict(list)
    for n, line in enumerate(Path(triage).read_text().splitlines(), 1):
        m = ROW.match(line)
        if m and "/" in m.group(1):
            out[(m.group(1), m.group(2).strip(), m.group(4).strip())].append(n)
    return out


def text_key(root, path, line):
    try:
        src = (Path(root) / path).read_text(errors="replace").splitlines()[line - 1]
    except (OSError, IndexError):
        return None
    return "text:" + hashlib.sha256(src.strip().encode()).hexdigest()[:16]


def results(sarif, root):
    """Yield (rule, path, line, fingerprint, level) per SARIF result."""
    for run in json.loads(Path(sarif).read_text())["runs"]:
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
        for r in run.get("results", []):
            rid = r["ruleId"]
            loc = r["locations"][0]["physicalLocation"]
            path = loc["artifactLocation"]["uri"]
            line = loc.get("region", {}).get("startLine", 0)
            fp = (r.get("partialFingerprints") or {}).get("primaryLocationLineHash") or text_key(root, path, line)
            level = r.get("level") or rules.get(rid, {}).get("defaultConfiguration", {}).get("level", "warning")
            yield rid, path, line, fp, level


def check(sarif, triage, lang, root="."):
    """Return (exit code, report lines)."""
    dismissed = rows(triage)
    seen = set()
    count, errors, out = collections.Counter(), [], []
    for rid, path, line, fp, level in results(sarif, root):
        key = (rid, path, fp)
        gone = fp is not None and key in dismissed
        if gone:
            seen.add(key)
        count[(rid, level, "dismissed" if gone else "open")] += 1
        if level == "error" and not gone:
            errors.append(f"ERROR {rid} {path}:{line} {fp}")
    stale = [f"STALE row (triage.md line {n[0]}): {k[0]} {k[1]} {k[2]}" for k, n in sorted(dismissed.items())
             if k[0].startswith(lang + "/") and k not in seen]
    out.append(f"codeql {lang}: {sum(count.values())} results")
    out += [f"{n:6} {level:7} {state:9} {rid}" for (rid, level, state), n in sorted(count.items())]
    return (1 if errors or stale else 0), out, errors + stale


def digest(sarif, root="."):
    lines = sorted(f"{rid}\t{path}\t{line}\t{fp or ''}\n" for rid, path, line, fp, _ in results(sarif, root))
    return hashlib.sha256("".join(lines).encode()).hexdigest(), len(lines)


def main(argv):
    if len(argv) == 2 and argv[0] == "--digest":
        print("%s %d" % digest(argv[1]))
        return 0
    root = "."
    if "--root" in argv:
        i = argv.index("--root")
        root = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    rc, out, problems = check(*argv, root=root)
    print("\n".join(out))
    for p in problems:
        print(p, file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
