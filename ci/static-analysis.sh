#!/usr/bin/env bash
# One-command static analysis pass (XOR-AUD-03, #2116). Prints a per-lint count of
# `clippy::pedantic` on the whole workspace, then runs cargo-audit, cargo-deny and the
# unsafe inventory. Needs cargo-audit and cargo-deny on PATH. Exit 1 on an advisory or a deny.
#
#   ci/static-analysis.sh [--codeql] [path/to/xone-binary]    (the binary adds `cargo audit bin`;
#   --codeql also runs ci/codeql.sh, GAP-1258 #2969)
set -euo pipefail
cd "$(dirname "$0")/.."
codeql=0
if [ "${1:-}" = --codeql ]; then codeql=1; shift; fi
out=$(mktemp); trap 'rm -f "$out"' EXIT
cargo clippy --workspace --all-targets --locked --message-format=json -- -W clippy::pedantic >"$out" 2>/dev/null
python3 -I - "$out" <<'PY'
import collections, json, sys
seen, count = set(), collections.Counter()
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-message":
        continue
    d = m["message"]
    code = (d.get("code") or {}).get("code") or ""
    spans = [s for s in d["spans"] if s["is_primary"]]
    if not code.startswith("clippy::") or not spans:
        continue
    s = spans[0]
    key = (code, s["file_name"], s["line_start"], s["column_start"])
    if key not in seen:
        seen.add(key)
        count[code] += 1
print(f"pedantic: {len(seen)} distinct sites")
for code, n in count.most_common():
    print(f"{n:6} {code}")
PY
cargo audit --deny warnings
cargo deny --locked check
[ -z "${1:-}" ] || cargo audit bin "$1"
fresh=$(mktemp); trap 'rm -f "$out" "$fresh"' EXIT
bash ci/unsafe-audit.sh >"$fresh"
python3 -I ci/unsafe-audit-drift.py "$fresh" docs/assurance/unsafe-ffi-audit-2026-11-11.md
[ "$codeql" = 0 ] || ci/codeql.sh
