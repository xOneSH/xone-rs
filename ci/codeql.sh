#!/usr/bin/env bash
# CodeQL data-flow pass (GAP-1258, #2969): Rust (build mode none) and the GitHub workflows, with the
# security-extended suites. SARIF goes to target/codeql/; a count per rule is printed. Exit 1 on an
# error-level result that docs/security/codeql-triage.md does not dismiss.
#
#   ci/codeql.sh              (bundle cached in ${CODEQL_CACHE:-$HOME/.cache/xone-codeql})
#
# Env: CODEQL (a codeql binary to use instead of the pinned bundle), CODEQL_THREADS (default 0 = all), CODEQL_RAM (MB, default 6000), CODEQL_LANGS (default "rust actions").
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=2.27.6
SHA256=89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d
cache="${CODEQL_CACHE:-$HOME/.cache/xone-codeql}"
cq="${CODEQL:-$cache/$VERSION/codeql/codeql}"
if [ ! -x "$cq" ]; then
  mkdir -p "$cache/$VERSION"
  tgz="$cache/$VERSION/bundle.tar.gz"
  curl -fsSL -o "$tgz" "https://github.com/github/codeql-action/releases/download/codeql-bundle-v$VERSION/codeql-bundle-linux64.tar.gz"
  echo "$SHA256  $tgz" | sha256sum -c --quiet
  tar xzf "$tgz" -C "$cache/$VERSION" && rm -f "$tgz"
fi
out="${CARGO_TARGET_DIR:-target}/codeql"
mkdir -p "$out"
threads="${CODEQL_THREADS:-0}"
ram="${CODEQL_RAM:-6000}"
fail=0
for lang in ${CODEQL_LANGS:-rust actions}; do
  db="$out/db-$lang"
  rm -rf "$db"
  "$cq" database create "$db" --language="$lang" --build-mode=none --source-root=. \
    --threads="$threads" --ram="$ram" --overwrite >"$out/create-$lang.log" 2>&1 \
    || { echo "codeql: database $lang failed, see $out/create-$lang.log" >&2; exit 1; }
  "$cq" database analyze "$db" "codeql/$lang-queries:codeql-suites/$lang-security-extended.qls" \
    --format=sarif-latest --output="$out/$lang.sarif" --threads="$threads" --ram="$ram" >"$out/analyze-$lang.log" 2>&1 \
    || { echo "codeql: analyze $lang failed, see $out/analyze-$lang.log" >&2; exit 1; }
  python3 -I - "$out/$lang.sarif" docs/security/codeql-triage.md "$lang" <<'PY' || fail=1
import collections, json, re, sys
sarif, triage, lang = sys.argv[1:]
# dismissed rows: | rule | path:line | reason |
dismissed = set()
for row in open(triage):
    m = re.match(r"\|\s*`?([\w/.-]+)`?\s*\|\s*`?([^|`]+?)`?\s*\|", row)
    if m and "/" in m.group(1):
        dismissed.add((m.group(1), m.group(2).strip()))
count, errors = collections.Counter(), []
for run in json.load(open(sarif))["runs"]:
    rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
    for r in run.get("results", []):
        rid = r["ruleId"]
        loc = r["locations"][0]["physicalLocation"]
        where = f'{loc["artifactLocation"]["uri"]}:{loc.get("region", {}).get("startLine", 0)}'
        level = r.get("level") or rules.get(rid, {}).get("defaultConfiguration", {}).get("level", "warning")
        gone = (rid, where) in dismissed
        count[(rid, level, "dismissed" if gone else "open")] += 1
        if level == "error" and not gone:
            errors.append(f"{rid} {where}")
print(f"codeql {lang}: {sum(count.values())} results")
for (rid, level, state), n in sorted(count.items()):
    print(f"{n:6} {level:7} {state:9} {rid}")
for e in errors:
    print(f"ERROR {e}", file=sys.stderr)
sys.exit(1 if errors else 0)
PY
done
[ "$fail" = 0 ] && echo "codeql: PASS"
exit "$fail"
