#!/usr/bin/env bash
# TLC over every model in models.tsv, then every mutant in mutants.tsv (each must break its rule).
# Needs Java 11+ and tla2tools.jar: JAVA and TLA2TOOLS, or verify/setup.sh puts them in ~/.cache/xone-verify.
# Usage: verify/tla/run.sh [model-name]   Exit 0 when every model gives its expected result.
set -u
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$here/models.tsv" ] || { echo "TLA+ models: skipped, verify/tla/models.tsv is not in this tree"; exit 0; }
cache=${XONE_VERIFY_CACHE:-$HOME/.cache/xone-verify}
JAVA=${JAVA:-$(ls -d "$cache"/jdk*/bin/java 2>/dev/null | head -1)}
TLA2TOOLS=${TLA2TOOLS:-$cache/tla2tools.jar}
[ -x "${JAVA:-}" ] && [ -f "$TLA2TOOLS" ] || { echo "no Java or tla2tools.jar: run verify/setup.sh"; exit 2; }
only=${1:-}
rc=0
tlc() { # dir model cfg -> prints the broken rule or "pass"
  local out
  out=$(cd "$1" && "$JAVA" -XX:+UseParallelGC -cp "$TLA2TOOLS" tlc2.TLC -workers 2 -deadlock -config "$3.cfg" "$2.tla" 2>&1)
  if grep -q "states found" <<<"$out" && ! grep -qE "^Error:" <<<"$out"; then echo pass; return; fi
  local rule
  rule=$(grep -oE "(Invariant|Action property|Temporal properties?) [A-Za-z0-9_]+ (is|was) violated|property [A-Za-z0-9_]+ failed" <<<"$out" | head -1 | awk '{for(i=1;i<=NF;i++) if($i ~ /^[A-Z][A-Za-z0-9_]+$/ && $i != "Invariant" && $i != "Action" && $i != "Temporal") {print $i; exit}}')
  [ -n "$rule" ] && echo "fail:$rule" || { echo "error"; grep -E "^Error" <<<"$out" | head -3 >&2; }
}
while IFS=$'\t' read -r model cfg expect note; do
  [[ -z "$model" || "$model" == \#* ]] && continue
  [[ -n "$only" && "$only" != "$model" ]] && continue
  d=$(mktemp -d); cp "$here/$model.tla" "$here/$cfg.cfg" "$d/"
  got=$(tlc "$d" "$model" "$cfg"); rm -rf "$d"
  [ "$got" = "$expect" ] && s=ok || { s=FAIL; rc=1; }
  printf '%-4s %-15s %-22s want %-32s got %s  (%s)\n' "$s" "$model" "$cfg" "$expect" "$got" "$note"
done <"$here/models.tsv"
while IFS=$'\t' read -r model cfg from to rule; do
  [[ -z "$model" || "$model" == \#* ]] && continue
  [[ -n "$only" && "$only" != "$model" ]] && continue
  d=$(mktemp -d); cp "$here/$model.tla" "$here/$cfg.cfg" "$d/"
  python3 - "$d/$model.tla" "$from" "$to" <<'PY' || { echo "FAIL mutant text not found: $from"; rc=1; rm -rf "$d"; continue; }
import sys
p, a, b = sys.argv[1], sys.argv[2].replace('\\n', '\n'), sys.argv[3].replace('\\n', '\n')
s = open(p).read()
if a not in s: sys.exit(1)
open(p, 'w').write(s.replace(a, b, 1))
PY
  got=$(tlc "$d" "$model" "$cfg"); rm -rf "$d"
  [ "$got" = "fail:$rule" ] && s=ok || { s=FAIL; rc=1; }
  printf '%-4s mutant %-15s %-40s must break %-28s got %s\n' "$s" "$model" "${to:0:40}" "$rule" "$got"
done <"$here/mutants.tsv"
exit $rc
