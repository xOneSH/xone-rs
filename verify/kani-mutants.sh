#!/usr/bin/env bash
# Shows each new Kani harness can fail: applies one mutant from verify/kani-mutants.tsv at a time to the tree,
# runs the harness that guards it (it must FAIL), and restores the file. Usage: verify/kani-mutants.sh
set -u
cd "$(dirname "$0")/.."
rc=0
while IFS=$'\t' read -r crate file from to harness; do
  [[ -z "$crate" || "$crate" == \#* ]] && continue
  cp "$file" "$file.orig"
  python3 - "$file" "$from" "$to" <<'PY' || { echo "FAIL mutant text not found in $file: $from"; mv "$file.orig" "$file"; rc=1; continue; }
import sys
p, a, b = sys.argv[1], sys.argv[2].replace('\\n', '\n'), sys.argv[3].replace('\\n', '\n')
s = open(p).read()
if a not in s: sys.exit(1)
open(p, 'w').write(s.replace(a, b, 1))
PY
  out=$(cargo kani -p "$crate" -Z stubbing -Z unstable-options --harness-timeout "${KANI_TIMEOUT:-20m}" --exact --harness "$harness" 2>&1)
  mv "$file.orig" "$file"
  if grep -q "VERIFICATION:- FAILED" <<<"$out" && ! grep -q "CBMC failed" <<<"$out"; then
    echo "ok   $harness fails on: $to"
  else
    echo "FAIL $harness did not fail on: $to"; rc=1
  fi
done <verify/kani-mutants.tsv
exit $rc
