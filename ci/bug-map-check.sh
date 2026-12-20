#!/usr/bin/env bash
# Bug-to-test map gate (docs/plans/bug-map.tsv). A grep, not `cargo test -- --list`, so it needs no build.
#  - Column 4 lists `path::fn_name` entries (comma separated); each must have `fn fn_name` in that file.
#  - Column 8 (revert_check) is free text. Every test it names after `CAUGHT` must resolve: `path::fn`
#    (file holds `fn fn`), `crate::fn` (a file of that crate holds `fn fn`, e.g. `xone-sync::fn`) and
#    a bare `path.rs` (the file exists). `PROPERTY` in the text is dropped before this step.
#  - Column 9 (level) is one of property, example, crash, fixture, none, retired. `property` needs a
#    CAUGHT text that names `PROPERTY`; `none` and `retired` must not claim CAUGHT.
#  - The map file must exist, and no unit may appear twice in column 1 (callers skip the gate when
#    the map is absent, as in the public snapshot).
# A failure names the row. The last line prints the row, test and property counts.
set -euo pipefail
cd "$(dirname "$0")/.."
map=${1:-docs/plans/bug-map.tsv}
fail=0 n=0 rows=0 props=0
bad() { echo "$unit: $*"; fail=1; }
[ -f "$map" ] || { echo "bug-map: $map does not exist"; exit 1; }
dups=$(tail -n +2 "$map" | cut -f1 | sort | uniq -d)
for unit in $dups; do bad "duplicate unit"; done
# resolves one `X::fn` or `X.rs` token; X is a file path or a crate name
resolves() {
  local x=${1%%::*} f=""
  [ "$x" != "$1" ] && f=${1##*::}
  if [[ $x == */* || $x == *.rs ]]; then
    [ -n "$f" ] && { grep -qE "fn ${f}\b" "$x" 2>/dev/null; return; }
    [ -f "$x" ]; return
  fi
  grep -rqE "fn ${f}\b" "crates/$x" "bin/$x" 2>/dev/null
}
while IFS=$'\t' read -r unit _sha _status tests _gone _group _title check level extra; do
  rows=$((rows + 1))
  [ -z "${extra:-}" ] || bad "more than 9 columns"
  case "${level:-}" in
    property | example | crash | fixture | none | retired) ;;
    *) bad "level '${level:-}' is not one of property, example, crash, fixture, none, retired" ;;
  esac
  caught=0; [[ $check == *CAUGHT* ]] && caught=1
  case "${level:-}" in
    property) if [ $caught = 1 ] && [[ $check == *PROPERTY* ]]; then props=$((props + 1))
      else bad "level property needs a CAUGHT by PROPERTY revert_check"; fi ;;
    none | retired) [ $caught = 0 ] || bad "level ${level} but revert_check says CAUGHT" ;;
  esac
  if [ "$tests" != "-" ]; then
    IFS=, read -ra list <<<"$tests"
    for t in "${list[@]}"; do
      n=$((n + 1))
      grep -qE "fn ${t##*::}\b" "${t%%::*}" 2>/dev/null || bad "missing $t"
    done
  fi
  [ $caught = 1 ] || continue
  while read -r t; do
    [ -n "$t" ] || continue
    n=$((n + 1))
    resolves "$t" || bad "revert_check names $t, which does not resolve"
  done < <(grep -oE 'CAUGHT[^;)]*|(row|flip) in [^;)]*' <<<"$check" | grep -oE '[A-Za-z0-9_./-]+(::[A-Za-z0-9_]+|\.rs)' | sed -E 's/^(\.|\/)+//' | sort -u)
# `read` with a tab IFS merges empty fields, so an empty one becomes `-` first
done < <(awk -F '\t' 'BEGIN { OFS = FS } NR > 1 {
  for (i = 1; i <= NF; i++) if ($i == "") $i = "-"
  print
}' "$map")
echo "bug-map: $n tests checked, $rows rows, property: $props of $rows"
[ $fail = 0 ] || echo "bug-map: a renamed test: put its new path::fn in the row ($map); a deleted one: drop it from the row, or set the row level to retired"
exit $fail
