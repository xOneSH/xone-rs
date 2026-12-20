#!/usr/bin/env bash
# Proves ci/bug-map-check.sh fails on each bad row and passes a good map. Throwaway maps, no build.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
hdr=$'unit\tfixing_sha\tstatus\ttests\tgone_since_fix\tgroup\ttitle\trevert_check\tlevel'
t=ci/bug-map-check.sh
fail=0
row() { printf '%s\n%s\n' "$hdr" "$(printf 'I#1\tabc\ttest\t%s\t-\tP1\tt\t%s\t%s' "$1" "$2" "$3")" >"$work/m.tsv"; }
want() { # name, expected exit (0 or 1), grep text
  local out rc=0
  out=$(bash "$t" "$work/m.tsv" 2>&1) || rc=$?
  if [ "$rc" = "$2" ] && { [ -z "${3:-}" ] || grep -qF -- "$3" <<<"$out"; }; then echo "ok    $1"
  else echo "FAIL  $1 (exit $rc): $out"; fail=1; fi
}
f=crates/xone-rpc-client/src/lib.rs
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by PROPERTY $f::a_well_formed_chunked_body_is_decoded)" property; want "good property row" 0 "property: 1 of 1"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by $f::a_well_formed_chunked_body_is_decoded)" example; want "example row is not counted" 0 "property: 0 of 1"
row - - none; want "none row with empty-ish check" 0
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by xone-rpc-client::a_well_formed_chunked_body_is_decoded)" example; want "crate::fn form resolves in the crate" 0
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by xone-sync::a_well_formed_chunked_body_is_decoded)" example
want "crate::fn of another crate does not resolve" 1 "does not resolve"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by $f::no_such_fn)" example; want "CAUGHT test that does not resolve" 1 "does not resolve"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by crates/none/missing.rs)" example; want "CAUGHT file that does not exist" 1 "does not resolve"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by crates/none/bogus.rs::nope); y (CAUGHT by $f::a_well_formed_chunked_body_is_decoded)" example; want "unresolved test in an earlier CAUGHT clause" 1 "does not resolve"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by $f::a_well_formed_chunked_body_is_decoded); row in crates/none/revert_mutants_gone.rs" example; want "missing row-in pointer file" 1 "does not resolve"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by $f::a_well_formed_chunked_body_is_decoded)" bogus; want "unknown level" 1 "level 'bogus'"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by $f::a_well_formed_chunked_body_is_decoded)" property; want "property without PROPERTY text" 1 "needs a CAUGHT by PROPERTY"
row "$f::a_well_formed_chunked_body_is_decoded" "x (CAUGHT by PROPERTY $f::a_well_formed_chunked_body_is_decoded)" none; want "none that claims CAUGHT" 1 "says CAUGHT"
row "$f::gone_fn" - example; want "column 4 test missing" 1 "missing"
printf '%s\n%s\n' "$hdr" "$(printf 'I#1\tabc\ttest\t-\t-\tP1\tt\t\tnone')" >"$work/m.tsv"; want "empty revert_check keeps its column" 0
printf '%s\n%s\n' "$hdr" "$(printf 'I#1\tabc\ttest\t-\t-\tP1\tt\t-')" >"$work/m.tsv"; want "row without level column" 1 "level ''"
printf '%s\n%s\n%s\n' "$hdr" "$(printf 'I#1\tabc\ttest\t-\t-\tP1\tt\t-\tnone')" "$(printf 'I#1\tdef\ttest\t-\t-\tP1\tu\t-\tnone')" >"$work/m.tsv"; want "duplicate unit" 1 "I#1: duplicate unit"
rm -f "$work/m.tsv"; want "missing map file" 1 "does not exist"
exit $fail
