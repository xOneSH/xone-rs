#!/usr/bin/env bash
# Bug-to-test map gate: every test named in docs/plans/bug-map.tsv still exists.
# Column 4 lists `path::fn_name` entries (comma separated); each must have `fn fn_name`
# in that file. A rename or deletion fails here and names the row. A grep, not
# `cargo test -- --list`, so it needs no build.
set -euo pipefail
cd "$(dirname "$0")/.."
map=${1:-docs/plans/bug-map.tsv}
fail=0 n=0
while IFS=$'\t' read -r unit _sha _status tests _rest; do
  [ "$tests" = "-" ] && continue
  IFS=, read -ra list <<<"$tests"
  for t in "${list[@]}"; do
    n=$((n + 1))
    grep -qE "fn ${t##*::}\b" "${t%%::*}" 2>/dev/null || { echo "$unit: missing $t"; fail=1; }
  done
done < <(tail -n +2 "$map")
echo "bug-map: $n tests checked, $(($(wc -l <"$map") - 1)) rows"
exit $fail
