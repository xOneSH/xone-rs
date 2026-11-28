#!/usr/bin/env bash
# Fail if two tracked paths differ only by case. Those collide on a
# case-insensitive volume (a default macOS checkout) and leave the tree dirty.
# Usage: ci/check-case-paths.sh [git-dir]. Exit 1 with the colliding paths.
set -euo pipefail
root=$(cd "${1:-$(dirname "$0")/..}" && pwd)
cd "$root"
# `git ls-files | sort -f | uniq -di` finds a group but prints only one name.
# List every spelling so the report is usable.
dups=$(git ls-files | awk '{ print tolower($0) "\t" $0 }' | sort | awk -F '\t' '
  $1 == prev {
    if (!seen) { print prevfile; seen = 1 }
    print $2
    next
  }
  { prev = $1; prevfile = $2; seen = 0 }
')
if [ -n "$dups" ]; then
  echo "check-case-paths: tracked paths that differ only by case:" >&2
  printf '%s\n' "$dups" >&2
  exit 1
fi
