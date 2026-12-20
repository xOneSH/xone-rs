#!/usr/bin/env bash
# el-diff.sh <base> <head> [--repo DIR]
# Compare git blob SHAs of the paths in el-facing-paths.txt between two Lighthouse commits or refs.
# Exit 0: every path identical. Exit 1: at least one path differs (listed). Exit 2: usage or git error.
# DIR is a Lighthouse clone (a blobless bare clone is enough: only trees are read).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=${LH_REPO:-}
args=()
while [ $# -gt 0 ]; do
  case $1 in
    --repo) repo=$2; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
[ ${#args[@]} -eq 2 ] || { echo "usage: el-diff.sh <base> <head> [--repo DIR]" >&2; exit 2; }
[ -n "$repo" ] || { echo "el-diff.sh: set --repo DIR or LH_REPO" >&2; exit 2; }
base=${args[0]} head=${args[1]}
git -C "$repo" rev-parse --verify -q "$base^{commit}" >/dev/null || { echo "el-diff.sh: unknown base $base" >&2; exit 2; }
git -C "$repo" rev-parse --verify -q "$head^{commit}" >/dev/null || { echo "el-diff.sh: unknown head $head" >&2; exit 2; }
total=0 differ=0
while IFS= read -r p; do
  [ -n "$p" ] || continue
  total=$((total + 1))
  b=$(git -C "$repo" rev-parse -q --verify "$base:$p" 2>/dev/null || echo absent)
  h=$(git -C "$repo" rev-parse -q --verify "$head:$p" 2>/dev/null || echo absent)
  if [ "$b" != "$h" ]; then
    differ=$((differ + 1))
    echo "DIFF $p ${b:0:10} ${h:0:10}"
  fi
done < "$here/el-facing-paths.txt"
echo "el-diff: $total paths, $differ differ ($(git -C "$repo" rev-parse --short=8 "$base^{commit}") -> $(git -C "$repo" rev-parse --short=8 "$head^{commit}"))"
[ "$differ" -eq 0 ]
