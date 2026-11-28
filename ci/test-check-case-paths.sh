#!/usr/bin/env bash
# Failing fixture of ci/check-case-paths.sh: two paths that differ only by case.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
# The real tree must be clean.
if ! "$here/ci/check-case-paths.sh" "$here" >/dev/null; then
  echo "FAIL  current tree has case-colliding paths"; exit 1
fi
echo "ok    current tree is clean"
git init -q "$t"
git -C "$t" checkout -q -b main
# Two blobs whose names collide on a case-insensitive volume.
printf 'a\n' > "$t/Foo.txt"
# Write the second name through git so a case-insensitive filesystem still
# records both index entries.
git -C "$t" add Foo.txt
printf 'b\n' | git -C "$t" hash-object -w --stdin > "$t/.blob"
blob=$(cat "$t/.blob")
git -C "$t" update-index --add --cacheinfo 100644,"$blob",foo.txt
if "$here/ci/check-case-paths.sh" "$t" >/dev/null 2>"$t/err"; then
  echo "FAIL  colliding fixture passed"; exit 1
fi
grep -q 'Foo.txt' "$t/err" && grep -q 'foo.txt' "$t/err" || {
  echo "FAIL  error did not name both paths"; cat "$t/err"; exit 1
}
echo "ok    colliding fixture is rejected"
