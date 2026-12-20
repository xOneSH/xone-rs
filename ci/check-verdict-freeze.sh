#!/usr/bin/env bash
# Verdict-freeze check (docs/pq/implementations.md section 7b). Reads only; no cargo build.
#   (a) every version Cargo.lock holds for a covered crate equals its line in ci/verdict-freeze.lock,
#       so a bump (also a lockfile-only bump, also of the native secp256k1-sys) cannot land unseen.
#       A git package is "version@resolved-commit", so a revision change fails while the version stays.
#   (b) every Cargo.toml in the tree that declares ml-dsa, fips204, fips205, sha3, fn-dsa or slh-dsa
#       pins it exactly ("=x.y.z")
#   (c) the "# pin" lines of labs/pq/testdata/verdict-freeze/verdicts.tsv equal the record, so the
#       lab verdict run (labs/pq/tests/verdict_freeze.rs) is of the locked version
# secp256k1 and k256 stay ranges in the workspace Cargo.toml; (a) covers them through the lockfile.
#   ci/check-verdict-freeze.sh            (ROOT, LOCK, RECORD and VERDICTS override the paths, for tests)
set -euo pipefail
root=${ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
lock=${LOCK:-$root/Cargo.lock}
record=${RECORD:-$root/ci/verdict-freeze.lock}
verdicts=${VERDICTS:-$root/labs/pq/testdata/verdict-freeze/verdicts.tsv}
fail=0

# name -> "v1 v2 ..." (sorted) of every [[package]] in the lockfile.
# A git source appends @ and the resolved commit (the lockfile source fragment).
locked() {
  awk -v n="$1" '
    function flush() {
      if (name == n && ver != "") {
        if (rev != "") print ver "@" rev
        else print ver
      }
      name = ""; ver = ""; rev = ""
    }
    $0 == "[[package]]" { flush(); next }
    $0 ~ /^name = / {
      name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name); next
    }
    $0 ~ /^version = / {
      ver = $0; sub(/^version = "/, "", ver); sub(/"$/, "", ver); next
    }
    $0 ~ /^source = / && index($0, "git+") {
      src = $0
      if (index(src, "#") > 0) { sub(/^.*#/, "", src); sub(/".*$/, "", src); rev = src }
      next
    }
    END { flush() }
  ' "$lock" | sort -V | tr '\n' ' ' | sed 's/ $//'
}

while read -r crate want; do
  case "$crate" in ''|'#'*) continue ;; esac
  got=$(locked "$crate")
  if [ "$got" != "$want" ]; then
    echo "FAIL (a): $crate is $got in Cargo.lock, the verdict-freeze record says $want"
    echo "          a version change of a consensus verify library is a consensus change: run the vector sets"
    echo "          old and new, record the result in docs/pq/implementations.md 7b, then update ci/verdict-freeze.lock"
    fail=1
  fi
done < "$record"
[ "$fail" -eq 0 ] && echo "ok   (a) Cargo.lock versions of the covered crates equal ci/verdict-freeze.lock"

decl=$(
  cd "$root" || exit
  git ls-files -z -- '*Cargo.toml' | xargs -0 awk '
    /^(ml-dsa|fips204|fips205|sha3|fn-dsa|slh-dsa)[[:space:]]*=/ {
      print FILENAME ":" FNR ":" $0
    }
  ' /dev/null
)
loose=$(grep -vE '"=[0-9]' <<<"$decl" || true)
if [ -z "$decl" ]; then
  echo "FAIL (b): no Cargo.toml declares ml-dsa, fips204, fips205, sha3, fn-dsa or slh-dsa; the check read nothing"; fail=1
elif [ -n "$loose" ]; then
  echo "FAIL (b): a covered crate without an exact pin:"; echo "$loose"; fail=1
else
  echo "ok   (b) ml-dsa, fips204, fips205, sha3, fn-dsa and slh-dsa are exact-pinned in every Cargo.toml ($(wc -l <<<"$decl") declarations)"
fi

pins_ok=1
while read -r _ _ crate ver; do
  want=$(awk -v c="$crate" '$1==c { print $2 }' "$record")
  if [ "$ver" != "$want" ]; then
    echo "FAIL (c): verdicts.tsv pins $crate $ver, the record says $want"; fail=1; pins_ok=0
  fi
done < <(grep '^# pin ' "$verdicts")
[ "$pins_ok" -eq 1 ] && echo "ok   (c) the lab verdict record is of the locked versions"

if [ "$fail" -ne 0 ]; then echo "check-verdict-freeze: FAIL"; exit 1; fi
echo "check-verdict-freeze: PASS"
