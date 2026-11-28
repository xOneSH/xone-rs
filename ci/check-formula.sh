#!/usr/bin/env bash
# The Homebrew formula (issue #1014) is valid Ruby, pins a 64-digit sha256, fetches nothing at install time
# but the one pinned file, and names the licence of Cargo.toml. Usage: ci/check-formula.sh [formula.rb]
set -euo pipefail
cd "$(dirname "$0")/.."
f="${1:-ops/packaging/homebrew/xone.rb}"
fail=0
bad() { echo "FAIL: $*"; fail=1; }
ruby -c "$f" >/dev/null || bad "not valid Ruby"
grep -Eq '^\s*sha256 "[0-9a-f]{64}"' "$f" || bad "no pinned 64-digit sha256"
grep -q 'no_check' "$f" && bad "sha256 :no_check"
grep -v '^\s*#' "$f" | grep -Eq 'rustup|curl|wget|system "(sh|bash)"' && bad "fetches or runs remote content at install time"
lic=$(sed -n 's/^license = "\(.*\)"/\1/p' Cargo.toml | head -1)
grep -q "license \"$lic\"" "$f" || bad "license is not $lic (Cargo.toml)"
grep -q 'xone --version' "$f" || bad "no test of xone --version"
[ "$fail" -eq 0 ] && echo "check-formula: PASS" || { echo "check-formula: FAIL"; exit 1; }
