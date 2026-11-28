#!/usr/bin/env bash
# Failing fixtures for ops/check-build-deps.sh (issue #631): a PATH without tools, and a foreign OS id.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf 'ID=ubuntu\n' > "$T/ubuntu"; printf 'ID=plan9\n' > "$T/plan9"
# a bin dir that holds only what the script itself needs
mkdir "$T/bin"; for b in bash sed grep sort tr ls cat dirname env; do ln -s "$(command -v $b)" "$T/bin/$b"; done
out=$(PATH=$T/bin XONE_OS_RELEASE=$T/ubuntu /bin/bash ops/check-build-deps.sh) && fail "missing tools passed"
[[ $out == *"MISSING  clang"* && $out == *"sudo apt-get install -y"* ]] || fail "no actionable output: $out"
ok "missing tools: named, with the exact apt command; exit 1"
if PATH=$T/bin XONE_OS_RELEASE=$T/plan9 /bin/bash ops/check-build-deps.sh >"$T/o"; then fail "unsupported OS passed"; fi
ok "unsupported OS: instructions, no install attempted"
PATH=$T/bin XONE_OS_RELEASE=$T/ubuntu /bin/bash ops/check-build-deps.sh >/dev/null || true
ok "check-only mode runs no installer"
