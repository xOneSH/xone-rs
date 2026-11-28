#!/usr/bin/env bash
# Fixtures: known-affected, forged signature, expired metadata, empty dir (#535).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
fix="$here/ci/fixtures/advisories"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
# A stub "binary" that prints a v0.1.0 stamp.
echo '#!/bin/sh
[ "$1" = version ] && echo "xone/v0.1.0" && exit 0
exit 1' > "$t/xone"
chmod +x "$t/xone"
chk="$here/ops/xone-advisory-check.sh"
fail=0
# empty dir is a failure
if "$chk" "$t/xone" "$t/empty" 2>"$t/e"; then echo "FAIL empty dir was a pass"; fail=1; else grep -q 'no advisory evidence' "$t/e" && echo "ok    empty dir fails"; fi
# known affected
if "$chk" "$t/xone" "$fix" 2>"$t/e"; then echo "FAIL affected 0.1.0 was a pass"; fail=1; else grep -q 'affected' "$t/e" && echo "ok    known-affected fails"; fi
# isolated expired
mkdir -p "$t/expired"
cp "$fix"/expired.json* "$t/expired/"
if "$chk" "$t/xone" "$t/expired" 2>"$t/e"; then echo "FAIL expired was a pass"; fail=1; else grep -q 'expired' "$t/e" && echo "ok    expired advisory fails"; fi
# isolated forged
mkdir -p "$t/forged"
cp "$fix"/forged.json* "$t/forged/"
if "$chk" "$t/xone" "$t/forged" 2>"$t/e"; then echo "FAIL forged was a pass"; fail=1; else grep -q 'forged\|signature\|sha256' "$t/e" && echo "ok    forged signature fails"; fi
# isolated clear advisory
mkdir -p "$t/ok"
cp "$fix"/ok.json* "$t/ok/"
if ! "$chk" "$t/xone" "$t/ok" >"$t/o" 2>"$t/e"; then echo "FAIL clear advisory failed"; cat "$t/e"; fail=1; else echo "ok    unmatched advisory passes"; fi
exit $fail
