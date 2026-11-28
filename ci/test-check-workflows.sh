#!/usr/bin/env bash
# The failing fixture of ci/check-workflows.sh (GAP-1257, #2965): template injection must fail it.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v zizmor >/dev/null || { echo "test-check-workflows: zizmor not installed, skipped" >&2; exit 0; }
if WORKFLOWS=ci/tests/workflows ci/check-workflows.sh >/dev/null 2>&1; then
  echo "test-check-workflows: FAIL (the injection fixture passed)" >&2; exit 1
fi
echo "test-check-workflows: PASS"
