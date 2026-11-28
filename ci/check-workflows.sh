#!/usr/bin/env bash
# Workflow hygiene (XOR-AUD-10, #2123): every `uses:` is pinned to a full commit hash (a tag can move)
# and every workflow sets a `permissions:` block (the repository default may be read-write).
# GAP-1257 (#2965): actionlint (with shellcheck at error level) and zizmor (medium and above, rule
# config in .github/zizmor.yml). A tool that is not installed is skipped with a message; its pinned
# version is below. WORKFLOWS=<dir> checks another directory (ci/test-check-workflows.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
ACTIONLINT_VERSION=1.7.7
ZIZMOR_VERSION=1.33.1
dir="${WORKFLOWS:-.github/workflows}"
fail=0
while IFS= read -r line; do
  echo "unpinned action: $line" >&2; fail=1
done < <(grep -nE '^\s*(-\s*)?uses:' "$dir"/*.yml | grep -vE 'uses:\s*[^@ ]+@[0-9a-f]{40}(\s|$)' || true)
for f in "$dir"/*.yml; do
  grep -qE '^permissions:' "$f" || { echo "$f: no top-level permissions block" >&2; fail=1; }
done
if command -v actionlint >/dev/null; then
  have=$(actionlint -version | head -1)
  [ "$have" = "$ACTIONLINT_VERSION" ] || echo "check-workflows: actionlint $have, pinned $ACTIONLINT_VERSION" >&2
  SHELLCHECK_OPTS="${SHELLCHECK_OPTS:--S error}" actionlint "$dir"/*.yml || fail=1
else
  echo "check-workflows: actionlint not installed, skipped (pinned $ACTIONLINT_VERSION; see CONTRIBUTING.md)" >&2
fi
if command -v zizmor >/dev/null; then
  have=$(zizmor --version | awk '{print $2}')
  [ "$have" = "$ZIZMOR_VERSION" ] || echo "check-workflows: zizmor $have, pinned $ZIZMOR_VERSION" >&2
  zizmor --offline --no-progress --config .github/zizmor.yml --min-severity medium "$dir" || fail=1
else
  echo "check-workflows: zizmor not installed, skipped (pinned $ZIZMOR_VERSION; see CONTRIBUTING.md)" >&2
fi
[ "$fail" = 0 ] && echo "check-workflows: PASS"
exit "$fail"
