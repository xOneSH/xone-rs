#!/usr/bin/env bash
# Reads GitHub's protection flag for main (#593). Exit 1 until it is on.
set -euo pipefail
repo="${1:-XDCIndia/xOneRS}"
branch="${2:-main}"
if ! command -v gh >/dev/null 2>&1; then
  echo "gh is required" >&2
  exit 2
fi
prot=$(gh api "repos/$repo/branches/$branch" --jq .protected 2>/dev/null || echo false)
if [ "$prot" != "true" ]; then
  echo "$repo/$branch: protected=$prot (want true). See docs/ops/branch-protection.md"
  exit 1
fi
echo "$repo/$branch: protected=true"
