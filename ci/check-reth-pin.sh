#!/usr/bin/env bash
# One reth pin (ADR-002 decision 3): the reth git source is named only in the root
# Cargo.toml [workspace.dependencies]; a member manifest uses `reth-*.workspace = true`, so a
# bump moves every user at once and cannot split the tree into two reth-network-peers copies.
# fuzz/ is not checked. Usage: ci/check-reth-pin.sh [root]
set -euo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$root"
fail=0
while IFS= read -r m; do
  case "$m" in ./Cargo.toml|./fuzz/*|./target/*|*/target/*) continue ;; esac
  if grep -nE 'paradigmxyz/reth' "$m" >/dev/null; then
    grep -nE 'paradigmxyz/reth' "$m" | sed "s|^|check-reth-pin: $m:|" >&2
    fail=1
  fi
done < <(find . -name Cargo.toml -not -path '*/target/*' -not -path './.git/*' | sort)
# the root entry must stay in [workspace.dependencies]
if ! awk '/^\[/{s=$0} /paradigmxyz\/reth/ && s!="[workspace.dependencies]"{bad=1} END{exit bad}' Cargo.toml; then
  echo "check-reth-pin: ./Cargo.toml names reth outside [workspace.dependencies]" >&2
  fail=1
fi
[ "$fail" = 0 ] && echo "check-reth-pin: PASS" || { echo "check-reth-pin: FAIL (use reth-*.workspace = true)" >&2; exit 1; }
