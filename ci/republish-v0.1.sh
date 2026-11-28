#!/usr/bin/env bash
# Build and qualify musl static v0.1.x assets (#894). Does not upload the release.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:-v0.1.0}"
echo "republish-v0.1: working tree must be $tag (or a rebuild of that release)."
echo "current HEAD: $(git rev-parse --short HEAD) $(git describe --tags --always 2>/dev/null || true)"
ci/release.sh
shopt -s nullglob
arts=(dist/xone-*-linux-*-musl.tar.gz)
[ ${#arts[@]} -gt 0 ] || { echo "no musl tarballs in dist/" >&2; exit 1; }
mkdir -p dist
ci/qualify-artifact.sh qualify dist/v0.1-ledger.txt "${arts[@]}"
echo "qualified into dist/v0.1-ledger.txt"
echo "next (human): sign SUMS if needed, then replace the $tag GitHub release assets."
ls -l "${arts[@]}" dist/*SHA256SUMS* dist/*.sig dist/*sbom* 2>/dev/null || true
