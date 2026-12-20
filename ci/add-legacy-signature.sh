#!/usr/bin/env bash
# Make a dist/ a bridge release: nodes that only trust the first release key (v0.2.13 and earlier) can
# still `xone upgrade` to it. The first key's holder signs SHA256SUMS of the finished dist/:
#
#   minisign -S -s <first key secret> -m dist/SHA256SUMS -x legacy.minisig -t "xone v<ver> SHA256SUMS"
#   ci/add-legacy-signature.sh [dist] legacy.minisig
#
# SHA256SUMS.minisig (by the primary key, written by ci/release.sh) becomes SHA256SUMS.v2.minisig and
# legacy.minisig becomes SHA256SUMS.minisig. xone upgrade accepts a signature by either pinned key, but
# ci/publish.sh checks one pinned key by id and refuses a SHA256SUMS.v2.minisig, so a dist/ made here is not
# published by it unless publish.sh is changed on purpose. Nothing is signed here and no secret is read;
# nothing is uploaded.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "add-legacy-signature: $*" >&2; exit 1; }
if [ $# -eq 2 ]; then DIST=$1; LEG=$2; elif [ $# -eq 1 ]; then DIST=${XONE_DIST:-dist}; LEG=$1; else die "usage: ci/add-legacy-signature.sh [dist] legacy.minisig"; fi
command -v minisign >/dev/null 2>&1 || die "minisign is not on PATH"
primary=keys/xone-release.minisign.pub
first=keys/xone-release-2026-v1.minisign.pub
[ -f "$primary" ] && [ -f "$first" ] || die "$primary or $first is missing"
[ -f "$DIST/SHA256SUMS" ] && [ -f "$DIST/SHA256SUMS.minisig" ] || die "$DIST needs SHA256SUMS and the primary SHA256SUMS.minisig"
[ ! -e "$DIST/SHA256SUMS.v2.minisig" ] || die "$DIST already has SHA256SUMS.v2.minisig"
[ -f "$LEG" ] || die "$LEG does not exist"
minisign -V -q -p "$primary" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" >/dev/null 2>&1 || die "SHA256SUMS.minisig is not by the primary key"
minisign -V -q -p "$first" -m "$DIST/SHA256SUMS" -x "$LEG" >/dev/null 2>&1 || die "$LEG is not a signature of this SHA256SUMS by the first key"
mv "$DIST/SHA256SUMS.minisig" "$DIST/SHA256SUMS.v2.minisig"
cp "$LEG" "$DIST/SHA256SUMS.minisig"
echo "add-legacy-signature: SHA256SUMS.minisig is by the first key, SHA256SUMS.v2.minisig by the primary key"
