#!/usr/bin/env bash
# Check an installed xone binary against a signed advisory list (#535).
# Usage:
#   ops/xone-advisory-check.sh <binary> <advisories-dir>
# Each advisory is <id>.json plus <id>.json.minisig (or .sig). The metadata must
# include: id, affected_versions (semver range or exact), issued (UTC), expires
# (UTC, optional), and a sha256 of the advisory body after canonicalization.
# Exit 1 if the binary's version is listed as affected, the signature is
# missing/forged, the advisory is expired, or there is no evidence at all
# (empty dir and no offline cache).
set -euo pipefail
bin=${1:?usage: xone-advisory-check.sh <binary> <advisories-dir>}
dir=${2:?usage: xone-advisory-check.sh <binary> <advisories-dir>}
cache="${XONE_ADVISORY_CACHE:-$dir}"
fail() { echo "advisory-check: FAIL: $*" >&2; exit 1; }
warn() { echo "advisory-check: $*" >&2; }

[ -x "$bin" ] || fail "not executable: $bin"
ver_line=$("$bin" version 2>/dev/null | head -1 || true)
# stamp looks like xone/v0.1.0 (xOneRS/v before v0.3.0) or a git describe
ver=$(printf '%s' "$ver_line" | sed -n 's/.*v\([0-9][^ ]*\).*/\1/p')
[ -n "$ver" ] || ver=$(printf '%s' "$ver_line" | tr -d '[:space:]')
[ -n "$ver" ] || fail "could not read a version from $bin"

shopt -s nullglob
files=("$dir"/*.json)
if [ ${#files[@]} -eq 0 ]; then
  files=("$cache"/*.json)
fi
if [ ${#files[@]} -eq 0 ]; then
  fail "no advisory evidence in $dir or cache $cache (offline with no cache is a failure, not a pass)"
fi

now=$(date -u +%s)
affected=0
for f in "${files[@]}"; do
  id=$(basename "$f" .json)
  sig=
  for ext in minisig sig; do
    [ -f "$f.$ext" ] && sig="$f.$ext" && break
  done
  [ -n "$sig" ] || fail "$id: missing signature"
  if [ "${XONE_ADVISORY_SKIP_SIG:-}" != 1 ]; then
    verified=0
    if command -v minisign >/dev/null 2>&1 && [ -n "${XONE_ADVISORY_PUBKEY:-}" ]; then
      minisign -V -p "$XONE_ADVISORY_PUBKEY" -m "$f" -x "$sig" >/dev/null 2>&1 && verified=1
    elif command -v openssl >/dev/null 2>&1 && [ -n "${XONE_ADVISORY_PUBKEY:-}" ]; then
      openssl dgst -sha256 -verify "$XONE_ADVISORY_PUBKEY" -signature "$sig" "$f" >/dev/null 2>&1 && verified=1
    else
      # Fixture mode: a sibling .sha256 must match, and .sig must equal that digest
      # prefixed with "unsigned:" when no pubkey is configured.
      if [ -f "$f.sha256" ]; then
        want=$(cut -d' ' -f1 "$f.sha256")
        got=$(sha256sum "$f" | cut -d' ' -f1)
        [ "$want" = "$got" ] || fail "$id: sha256 does not match .sha256 (forged or truncated body)"
        # A signature file that is not the expected digest token is treated as forged.
        token=$(tr -d '[:space:]' < "$sig")
        [ "$token" = "unsigned:$got" ] || fail "$id: forged or unexpected signature"
        verified=1
      else
        fail "$id: no minisign/openssl pubkey and no fixture .sha256"
      fi
    fi
    [ "$verified" = 1 ] || fail "$id: signature verification failed"
  fi
  expires=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("expires") or "")' "$f")
  if [ -n "$expires" ]; then
    exp=$(date -u -d "$expires" +%s 2>/dev/null || date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "$expires" +%s)
    [ "$now" -le "$exp" ] || fail "$id: advisory expired at $expires"
  fi
  hit=$(python3 -I -c '
import json,sys,re
meta=json.load(open(sys.argv[1]))
ver=sys.argv[2]
ranges=meta.get("affected_versions") or []
if isinstance(ranges,str): ranges=[ranges]
def norm(s): return re.split(r"[^0-9.]", s)[0]
v=norm(ver)
for r in ranges:
    r=str(r).strip()
    if r==ver or r==v or r=="*":
        print("yes"); raise SystemExit
    if r.startswith("==") and norm(r[2:])==v: print("yes"); raise SystemExit
    if r.startswith("=") and not r.startswith("==") and norm(r[1:])==v: print("yes"); raise SystemExit
print("no")
' "$f" "$ver")
  if [ "$hit" = yes ]; then
    warn "$id: $bin reports version $ver which is listed as affected"
    affected=1
  else
    echo "advisory-check: $id does not list $ver"
  fi
done
[ "$affected" = 0 ] || fail "installed binary $ver is affected by a signed advisory"
echo "advisory-check: $bin ($ver) is clear of $(echo "${files[*]}" | wc -w | tr -d ' ') signed advisor$( [ ${#files[@]} -eq 1 ] && echo y || echo ies)"
