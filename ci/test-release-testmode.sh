#!/usr/bin/env bash
# Test mode of ci/test-release.sh: XONE_RELEASE_TEST_MODE=1 ci/test-release.sh
#
# One dry-run release build (no second clone, no two-builder comparison) into the caller's CARGO_TARGET_DIR
# (the -pq binary into its pq subdirectory), plus the real refusal paths of ci/release.sh and ci/publish.sh,
# none of them stubbed:
#   1. release.sh remote check: a checkout with no remote and one with a private remote are refused
#   2. release.sh signing key id: the backup key id and an unpinned id are refused
#   3. the single build (XONE_RELEASE_TEST_MODE=1 with XONE_DRY_RUN=1 XONE_UNSIGNED=1): artifacts, SHA256SUMS,
#      provenance (with "xone:testMode": true), SBOM, CBOM, the -pq binary, the version stamp; nothing is
#      written into <checkout>/target; the output has TEST-MODE-NOT-FOR-RELEASE and DRY-RUN-NOT-FOR-RELEASE
#   4. release.sh refuses to reuse or sign that output; publish.sh refuses it as built (its dry-run or test-mode
#      marker), a re-summed, re-signed copy with only the test-mode marker for that marker, and one with neither
#      marker for the provenance flag xone:testMode
#   5. publish.sh on synthetic dists signed with throwaway keys: the public-commit check against a local bare
#      repository (found), a missing commit and an unreachable URL; a signature by another key; the backup key
#      id; the default key id with another key pinned; a trusted comment that names another commit
# Throwaway test keys are made under /tmp by this script (minisign -G, no password) and removed with it;
# the release keys in keys/ are never read for signing. publish.sh reads the public repository through the
# self-test URL override (XONE_PUBLISH_SELFTEST=1, --skip-r2 --skip-docker): the code path is the real one and
# nothing is uploaded or pushed.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
[[ "${CARGO_TARGET_DIR:-}" == /* ]] || fail "test mode builds into CARGO_TARGET_DIR: set it to an absolute path (run under ci cargo-slot.sh)"
command -v minisign >/dev/null || fail "minisign is not on PATH"
W=$(mktemp -d /tmp/xrelt.XXXXXX)
[ "${KEEP:-0}" = 1 ] || trap 'rm -rf "$W"' EXIT
echo "test-mode work dir $W; target dir $CARGO_TARGET_DIR"
G="git -c user.name=t -c user.email=t@example.invalid"
unset XONE_PUBLIC_SHA XONE_PUBLISH_KEY_ID XONE_UNSIGNED XONE_DRY_RUN XONE_SIGN XONE_MINISIGN_SECRET XONE_MINISIGN_PUBKEY \
  XONE_MINISIGN_BACKUP_PUBKEY XONE_RELEASE_KEY XONE_DIST XONE_GIT_SHA XONE_PUBLIC_REPO_URL XONE_PUBLISH_SELFTEST XONE_RELEASE_TEST_MODE
priv=xOne""RS

# throwaway keys (no password): a is pinned in the publish copy, b is "another key"
K=$W/keys; mkdir -m700 "$K"
for k in a b; do minisign -G -W -f -p "$K/$k.pub" -s "$K/$k.key" >/dev/null 2>&1; chmod 600 "$K/$k.key"; done
A_ID=$(python3 -I "$src/ci/key-id.py" pub "$K/a.pub"); B_ID=$(python3 -I "$src/ci/key-id.py" pub "$K/b.pub")
[ -n "$A_ID" ] && [ "$A_ID" != "$B_ID" ] || fail "throwaway keys"

# the tree under test: overlay the working tree on a clone, commit it, tag the workspace version
git clone -q "$src" "$W/a"
(cd "$src" && git ls-files -co --exclude-standard -z) | tar -C "$src" --null -T - -cf - 2>/dev/null | tar -C "$W/a" -xf -
ver=$(python3 -I -c 'import sys,tomllib;print(tomllib.load(open(sys.argv[1],"rb"))["workspace"]["package"]["version"])' "$W/a/Cargo.toml")
cd "$W/a"
$G add -A && $G commit -q --allow-empty -m "throwaway release test commit"
$G tag -f "v$ver" >/dev/null
HEAD=$(git rev-parse HEAD)
rel() { (cd "$W/a" && env XONE_TARGETS=x86_64-unknown-linux-musl XONE_BUILD_IMAGE=0 "$@" ci/release.sh 2>&1 || true); }

# 1. remote check, real code, refused before any build
git remote remove origin
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_DIST="$W/x1"); [[ "$out" == *"has no remote"* ]] || fail "no remote was not refused: $out"
ok "release.sh refuses a checkout with no remote"
git remote add origin "https://github.com/xOneSH/$priv.git"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_DIST="$W/x1"); [[ "$out" == *"does not resolve to the public repository"* ]] || fail "private remote was not refused: $out"
ok "release.sh refuses a private remote"
[ ! -e "$W/x1" ] || fail "a refused run wrote its output directory"

# 2. signing key id, real code, throwaway secret
out=$(rel XONE_PUBLIC_SHA="$HEAD" XONE_PUBLISH_KEY_ID=FBDFDB52E30E8421 XONE_MINISIGN_SECRET="$K/a.key" XONE_DIST="$W/x1"); [[ "$out" == *"backup key never signs"* ]] || fail "backup key id was not refused: $out"
out=$(rel XONE_PUBLIC_SHA="$HEAD" XONE_PUBLISH_KEY_ID="$B_ID" XONE_MINISIGN_SECRET="$K/a.key" XONE_DIST="$W/x1"); [[ "$out" == *"no pinned release key with the key id $B_ID"* ]] || fail "an unpinned key id was not refused: $out"
ok "release.sh refuses the backup key id and an unpinned key id"

# 3. the single build
git remote set-url origin "https://github.com/xOneSH/xone-rs.git"
LOG=$W/build.log
(cd "$W/a" && env XONE_RELEASE_TEST_MODE=1 XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_BUILD_IMAGE=0 XONE_TARGETS=x86_64-unknown-linux-musl \
  XONE_DIST="$W/dist" ci/release.sh) > "$LOG" 2>&1 || { tail -30 "$LOG"; fail "the test-mode build failed (log $LOG)"; }
ok "test-mode build ran (log $LOG)"
d=$W/dist; n=xone-$ver-linux-x86_64-musl; t=x86_64-unknown-linux-musl
for f in "$n.tar.gz" "xone-rs-v$ver-linux-amd64" "xone-rs-v$ver-linux-amd64-pq" "xone-$ver.cdx.json" "xone-$ver.cbom.json" "xone-$ver.provenance.json" SHA256SUMS DRY-RUN-NOT-FOR-RELEASE TEST-MODE-NOT-FOR-RELEASE; do [ -s "$d/$f" ] || fail "missing $f"; done
ok "artifacts present: $(cd "$d" && echo *)"
(cd "$d" && sha256sum --strict -c SHA256SUMS >/dev/null) || fail "SHA256SUMS does not verify"
for f in "$n.tar.gz" "xone-rs-v$ver-linux-amd64" "xone-rs-v$ver-linux-amd64-pq" "xone-$ver.cdx.json" "xone-$ver.cbom.json" "xone-$ver.provenance.json"; do grep -q "  $f\$" "$d/SHA256SUMS" || fail "$f is not in SHA256SUMS"; done
ok "SHA256SUMS verifies and lists the tarball, both raw binaries, SBOM, CBOM and provenance"
[ ! -e "$d/SHA256SUMS.minisig" ] || fail "an unsigned test-mode build wrote a signature"
[ ! -e "$W/a/target" ] || fail "test mode wrote <checkout>/target"
cmp -s "$d/xone-rs-v$ver-linux-amd64" "$CARGO_TARGET_DIR/$t/release/xone" || fail "the raw binary is not the one built in the caller's target dir"
cmp -s "$d/xone-rs-v$ver-linux-amd64-pq" "$CARGO_TARGET_DIR/pq/$t/release/xone" || fail "the -pq binary is not the one built in the pq subdirectory of the caller's target dir"
ok "binaries come from CARGO_TARGET_DIR and CARGO_TARGET_DIR/pq; nothing was written into the checkout's target/"
mkdir "$W/x"; tar -C "$W/x" -xzf "$d/$n.tar.gz"
rv=$(cd "$W/a" && rustc --version | cut -d' ' -f2)
want="xone/v$ver-$(git rev-parse --short=8 HEAD)-$(date -u -d "@$(git log -1 --format=%ct)" +%d%m%Y)/linux-x86_64/rustc$rv"
got=$("$W/x/$n/xone" --version); [ "$got" = "$want" ] || fail "stamp '$got' != '$want'"
grep -qaF -e "$want" "$d/xone-rs-v$ver-linux-amd64-pq" || fail "the -pq binary does not carry the stamp"
ok "version stamp: $got (default and -pq)"
python3 -I - "$d/xone-$ver.provenance.json" "$ver" "$HEAD" "$got" <<'PY' || fail "provenance"
import json, os, sys
p = json.load(open(sys.argv[1])); ver, commit, stamp = sys.argv[2:]
pr = p["predicate"]
assert p["predicateType"] == "https://slsa.dev/provenance/v1"
assert p["xone:testMode"] is True and p["xone:commit"] == commit and p["xone:tag"] == "v" + ver and p["xone:stamp"] == stamp
deps = {d["uri"]: d["digest"] for d in pr["buildDefinition"]["resolvedDependencies"]}
assert pr["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] == commit
assert len(deps["Cargo.lock"]["sha256"]) == 64 and len(deps["rust-toolchain.toml"]["sha256"]) == 64
assert p["xone:toolchain"].startswith("rustc 1.100.1")
sums = dict(reversed(l.split()) for l in open(os.path.join(os.path.dirname(sys.argv[1]), "SHA256SUMS")) if l.strip())
assert all(sums[s["name"]] == s["digest"]["sha256"] for s in p["subject"])
assert any(s["name"].endswith("-pq") for s in p["subject"]) and any(s["name"].endswith(".cbom.json") for s in p["subject"])
PY
ok "provenance: commit, tag, stamp, toolchain 1.100.1, subjects match SHA256SUMS, xone:testMode is true"
python3 -I -c 'import json,sys;b=json.load(open(sys.argv[1]));assert b["bomFormat"]=="CycloneDX" and b["components"]' "$d/xone-$ver.cdx.json" || fail "sbom"
python3 -I -c 'import json,sys;b=json.load(open(sys.argv[1]));assert b["bomFormat"]=="CycloneDX" and b["specVersion"]=="1.7"' "$d/xone-$ver.cbom.json" || fail "cbom"
if "${PYTHON:-python3}" -c 'import fastjsonschema' 2>/dev/null; then "${PYTHON:-python3}" "$W/a/ci/validate-cbom.py" "$d/xone-$ver.cbom.json" >/dev/null || fail "the CBOM is not valid CycloneDX 1.7"; fi
ok "SBOM is CycloneDX with components; CBOM is CycloneDX 1.7"

# 4. test-mode output is refused by release.sh (reuse, sign) and by publish.sh
before=$(cd "$d" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
out=$(rel XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_DIST="$d"); [[ "$out" == *"refusing to reuse or sign it"* ]] || fail "reuse of the test-mode dist was not refused: $out"
out=$(rel XONE_PUBLIC_SHA="$HEAD" XONE_MINISIGN_SECRET="$K/a.key" XONE_DIST="$d"); [[ "$out" == *"refusing to reuse or sign it"* ]] || fail "signing over the test-mode dist was not refused: $out"
[ "$(cd "$d" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)" = "$before" ] || fail "a refused run changed the test-mode dist"
ok "release.sh refuses to reuse or sign a test-mode dist, and leaves it unchanged"
out=$(rel XONE_RELEASE_TEST_MODE=1 XONE_UNSIGNED=1 XONE_DIST="$W/x2"); [[ "$out" == *"needs XONE_DRY_RUN=1 and XONE_UNSIGNED=1"* ]] || fail "test mode without a dry run was not refused: $out"
out=$(rel XONE_RELEASE_TEST_MODE=1 XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_MINISIGN_SECRET="$K/a.key" XONE_DIST="$W/x2"); [[ "$out" == *"never signed"* ]] || fail "test mode with a signing secret was not refused: $out"
ok "test mode itself is refused without a dry run and with a signing secret"

# publish.sh runs from a copy whose pinned key file is the throwaway key a
P=$W/pubrepo; mkdir -p "$P/ci" "$P/keys"
cp "$src/ci/publish.sh" "$src/ci/key-id.py" "$P/ci/"; cp "$K/a.pub" "$P/keys/xone-release-2026-v1.minisign.pub"
pub() { (cd "$P" && env "$@" bash ci/publish.sh "v$PV" --skip-r2 --skip-docker 2>&1 || true); }
sign() { # sign <dist> <secret> <trusted-comment-commit>
  minisign -S -s "$2" -m "$1/SHA256SUMS" -x "$1/SHA256SUMS.minisig" -t "xone v$ver commit $3 file:SHA256SUMS" >/dev/null 2>&1 || fail "throwaway signing"; }
PV=$ver
# resum <dist>: rewrite SHA256SUMS over the files it lists (same names, same order)
resum() { (cd "$1" && awk 'NF {print $2}' SHA256SUMS > "$W/resum.names" && xargs -a "$W/resum.names" -d '\n' sha256sum > "$W/resum.new" \
  && mv "$W/resum.new" SHA256SUMS && sha256sum --strict --quiet -c SHA256SUMS >/dev/null) || fail "re-summing $1"; }
# the output as built (both markers): refused for either marker
cp -r "$d" "$W/pdist"; sign "$W/pdist" "$K/a.key" "$HEAD"
out=$(pub XONE_DIST="$W/pdist" XONE_PUBLISH_KEY_ID="$A_ID")
[[ "$out" == *"ci/release.sh dry run (DRY-RUN-NOT-FOR-RELEASE): not a release"* || "$out" == *"test-mode build (TEST-MODE-NOT-FOR-RELEASE): not a release"* ]] \
  || fail "publish.sh did not refuse the test-mode output as built: $out"
ok "publish.sh refuses the test-mode output as built (by its dry-run or test-mode marker)"
rm -rf "$W/pdist"
# a copy with the dry-run marker removed, re-summed and re-signed: refused for the test-mode marker
cp -r "$d" "$W/pdist-tm"; rm "$W/pdist-tm/DRY-RUN-NOT-FOR-RELEASE"; [ -e "$W/pdist-tm/TEST-MODE-NOT-FOR-RELEASE" ] || fail "test-mode marker"
resum "$W/pdist-tm"; sign "$W/pdist-tm" "$K/a.key" "$HEAD"
minisign -V -q -p "$K/a.pub" -m "$W/pdist-tm/SHA256SUMS" -x "$W/pdist-tm/SHA256SUMS.minisig" >/dev/null 2>&1 || fail "the re-signed copy does not verify"
out=$(pub XONE_DIST="$W/pdist-tm" XONE_PUBLISH_KEY_ID="$A_ID")
[[ "$out" == *"is the output of a test-mode build (TEST-MODE-NOT-FOR-RELEASE): not a release"* ]] || fail "publish.sh did not refuse the test-mode marker: $out"
ok "publish.sh refuses a re-summed, re-signed copy without the dry-run marker for the test-mode marker"
rm -rf "$W/pdist-tm"
# a copy with neither marker, re-summed and re-signed: refused for xone:testMode alone
cp -r "$d" "$W/pdist-pv"; rm "$W/pdist-pv/DRY-RUN-NOT-FOR-RELEASE" "$W/pdist-pv/TEST-MODE-NOT-FOR-RELEASE"
resum "$W/pdist-pv"; sign "$W/pdist-pv" "$K/a.key" "$HEAD"
out=$(pub XONE_DIST="$W/pdist-pv" XONE_PUBLISH_KEY_ID="$A_ID")
[[ "$out" == *"is from a test-mode build (xone:testMode): not a release"* ]] || fail "publish.sh did not refuse the test-mode provenance: $out"
ok "publish.sh refuses a re-summed, re-signed copy with neither marker for the provenance flag xone:testMode"
rm -rf "$W/pdist-pv"
echo "step 4 complete"

# 5. publish.sh on synthetic dists, real minisign with the throwaway keys, real ls-remote of a local bare repository
bare=$W/public.git; wk=$W/pubwork
$G -c init.defaultBranch=main init -q "$wk"; $G -C "$wk" commit -q --allow-empty -m x; git clone -q --bare "$wk" "$bare"
C=$(git -C "$wk" rev-parse HEAD); NOTPUB=$(printf 'ab%.0s' $(seq 1 20)); PV=9.9.9
mkdist() { # mkdist <dir> <provenance commit> <signing secret> <trusted-comment commit>
  mkdir -p "$1"; local f
  for f in xone-9.9.9-linux-x86_64-musl.tar.gz xone-rs-v9.9.9-linux-amd64 xone-9.9.9.cdx.json xone-9.9.9.cbom.json; do echo "fake $f" > "$1/$f"; done
  python3 -I - "$1/xone-9.9.9.provenance.json" "$2" <<'PY'
import json, sys
c = sys.argv[2]
json.dump({"predicate": {"buildDefinition": {"resolvedDependencies": [{"uri": "git+https://github.com/xOneSH/xone-rs@v9.9.9", "digest": {"gitCommit": c}}]}}, "xone:commit": c, "xone:tag": "v9.9.9"}, open(sys.argv[1], "w"))
PY
  (cd "$1" && sha256sum xone-9.9.9-linux-x86_64-musl.tar.gz xone-rs-v9.9.9-linux-amd64 xone-9.9.9.cdx.json xone-9.9.9.cbom.json xone-9.9.9.provenance.json > SHA256SUMS)
  minisign -S -s "$3" -m "$1/SHA256SUMS" -x "$1/SHA256SUMS.minisig" -t "xone v9.9.9 commit $4 file:SHA256SUMS" >/dev/null 2>&1 || fail "throwaway signing"; }
SELF=(XONE_PUBLISH_SELFTEST=1 "XONE_PUBLIC_REPO_URL=file://$bare" "XONE_PUBLISH_KEY_ID=$A_ID")
mkdist "$W/s1" "$C" "$K/a.key" "$C"
out=$(pub XONE_DIST="$W/s1" "${SELF[@]}"); [[ "$out" == *"is on the public repository"* && "$out" == *"publish: complete"* ]] || fail "a signed dist whose commit is on the public repository was refused: $out"
ok "publish.sh passes a dist signed by the pinned key, with a public commit (real ls-remote of a local bare repository)"
mkdist "$W/s2" "$NOTPUB" "$K/a.key" "$NOTPUB"
out=$(pub XONE_DIST="$W/s2" "${SELF[@]}"); [[ "$out" == *"is not a branch tip or tag on the public repository"* ]] || fail "a missing commit was not refused: $out"
ok "publish.sh refuses a commit that is not on the public repository"
out=$(pub XONE_DIST="$W/s1" XONE_PUBLISH_SELFTEST=1 XONE_PUBLIC_REPO_URL=file:///nonexistent/public.git XONE_PUBLISH_KEY_ID="$A_ID"); [[ "$out" == *"network error"* ]] || fail "an unreachable public repository was not refused: $out"
ok "publish.sh refuses an unreachable public repository"
mkdist "$W/s3" "$C" "$K/b.key" "$C"
out=$(pub XONE_DIST="$W/s3" "${SELF[@]}"); [[ "$out" == *"it is by key $B_ID, not $A_ID"* ]] || fail "a signature by another key was not refused: $out"
ok "publish.sh refuses a signature by another key than the pinned key id"
out=$(pub XONE_DIST="$W/s1" XONE_PUBLISH_SELFTEST=1 "XONE_PUBLIC_REPO_URL=file://$bare" XONE_PUBLISH_KEY_ID=FBDFDB52E30E8421); [[ "$out" == *"backup key never signs"* ]] || fail "the backup key id was not refused: $out"
ok "publish.sh refuses the backup key id FBDFDB52E30E8421"
out=$(pub XONE_DIST="$W/s1" XONE_PUBLISH_SELFTEST=1 "XONE_PUBLIC_REPO_URL=file://$bare"); [[ "$out" == *"no pinned release key under keys/ has the key id 0284F88EE0FDBA19"* ]] || fail "the default key id with another key pinned was not refused: $out"
ok "publish.sh pins the default key id 0284F88EE0FDBA19: another pinned key is not accepted"
mkdist "$W/s4" "$C" "$K/a.key" "$NOTPUB"
out=$(pub XONE_DIST="$W/s4" "${SELF[@]}"); [[ "$out" == *"signed trusted comment commit differs"* ]] || fail "a mismatched trusted-comment commit was not refused: $out"
ok "publish.sh refuses a trusted comment that names another commit than the provenance"
echo "step 5 complete"
echo "test-release (test mode): PASS"
