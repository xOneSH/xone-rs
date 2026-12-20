#!/usr/bin/env bash
# Test of ci/release.sh, local only. In a temp clone: overlay the working tree (so an
# uncommitted change is tested), commit it as a throwaway commit, tag v<workspace version>, then
#   1. refusals: dirty tree, no tag, tag that differs from the workspace version, a non-dry run
#      without XONE_PUBLIC_SHA (ci/test-release-provenance.sh covers the public-commit and the
#      unsigned stage cases without a build), a non-dry run without XONE_MINISIGN_SECRET, a secret that others can
#      read, no pinned public key, a dry run into dist/, an unknown XONE_SIGN
#   2. two builders: clone A and clone B (different paths, built in parallel) run a dry run
#      (XONE_DRY_RUN=1 XONE_UNSIGNED=1) into scratch directories
#   3. checks on A: artifacts, SHA256SUMS verifies, no signature file, the dry-run marker is there and
#      ci/publish.sh refuses the directory, SHA256SUMS lists the raw installer binary, provenance
#      fields are filled, `xone --version` equals the tag stamp, the CBOM is in SHA256SUMS and the
#      provenance subjects and validates when fastjsonschema is installed
#   3b. ci/publish.sh on a copy without the marker refuses: no signature, no pinned key, a bad
#      signature (minisign's published signature of another file), a rewritten SHA256SUMS, a
#      tampered file and a tampered SHA256SUMS; it never changes the directory
#   4. A and B binaries and tarballs have the same SHA-256 (SOURCE_DATE_EPOCH = commit time)
# XONE_RELEASE_TEST_MODE=1 runs ci/test-release-testmode.sh instead of the steps above (one build, shared target dir,
# throwaway test keys under /tmp).
# No key of any kind is made, read or used here (release keys are made and held only by the owner);
# the refusals use an empty placeholder file. Nothing is pushed. Cost: two release builds from nothing.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
# Test mode (opt in): one dry-run build into the caller's CARGO_TARGET_DIR and the real refusal paths, no second
# clone and no two-builder comparison (that comparison is a gate of the stage build). See ci/test-release-testmode.sh.
[ "${XONE_RELEASE_TEST_MODE:-0}" != 1 ] || exec "$src/ci/test-release-testmode.sh"
W=$(mktemp -d /tmp/xrel.XXXXXX)
[ "${KEEP:-0}" = 1 ] || trap 'rm -rf "$W"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
G="git -c user.name=t -c user.email=t@example.invalid"

unset XONE_PUBLIC_SHA XONE_PUBLISH_KEY_ID XONE_UNSIGNED XONE_SIGN XONE_MINISIGN_SECRET XONE_MINISIGN_PUBKEY XONE_MINISIGN_BACKUP_PUBKEY XONE_RELEASE_KEY XONE_DIST
DRYRUN=(XONE_DRY_RUN=1 XONE_UNSIGNED=1)
# A placeholder, not a key: every refusal below fires before minisign would read it.
sec=$W/sec; mkdir -m700 "$sec"; install -m600 /dev/null "$sec/placeholder.key"
PUB_SHAPE=RWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

git clone -q "$src" "$W/a"
(cd "$src" && git ls-files -co --exclude-standard -z) | tar -C "$src" --null -T - -cf - 2>/dev/null | tar -C "$W/a" -xf -
ver=$(python3 -I -c 'import sys,tomllib;print(tomllib.load(open(sys.argv[1],"rb"))["workspace"]["package"]["version"])' "$W/a/Cargo.toml")
cd "$W/a"
$G add -A && $G commit -q --allow-empty -m "throwaway release test commit"

rel() { (cd "$1" && shift && env "$@" ci/release.sh 2>&1); }
out=$(rel "$W/a" "${DRYRUN[@]}" XONE_DIST="$W/a-dist" || true); [[ "$out" == *"not at a tag"* || "$out" == *"not exactly"* || "$out" == *"HEAD is not at a tag"* ]] || fail "untagged HEAD was not refused: $out"
ok "refuses HEAD without a tag"
$G tag "v9.9.9"
out=$(rel "$W/a" "${DRYRUN[@]}" XONE_DIST="$W/a-dist" || true); [[ "$out" == *"workspace version"* ]] || fail "tag/version mismatch was not refused: $out"
ok "refuses a tag that differs from the workspace version"
$G tag -d v9.9.9 >/dev/null; $G tag -f "v$ver" >/dev/null
out=$(rel "$W/a" XONE_UNSIGNED=1 XONE_DIST="$W/a-dist" || true); [[ "$out" == *"XONE_PUBLIC_SHA is not set"* ]] || fail "a non-dry run without XONE_PUBLIC_SHA was not refused: $out"
ok "refuses a non-dry run without XONE_PUBLIC_SHA (the unsigned stage build included)"
out=$(rel "$W/a" || true); [[ "$out" == *"XONE_MINISIGN_SECRET"* ]] || fail "non-dry run without a key was not refused: $out"
ok "refuses a non-dry run without XONE_MINISIGN_SECRET"
chmod 644 "$sec/placeholder.key"
out=$(rel "$W/a" XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_MINISIGN_PUBKEY=$PUB_SHAPE || true); [[ "$out" == *"mode 0600 or 0400"* ]] || fail "readable secret was not refused: $out"
chmod 600 "$sec/placeholder.key"
ok "refuses a secret key file that others can read"
out=$(rel "$W/a" XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_PUBLISH_KEY_ID=1111111111111111 || true); [[ "$out" == *"no pinned release key with the key id"* ]] || fail "an unpinned key id was not refused: $out"
ok "refuses a signing key id that no pinned public key has"
out=$(rel "$W/a" XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_PUBLISH_KEY_ID=FBDFDB52E30E8421 || true); [[ "$out" == *"backup key never signs"* ]] || fail "the backup key id was not refused: $out"
ok "refuses the backup key id as the signing key"
out=$(rel "$W/a" "${DRYRUN[@]}" || true); [[ "$out" == *"needs XONE_DIST"* ]] || fail "dry run without XONE_DIST was not refused: $out"
out=$(rel "$W/a" "${DRYRUN[@]}" XONE_DIST="$W/a/dist/x" || true); [[ "$out" == *"may not write"* ]] || fail "dry run into dist/ was not refused: $out"
ok "refuses a dry run that would write dist/"
out=$(rel "$W/a" XONE_SIGN=gpg "${DRYRUN[@]}" XONE_DIST="$W/a-dist" || true); [[ "$out" == *"not supported"* ]] || fail "XONE_SIGN=gpg was not refused: $out"
ok "refuses XONE_SIGN other than minisign"
out=$(rel "$W/a" XONE_BUILD_IMAGE=yes "${DRYRUN[@]}" XONE_DIST="$W/a-dist" || true); [[ "$out" == *"XONE_BUILD_IMAGE must be"* ]] || fail "bad XONE_BUILD_IMAGE was not refused: $out"
ok "refuses a bad XONE_BUILD_IMAGE before building"
[ ! -e "$W/a/dist" ] || fail "a refused run wrote dist/"
echo x > "$W/a/stray.txt"
out=$(rel "$W/a" "${DRYRUN[@]}" XONE_DIST="$W/a-dist" || true); [[ "$out" == *"dirty tree"* ]] || fail "dirty tree was not refused: $out"
rm "$W/a/stray.txt"
ok "refuses a dirty tree"

git clone -q "$W/a" "$W/b"; (cd "$W/b" && git fetch -q --tags origin && git checkout -q "v$ver")
(rel "$W/a" "${DRYRUN[@]}" XONE_DIST="$W/a-dist" > "$W/a.log") & pa=$!
(rel "$W/b" "${DRYRUN[@]}" XONE_DIST="$W/b-dist" > "$W/b.log") & pb=$!
wait $pa || { tail -20 "$W/a.log"; fail "release in A"; }
wait $pb || { tail -20 "$W/b.log"; fail "release in B"; }
ok "release.sh dry run ran in two clones"

d=$W/a-dist; n=xone-$ver-linux-x86_64-musl
for f in "$n.tar.gz" "xone-rs-v$ver-linux-amd64" "xone-$ver.cdx.json" "xone-$ver.cbom.json" "xone-$ver.provenance.json" SHA256SUMS DRY-RUN-NOT-FOR-RELEASE; do [ -s "$d/$f" ] || fail "missing artifact $f"; done
ok "artifacts present: $(cd "$d" && echo *)"
(cd "$d" && sha256sum -c SHA256SUMS >/dev/null) || fail "checksums"
ok "SHA256SUMS verifies"
for f in SHA256SUMS.sig SHA256SUMS.minisig; do [ ! -e "$d/$f" ] || fail "dry run wrote $f"; done
[ ! -e "$W/a/dist" ] || fail "dry run wrote dist/"
grep -q 'XONE_UNSIGNED=1 (dry run)' "$W/a.log" || fail "no unsigned warning in the log"
grep -q 'container image skipped' "$W/a.log" || fail "dry run did not skip the container image"
ok "dry run: unsigned, marked DRY-RUN-NOT-FOR-RELEASE, dist/ untouched"
out=$(cd "$W/a" && XONE_DIST="$d" ci/publish.sh "v$ver" --dry-run --skip-docker --skip-r2 2>&1 || true); [[ "$out" == *"dry run (DRY-RUN-NOT-FOR-RELEASE)"* ]] || fail "publish.sh did not refuse the dry-run directory: $out"
ok "ci/publish.sh refuses the dry-run directory"
grep -q "  xone-rs-v$ver-linux-amd64\$" "$d/SHA256SUMS" || fail "the raw binary is not in SHA256SUMS"
cmp -s "$d/xone-rs-v$ver-linux-amd64" "$W/a/target/x86_64-unknown-linux-musl/release/xone" || fail "the raw binary is not the built binary"
ok "SHA256SUMS is final: it lists the raw installer binary"

# ci/publish.sh verify-and-refuse on a copy without the marker. No key is made: the signature is
# minisign's published signature of another file (ci/fixtures/minisign), so it must not verify.
VEC_PUB=RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
p=$W/pub; cp -r "$d" "$p"; rm "$p/DRY-RUN-NOT-FOR-RELEASE"
pub() { (cd "$W/a" && env XONE_DIST="$p" "$@" ci/publish.sh "v$ver" --dry-run --skip-docker --skip-r2 2>&1); }
snap() { (cd "$p" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum); }
out=$(pub || true); [[ "$out" == *"SHA256SUMS.minisig does not verify: it is missing"* ]] || fail "unsigned dist was not refused: $out"
ok "publish.sh refuses an unsigned dist/"
cp "$W/a/ci/fixtures/minisign/minisign-0.12.tar.gz.minisig" "$p/SHA256SUMS.minisig"
out=$(pub XONE_MINISIGN_PUBKEY=$VEC_PUB || true); [[ "$out" == *"differs from the pinned"* ]] || fail "a key other than the pinned one was not refused: $out"
ok "publish.sh refuses a public key other than the pinned release key"
before=$(snap)
out=$(pub || true); [[ "$out" == *"SHA256SUMS.minisig does not verify with the pinned release key"* ]] || fail "bad signature was not refused: $out"
[ "$(snap)" = "$before" ] || fail "publish.sh changed dist/"
ok "publish.sh refuses a bad signature and leaves dist/ unchanged"
grep -v provenance "$p/SHA256SUMS" > "$W/sums.short"; cp "$W/sums.short" "$p/SHA256SUMS"
out=$(pub || true); [[ "$out" == *"does not verify with the pinned release key"* ]] || fail "rewritten SHA256SUMS was not refused: $out"
cp "$d/SHA256SUMS" "$p/SHA256SUMS"; printf 'x' >> "$p/xone-rs-v$ver-linux-amd64"
out=$(pub || true); [[ "$out" == *"SHA256SUMS does not verify against the files"* ]] || fail "tampered file was not refused: $out"
printf -v x '%s' "$(head -c1 "$p/SHA256SUMS")"; [ "$x" = 0 ] && x=1 || x=0; sed -i "1s/^./$x/" "$p/SHA256SUMS"
out=$(pub || true); [[ "$out" == *"SHA256SUMS does not verify"* ]] || fail "tampered SHA256SUMS was not refused: $out"
ok "publish.sh refuses a tampered SHA256SUMS and a tampered file"

mkdir "$W/x"; tar -C "$W/x" -xzf "$d/$n.tar.gz"
want="xone/v$ver-$(git -C "$W/a" rev-parse --short=8 HEAD)-$(date -u -d "@$(git -C "$W/a" log -1 --format=%ct)" +%d%m%Y)/linux-x86_64/rustc$(rustc --version | cut -d' ' -f2)"
got=$("$W/x/$n/xone" --version)
[ "$got" = "$want" ] || fail "stamp '$got' != '$want'"
ok "xone --version == $got"
python3 -I - "$d/xone-$ver.provenance.json" "$ver" "$(git -C "$W/a" rev-parse HEAD)" "$got" <<'PY' || fail "provenance"
import json, os, sys
p = json.load(open(sys.argv[1])); ver, commit, stamp = sys.argv[2:]
pr = p["predicate"]
assert p["predicateType"] == "https://slsa.dev/provenance/v1"
assert pr["runDetails"]["builder"]["id"]
assert pr["runDetails"]["metadata"]["startedOn"] and pr["runDetails"]["metadata"]["finishedOn"]
assert p["xone:commit"] == commit and p["xone:tag"] == "v" + ver and p["xone:stamp"] == stamp
sums = dict(reversed(l.split()) for l in open(os.path.join(os.path.dirname(sys.argv[1]), "SHA256SUMS")) if l.strip())
# every tarball and package plus the SBOM; each subject digest is the one in SHA256SUMS
assert len(p["subject"]) == len(sums) - 1 and all(sums[s["name"]] == s["digest"]["sha256"] for s in p["subject"])
deps = {d["uri"]: d["digest"] for d in pr["buildDefinition"]["resolvedDependencies"]}
assert len(deps["Cargo.lock"]["sha256"]) == 64 and len(deps["rust-toolchain.toml"]["sha256"]) == 64
assert p["xone:toolchain"].startswith("rustc 1.100.1") and pr["buildDefinition"]["internalParameters"]["SOURCE_DATE_EPOCH"]
print("     provenance warnings:", p["xone:warnings"], "| embedded dependency list:", p["xone:embeddedDependencyList"])
PY
ok "provenance fields filled"
python3 -I -c 'import json,sys;b=json.load(open(sys.argv[1]));assert b["bomFormat"]=="CycloneDX" and b["components"]' "$d/xone-$ver.cdx.json" || fail "sbom"
ok "SBOM is CycloneDX with components"
grep -q "  xone-$ver.cbom.json\$" "$d/SHA256SUMS" || fail "the CBOM is not in SHA256SUMS"
python3 -I -c 'import json,sys;p=json.load(open(sys.argv[1]));assert sys.argv[2] in [s["name"] for s in p["subject"]]' "$d/xone-$ver.provenance.json" "xone-$ver.cbom.json" || fail "the CBOM is not a provenance subject"
if "${PYTHON:-python3}" -c 'import fastjsonschema' 2>/dev/null; then "${PYTHON:-python3}" "$W/a/ci/validate-cbom.py" "$d/xone-$ver.cbom.json" >/dev/null || fail "the CBOM is not valid CycloneDX 1.7"; fi
ok "CBOM is in SHA256SUMS and the provenance subjects"

ha=$(sha256sum "$W/a/target/x86_64-unknown-linux-musl/release/xone" | cut -d' ' -f1); hb=$(sha256sum "$W/b/target/x86_64-unknown-linux-musl/release/xone" | cut -d' ' -f1)
ta=$(sha256sum "$d/$n.tar.gz" | cut -d' ' -f1); tb=$(sha256sum "$W/b-dist/$n.tar.gz" | cut -d' ' -f1)
echo "     binary A $ha"; echo "     binary B $hb"; echo "     tarball A $ta"; echo "     tarball B $tb"
if [ "$ha" != "$hb" ] || [ "$ta" != "$tb" ]; then
  objdump -h "$W/a/target/x86_64-unknown-linux-musl/release/xone" > "$W/a.h"; objdump -h "$W/b/target/x86_64-unknown-linux-musl/release/xone" > "$W/b.h"; diff "$W/a.h" "$W/b.h" | head -20
  fail "two clones differ"
fi
ok "two clones in different paths: identical binary and tarball SHA-256"
echo "test-release: PASS"
