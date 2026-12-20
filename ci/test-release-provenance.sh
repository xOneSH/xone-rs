#!/usr/bin/env bash
# Test of the public-commit and unsigned-stage guards of ci/release.sh, without a build. A throwaway
# repository holds a copy of ci/release.sh, a minimal workspace Cargo.toml and the pinned keys/, one commit
# and the tag v9.9.9. Stub tools stand in for cargo and zig, so a run that passes every guard stops at the
# first build step (the stub cargo fails). It checks:
#   - a non-dry run without XONE_PUBLIC_SHA is refused, signed or unsigned
#   - XONE_PUBLIC_SHA must be 40 lowercase hex and equal to HEAD
#   - a non-dry run needs exactly the public repository as its only remote: no remote, private-name forms
#     (case, ssh.github.com, scp, host alias, file://, other host, user info), pushurl, insteadOf, pushInsteadOf and
#     a second private remote are all refused; the public forms are accepted
#   - the signing key is pinned by key id (backup id, unpinned id, malformed id refused)
#   - XONE_GIT_SHA that differs from XONE_PUBLIC_SHA is refused in a non-dry run
#   - XONE_UNSIGNED=1 with XONE_MINISIGN_SECRET set is refused
#   - XONE_UNSIGNED=1 without XONE_DRY_RUN=1 passes the guards and prints UNSIGNED STAGE; it needs no signing key
#   - a dry run without XONE_PUBLIC_SHA falls back to HEAD and warns
# ci/tests/test_publish.py covers the publish side: it refuses a dist/ without a SHA256SUMS.minisig, with a
# signature by another key, with a second signature, or with a revision that is not the provenance commit.
# No key of any kind is made, read or used here. Nothing is built or pushed.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d /tmp/xrelprov.XXXXXX)
[ "${KEEP:-0}" = 1 ] || trap 'rm -rf "$W"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
unset XONE_SIGN XONE_MINISIGN_SECRET XONE_MINISIGN_PUBKEY XONE_MINISIGN_BACKUP_PUBKEY XONE_RELEASE_KEY XONE_DIST \
  XONE_PUBLIC_SHA XONE_GIT_SHA XONE_UNSIGNED XONE_DRY_RUN XONE_BUILD_IMAGE

R=$W/repo
mkdir -p "$R/ci" "$R/keys" "$W/bin"
cp "$src/ci/release.sh" "$src/ci/key-id.py" "$R/ci/"
cp "$src"/keys/*.pub "$R/keys/"
printf '[workspace.package]\nversion = "9.9.9"\n' > "$R/Cargo.toml"
git -C "$R" init -q
git -C "$R" -c user.name=t -c user.email=t@example.invalid add -A
git -C "$R" -c user.name=t -c user.email=t@example.invalid commit -qm "throwaway"
git -C "$R" tag v9.9.9
HEAD=$(git -C "$R" rev-parse HEAD)
OTHER=$(printf 'c%.0s' $(seq 1 40))

# Stubs: every build tool succeeds except cargo, which fails, so a run that passes the guards ends there.
for t in cargo-zigbuild zig cargo-auditable cargo-cyclonedx minisign; do printf '#!/bin/sh\nexit 0\n' > "$W/bin/$t"; done
printf '#!/bin/sh\necho "stub cargo: no build in this test" >&2\nexit 1\n' > "$W/bin/cargo"
printf "#!/bin/sh\necho /nonexistent-sysroot\n" > "$W/bin/rustc"
chmod +x "$W/bin"/*
rel() { (cd "$R" && env PATH="$W/bin:/usr/bin:/bin" XONE_BUILD_IMAGE=0 XONE_TARGETS=x86_64-unknown-linux-musl "$@" ci/release.sh 2>&1 || true); }
# The guards print their refusal and nothing after; a run that passed them gets as far as the build step.
passed() { [[ "$1" != *"XONE_PUBLIC_SHA"* && "$1" != *"public repository github.com"* && "$1" != *"has no remote"* && "$1" != *"XONE_GIT_SHA differs"* ]]; }
# the private repository name is built here so that this file does not spell it
priv=xOne""RS
PUB_URL=https://github.com/xOneSH/xone-rs.git
git -C "$R" remote add origin "$PUB_URL"

out=$(rel XONE_UNSIGNED=1 XONE_DIST="$W/d1"); [[ "$out" == *"XONE_PUBLIC_SHA is not set"* ]] || fail "unsigned non-dry run without XONE_PUBLIC_SHA was not refused: $out"
ok "refuses a non-dry unsigned stage build without XONE_PUBLIC_SHA"
sec=$W/sec; mkdir -m700 "$sec"; install -m600 /dev/null "$sec/placeholder.key"
out=$(rel XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_DIST="$W/d1"); [[ "$out" == *"XONE_PUBLIC_SHA is not set"* ]] || fail "signed non-dry run without XONE_PUBLIC_SHA was not refused: $out"
ok "refuses a non-dry signed build without XONE_PUBLIC_SHA"
[ ! -e "$W/d1" ] || fail "a refused run created its output directory"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_DIST="$W/d1"); [[ "$out" == *"both set"* ]] || fail "an unsigned stage build with a signing secret was not refused: $out"
ok "refuses an unsigned stage build when XONE_MINISIGN_SECRET is set"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="${HEAD:0:12}" XONE_DIST="$W/d2"); [[ "$out" == *"not 40 lowercase hex"* ]] || fail "short XONE_PUBLIC_SHA was not refused: $out"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="${HEAD^^}" XONE_DIST="$W/d2"); [[ "$out" == *"not 40 lowercase hex"* ]] || fail "uppercase XONE_PUBLIC_SHA was not refused: $out"
ok "refuses XONE_PUBLIC_SHA that is not 40 lowercase hex"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$OTHER" XONE_DIST="$W/d2"); [[ "$out" == *"is not the checked-out commit"* ]] || fail "XONE_PUBLIC_SHA that is not HEAD was not refused: $out"
ok "refuses XONE_PUBLIC_SHA that is not the checked-out commit"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_GIT_SHA="$OTHER" XONE_DIST="$W/d2"); [[ "$out" == *"XONE_GIT_SHA differs from XONE_PUBLIC_SHA"* ]] || fail "a different XONE_GIT_SHA was not refused: $out"
ok "refuses XONE_GIT_SHA that differs from XONE_PUBLIC_SHA in a non-dry run"
# Remote check, fails closed: only the public repository, over every fetch and push URL after insteadOf.
stage() { rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_DIST="$W/d2"; }
refused() { # refused <what> : the stage build is refused by the remote check
  out=$(stage); [[ "$out" == *"does not resolve to the public repository"* || "$out" == *"has no remote"* ]] || fail "$1 was not refused: $out"
  [[ "$out" != *"stub cargo"* ]] || fail "$1: the run reached the build: $out"
}
accepted() { # accepted <what>
  out=$(stage); passed "$out" && [[ "$out" == *"stub cargo"* ]] || fail "$1 was refused: $out"
}
reset_remote() { git -C "$R" remote remove origin 2>/dev/null || true; git -C "$R" remote remove mirror 2>/dev/null || true
  git -C "$R" config --remove-section url."https://github.com/xOneSH/$priv" 2>/dev/null || true
  git -C "$R" config --remove-section url."ssh://private.example.invalid/" 2>/dev/null || true
  git -C "$R" remote add origin "$PUB_URL"; }
git -C "$R" remote remove origin; refused "a checkout with no remote"; ok "refuses a checkout with no remote"
for u in "https://github.com/xOneSH/$priv.git" "https://github.com/xonesh/${priv,,}.git" "https://github.com/XONESH/${priv^^}" \
         "git@github.com:xOneSH/$priv.git" "ssh://git@ssh.github.com:443/xOneSH/$priv.git" "ssh.github.com:xOneSH/$priv" \
         "gh-private:xOneSH/$priv" "file:///srv/mirror/$priv.git" "/srv/mirror/$priv" "https://git.example.invalid/xOneSH/xone-rs.git" \
         "github.com/xonesh/xone-rs" "https://github.com/xOneSH/xone-rs-fork.git" "https://token@github.com/xOneSH/$priv.git"; do
  git -C "$R" remote add origin "$u"; refused "remote $u"; git -C "$R" remote remove origin
done
ok "refuses private repository forms: case, ssh.github.com, scp, host alias, file://, local path, other host or repository, user info"
git -C "$R" remote add origin "$PUB_URL"
git -C "$R" config remote.origin.pushurl "https://github.com/xOneSH/$priv.git"; refused "a private pushurl"; reset_remote
git -C "$R" config "url.https://github.com/xOneSH/$priv.insteadOf" "https://github.com/xOneSH/xone-rs"; refused "an insteadOf rewrite to the private repository"; reset_remote
git -C "$R" config "url.ssh://private.example.invalid/.pushInsteadOf" "https://github.com/"; refused "a pushInsteadOf rewrite to another host"; reset_remote
git -C "$R" remote add mirror "https://github.com/xOneSH/$priv.git"; refused "a second remote (mirror) that is private"; reset_remote
git -C "$R" remote add mirror "$PUB_URL"; git -C "$R" config remote.mirror.pushurl "git@github.com:xOneSH/$priv.git"; refused "a second remote with a private pushurl"; reset_remote
ok "refuses pushurl, insteadOf, pushInsteadOf and a second private remote"
for u in "https://github.com/xOneSH/xone-rs" "https://GitHub.com/XONESH/XONE-RS.git" "https://github.com/xOneSH/xone-rs.git/" \
         "git@github.com:xOneSH/xone-rs.git" "ssh://git@ssh.github.com:443/xOneSH/xone-rs.git" "ssh://git@github.com:22/xOneSH/xone-rs"; do
  git -C "$R" remote set-url origin "$u"; accepted "the public remote $u"
done
ok "accepts the public repository in https, scp, ssh and ssh.github.com forms, any case, with or without .git"
reset_remote
out=$(stage)
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_DIST="$W/d3")
passed "$out" || fail "the unsigned stage build was refused: $out"
[[ "$out" == *"UNSIGNED STAGE"* && "$out" == *"${HEAD:0:8}"* ]] || fail "no UNSIGNED STAGE line: $out"
[[ "$out" == *"stub cargo"* ]] || fail "the run did not reach the build step: $out"
[ ! -e "$W/d3/DRY-RUN-NOT-FOR-RELEASE" ] || fail "an unsigned stage build wrote the dry-run marker"
ok "XONE_UNSIGNED=1 without XONE_DRY_RUN=1 passes the guards, needs no signing key, prints UNSIGNED STAGE and writes no dry-run marker"
out=$(rel XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$HEAD" XONE_GIT_SHA="$HEAD" XONE_DIST="$W/d3")
passed "$out" || fail "XONE_GIT_SHA equal to XONE_PUBLIC_SHA was refused: $out"
ok "accepts XONE_GIT_SHA equal to XONE_PUBLIC_SHA"
out=$(rel XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_DIST="$W/d4")
[[ "$out" == *"WARNING: XONE_PUBLIC_SHA is not set"* ]] && [[ "$out" == *"stub cargo"* ]] || fail "a dry run without XONE_PUBLIC_SHA did not warn and continue: $out"
[[ "$out" != *"UNSIGNED STAGE"* ]] || fail "a dry run printed UNSIGNED STAGE: $out"
ok "a dry run without XONE_PUBLIC_SHA warns and falls back to HEAD"
out=$(rel XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_PUBLIC_SHA="$OTHER" XONE_DIST="$W/d4"); [[ "$out" == *"is not the checked-out commit"* ]] || fail "a dry run with a wrong XONE_PUBLIC_SHA was not refused: $out"
ok "a dry run with a XONE_PUBLIC_SHA that is not HEAD is refused"
grep -q 'XONE_PUBLIC_SHA' "$src/ci/release.sh" || fail "release.sh does not read XONE_PUBLIC_SHA"
# The commit in the provenance, the trusted comment and the image build is the public one: no raw rev-parse HEAD
# is used for a public field after the guard.
n=$(grep -c 'git rev-parse HEAD' "$src/ci/release.sh" || true)
[ "$n" = 1 ] || fail "ci/release.sh has $n 'git rev-parse HEAD' (expected only the guarded HEAD_SHA)"
ok "ci/release.sh reads HEAD once, for the guard"
# The signing key is pinned by key id (a placeholder secret is enough: the refusals come before it is read)
chmod 600 "$sec/placeholder.key"
out=$(rel XONE_PUBLIC_SHA="$HEAD" XONE_PUBLISH_KEY_ID=FBDFDB52E30E8421 XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_DIST="$W/d5"); [[ "$out" == *"backup key never signs"* ]] || fail "the backup key id was not refused: $out"
out=$(rel XONE_PUBLIC_SHA="$HEAD" XONE_PUBLISH_KEY_ID=1111111111111111 XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_DIST="$W/d5"); [[ "$out" == *"no pinned release key with the key id 1111111111111111"* ]] || fail "an unpinned key id was not refused: $out"
out=$(rel XONE_PUBLIC_SHA="$HEAD" XONE_PUBLISH_KEY_ID=0284f88ee0fdba19 XONE_MINISIGN_SECRET="$sec/placeholder.key" XONE_DIST="$W/d5"); [[ "$out" == *"16 upper-case hex digits"* ]] || fail "a malformed key id was not refused: $out"
ok "signing is pinned by key id: the backup id, an unpinned id and a malformed id are refused"
echo "test-release-provenance: PASS"
