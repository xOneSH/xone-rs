#!/usr/bin/env bash
# Failing fixtures of ci/check-commits.sh: one throwaway repository, one commit per breach.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
cd "$t"; git init -q .
ID_N=AnilChinchawale; ID_E=29918376+AnilChinchawale@users.noreply.github.com
T1='Co-authored-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>'
T2='Co-authored-by: AnilChinchawaleXDC <270199611+AnilChinchawaleXDC@users.noreply.github.com>'
T3='Co-authored-by: MestryOmkar <36405230+MestryOmkar@users.noreply.github.com>'
mk() { # name author-name message
  echo "$1" > f; git add f
  GIT_AUTHOR_NAME="$2" GIT_AUTHOR_EMAIL=$ID_E GIT_COMMITTER_NAME=${4:-$ID_N} GIT_COMMITTER_EMAIL=$ID_E \
    git commit -q -m "$3"; }
good=$'subject\n\nbody\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"
mk base $ID_N "base"; base=$(git rev-parse HEAD)
check() { "$here/ci/check-commits.sh" "$base..HEAD" >"$t/out" 2>&1; }
fail=0
expect() { # label want(0|1)
  if check; then got=0; else got=1; fi
  [ "$got" = "$2" ] && echo "ok    $1" || { echo "FAIL  $1 (exit $got)"; cat "$t/out"; fail=1; }
  git reset -q --hard "$base"; }
mk a $ID_N "$good";                                         expect "correct commit passes" 0
mk a "Someone Else" "$good";                                expect "wrong author fails" 1
mk a $ID_N "$good" "Someone Else";                          expect "wrong committer fails" 1
mk a $ID_N $'subject\n\n'"$T1"$'\n'"$T2";                   expect "missing trailer fails" 1
mk a $ID_N "$good"$'\nCo-authored-by: Extra <extra@example.com>'; expect "fourth trailer fails" 1
mk a $ID_N "$good"$'\nSigned-off-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>'; expect "other trailer fails" 1
mk a $ID_N $'subject\n\nGenerated with a tool\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"; expect "attribution line fails" 1
mk2() { # name author "Name <email>" message: an outside contributor's commit
  echo "$1" > f; git add f
  GIT_AUTHOR_NAME="${2% <*}" GIT_AUTHOR_EMAIL=$(sed 's/.*<\(.*\)>/\1/' <<<"$2") \
    GIT_COMMITTER_NAME="${2% <*}" GIT_COMMITTER_EMAIL=$(sed 's/.*<\(.*\)>/\1/' <<<"$2") git commit -q -m "$3"; }
mk2 a "Ada Contributor <ada@example.com>" $'fix: a typo\n\nRefs #1';  expect "outside contributor without trailers passes" 0
mk2 a "Ada Contributor <ada@example.com>" $'fix: a typo\n\nGenerated with a tool'; expect "outside attribution line fails" 1
mk2 a "Anil Chinchawale <anil@xdcindia.com>" "$good";        expect "maintainer squash identity passes" 0
mk2 a "Anil Chinchawale <anil@xdcindia.com>" $'subject\n\nbody'; expect "maintainer without trailers fails" 1
mk a "Someone Else" $'XOR-INT-01: audit finding\n\nRefs #1';  expect "audit finding commit is exempt" 0
mk a "Someone Else" $'XOR-INT: not an audit finding id\n\nRefs #1'; expect "XOR-INT without a dash after the prefix is not exempt" 1
mk a "Someone Else" $'fix: XOR-INT-01 in the middle\n\nRefs #1'; expect "ID not at the start is not exempt" 1


# anil24593@gmail.com is a maintainer address: checks apply, but the address is a warning.
GMAIL=anil24593@gmail.com
mk_mail() { # name author-name author-email committer-name committer-email message
  echo "$1" > f; git add f
  GIT_AUTHOR_NAME="$2" GIT_AUTHOR_EMAIL="$3" GIT_COMMITTER_NAME="$4" GIT_COMMITTER_EMAIL="$5" \
    git commit -q -m "$6"; }
mk_mail a "Anil Chinchawale" "$GMAIL" "Anil Chinchawale" "$GMAIL" "$good"
expect "anil24593 author and committer warn and pass" 0
# expect() already reset; also confirm the warning text on a fresh commit
mk_mail a "Anil Chinchawale" "$GMAIL" "Anil Chinchawale" "$GMAIL" "$good"
check || true
grep -q 'warning: author uses anil24593@gmail.com' "$t/out" \
  && grep -q 'warning: committer uses anil24593@gmail.com' "$t/out" \
  && echo "ok    anil24593 warning text" \
  || { echo "FAIL  anil24593 warning text"; cat "$t/out"; fail=1; }
git reset -q --hard "$base"
mk_mail a "Anil Chinchawale" "$GMAIL" "Anil Chinchawale" "$GMAIL" $'subject\n\nbody'
expect "anil24593 without trailers fails" 1

# GitHub web-UI squash: noreply@github.com committer is allowed only when the author passes.
mk_mail a "Anil Chinchawale" "anil@xdcindia.com" "GitHub" "noreply@github.com" "$good"
expect "web-UI squash with a passing author passes" 0
mk_mail a "Anil Chinchawale" "$GMAIL" "GitHub" "noreply@github.com" "$good"
expect "web-UI squash with anil24593 author warns and passes" 0
mk_mail a "Anil Chinchawale" "$GMAIL" "GitHub" "noreply@github.com" "$good"
check || true
grep -q 'warning: author uses anil24593@gmail.com' "$t/out" \
  && ! grep -q 'committer is not a maintainer identity' "$t/out" \
  && echo "ok    web-UI squash anil24593 warning only" \
  || { echo "FAIL  web-UI squash anil24593 warning only"; cat "$t/out"; fail=1; }
git reset -q --hard "$base"
# noreply@github.com as author is not a maintainer; rules do not apply (outside contributor)
mk_mail a "GitHub" "noreply@github.com" "GitHub" "noreply@github.com" $'fix: typo\n\nRefs #1'
expect "noreply author is outside and passes without trailers" 0
# a maintainer author that does not pass, with a GitHub committer, still fails the author check
# (AnilChinchawaleXDC is a maintainer email but not a listed identity string)
mk_mail a "AnilChinchawaleXDC" "270199611+AnilChinchawaleXDC@users.noreply.github.com" \
  "GitHub" "noreply@github.com" "$good"
expect "web-UI squash with a non-listed maintainer author fails" 1

# WIP / Draft titles fail (any case, then a colon, a space, or the end of the title).
mk a $ID_N $'WIP: not ready\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"
expect "WIP title fails" 1
mk a $ID_N $'Draft: not ready\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"
expect "Draft title fails" 1
mk a $ID_N $'wip: not ready\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"
expect "lowercase wip title fails" 1
mk a $ID_N $'WIP\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"
expect "WIP title with no suffix fails" 1
mk a $ID_N $'Drafting the change\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"
expect "title that only starts with Drafting passes" 0

# A shallow PR merge ref is not a new commit; its real branch commits keep the rules.
mk main $ID_N "main"
git branch -M main
git checkout -q -b feature "$base"
mk feature $ID_N "$good"
git checkout -q main
GIT_AUTHOR_NAME="Someone Else" GIT_COMMITTER_NAME="Someone Else" \
  GIT_AUTHOR_EMAIL=$ID_E GIT_COMMITTER_EMAIL=$ID_E \
  git merge -q --no-ff -X ours feature -m "synthetic merge"
git init -q --bare "$t/origin.git"
git --git-dir="$t/origin.git" symbolic-ref HEAD refs/heads/main
git remote add origin "$t/origin.git"
git push -q origin main:main feature:feature HEAD:refs/pull/1/merge
git clone -q --depth 1 --no-checkout "file://$t/origin.git" "$t/shallow"
cd "$t/shallow"
git fetch -q --depth 1 origin refs/pull/1/merge
git checkout -q FETCH_HEAD
git fetch -q --depth 1 origin main
if "$here/ci/check-commits.sh" origin/main..HEAD >"$t/out" 2>&1; then
  echo "ok    shallow PR merge passes"
else
  echo "FAIL  shallow PR merge"; cat "$t/out"; fail=1
fi

# Historical main window used as a fixture (looked up by subject, no hard-coded SHAs):
# web-UI squashes, the anil24593 address, and two titles that start with WIP.
# That window is already on main; this is the only place those WIP titles are expected to fail.
cd "$here"
hist_git=(git --git-dir="$here/.git" --work-tree="$here")
hist_end=$("${hist_git[@]}" log origin/main --format=%H --grep='^XDPoS_getBlockInfoByEpochNum matches the deployed geth-XDC build' | head -1)
hist_first=$("${hist_git[@]}" log origin/main --format=%H --grep='^Restart after header pruning: check the genesis from the chain marker' | head -1)
wip_heap=$("${hist_git[@]}" log origin/main --format=%h --grep='^WIP: heap growth repro' | head -1)
wip_snap=$("${hist_git[@]}" log origin/main --format=%h --grep='^WIP: snapshot seed' | head -1)
squash_sec=$("${hist_git[@]}" log origin/main --format=%h --grep='SECURITY.md: link the private vulnerability report form' | head -1)
squash_v1=$("${hist_git[@]}" log origin/main --format=%h --grep='^XDPoS_getBlockInfoByEpochNum: answer a V1 epoch as XDPoSChain v3' | head -1)
if [ -z "$hist_end" ] || [ -z "$hist_first" ] || [ -z "$wip_heap" ] || [ -z "$wip_snap" ] || [ -z "$squash_sec" ] || [ -z "$squash_v1" ]; then
  echo "FAIL  historical fixture range not found on origin/main"; fail=1
else
  hist_base=$("${hist_git[@]}" rev-parse "$hist_first^")
  if "${hist_git[@]}" -c safe.directory="$here" log -1 --format=%H >/dev/null 2>&1; then :; fi
  if "$here/ci/check-commits.sh" "$hist_base..$hist_end" >"$t/out" 2>&1; then
    echo "FAIL  historical fixture range should fail on WIP titles"; cat "$t/out"; fail=1
  else
    ok=1
    grep -q "$wip_heap: title starts with WIP or Draft" "$t/out" || { echo "FAIL  historical WIP heap title"; ok=0; }
    grep -q "$wip_snap: title starts with WIP or Draft" "$t/out" || { echo "FAIL  historical WIP snapshot title"; ok=0; }
    grep -q "$squash_sec: " "$t/out" && { echo "FAIL  historical web-UI squash (SECURITY) should pass"; ok=0; }
    grep -q "$squash_v1: " "$t/out" && { echo "FAIL  historical web-UI squash (V1 epoch) should pass"; ok=0; }
    # Every anil24593 commit in the window warns; the two web-UI squashes above do not.
    warn_n=$(grep -c 'warning: author uses anil24593@gmail.com' "$t/out" || true)
    [ "$warn_n" -ge 1 ] || { echo "FAIL  historical anil24593 warning missing"; ok=0; }
    if [ "$ok" = 1 ]; then echo "ok    historical fixture range (WIP fail, squashes pass, anil24593 warns)"; else cat "$t/out"; fail=1; fi
  fi
fi
exit $fail
