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
exit $fail
