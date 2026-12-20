#!/usr/bin/env bash
# Failing fixtures of ci/check-commits.sh: one throwaway repository, one commit per breach.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
cd "$t"; git init -q .
ID_N=AnilChinchawale; ID_E=29918376+AnilChinchawale@users.noreply.github.com
T1='Co-authored-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>'
T2='Co-authored-by: AnilChinchawaleXDC <270199611+AnilChinchawaleXDC@users.noreply.github.com>'
V="Gr""ok"   # the vendor word is built from parts, as ci/tests/test_no_vendor_names.py does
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
mk a $ID_N $'subject\n\nvia '"$V"$'\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"; expect "vendor-name attribution fails" 1
mk a $ID_N $'subject\n\nnotes from a language model\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"; expect "language-model attribution fails" 1
mk a $ID_N $'subject\n\nsee .cursor/skills/verify-invariants\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"; expect "tool directory path fails" 1
mk a $ID_N $'subject\n\nWritten in Cursor\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"; expect "Written in Cursor fails" 1
mk a $ID_N $'subject\n\nresume from a cursor\n\n'"$T1"$'\n'"$T2"$'\n'"$T3"; expect "database cursor wording passes" 0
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


# A retired maintainer address is a maintainer address but not a listed identity: it fails. The
# fixture address is added through CHECK_COMMITS_RETIRED_EMAIL_SHA256 (mixed case: matched lower case).
RETIRED=Retired.Maintainer@example.invalid
CHECK_COMMITS_RETIRED_EMAIL_SHA256=$(printf '%s' retired.maintainer@example.invalid | sha256sum | cut -c1-64)
export CHECK_COMMITS_RETIRED_EMAIL_SHA256
mk_mail() { # name author-name author-email committer-name committer-email message
  echo "$1" > f; git add f
  GIT_AUTHOR_NAME="$2" GIT_AUTHOR_EMAIL="$3" GIT_COMMITTER_NAME="$4" GIT_COMMITTER_EMAIL="$5" \
    git commit -q -m "$6"; }
mk_mail a "Anil Chinchawale" "$RETIRED" "Anil Chinchawale" "$RETIRED" "$good"
expect "retired address author and committer fail" 1
mk_mail a "Anil Chinchawale" "$RETIRED" "Anil Chinchawale" "$RETIRED" "$good"
check || true
grep -q 'author is not a maintainer identity' "$t/out" \
  && echo "ok    retired address failure text" \
  || { echo "FAIL  retired address failure text"; cat "$t/out"; fail=1; }
git reset -q --hard "$base"
mk_mail a "Anil Chinchawale" "$RETIRED" "Anil Chinchawale" "$RETIRED" $'subject\n\nbody'
expect "retired address without trailers fails" 1
# No sha256 tool: the check stops with exit 2, it does not pass the retired address. With only
# shasum, the fallback still fails it (exit 1). PATH holds links to every other command.
nohash="$t/nohash"; mkdir "$nohash"
IFS=: read -ra path_dirs <<<"$PATH"
for d in "${path_dirs[@]}"; do
  for f in "$d"/*; do
    n=${f##*/}
    case $n in sha256sum|shasum|shasum5*) continue ;; esac
    if [ -x "$f" ] && [ ! -e "$nohash/$n" ]; then ln -s "$f" "$nohash/$n"; fi
  done
done
mk_mail a "Anil Chinchawale" "$RETIRED" "Anil Chinchawale" "$RETIRED" "$good"
rc=0; PATH="$nohash" "$here/ci/check-commits.sh" "$base..HEAD" >"$t/out" 2>&1 || rc=$?
if [ "$rc" = 2 ] && grep -q 'no sha256 tool' "$t/out"; then
  echo "ok    no sha256 tool exits 2"
else
  echo "FAIL  no sha256 tool exits 2 (exit $rc)"; cat "$t/out"; fail=1
fi
if shasum_bin=$(command -v shasum); then
  ln -s "$shasum_bin" "$nohash/shasum"
  rc=0; PATH="$nohash" "$here/ci/check-commits.sh" "$base..HEAD" >"$t/out" 2>&1 || rc=$?
  if [ "$rc" = 1 ] && grep -q 'author is not a maintainer identity' "$t/out"; then
    echo "ok    shasum fallback fails the retired address"
  else
    echo "FAIL  shasum fallback fails the retired address (exit $rc)"; cat "$t/out"; fail=1
  fi
else
  echo "skip  shasum fallback: no shasum on this host"
fi
git reset -q --hard "$base"
rc=0; CHECK_COMMITS_RETIRED_EMAIL_SHA256=not-a-hash "$here/ci/check-commits.sh" "$base..HEAD" >"$t/out" 2>&1 || rc=$?
if [ "$rc" = 2 ]; then
  echo "ok    a malformed retired sha256 exits 2"
else
  echo "FAIL  a malformed retired sha256 exits 2 (exit $rc)"; cat "$t/out"; fail=1
fi
# A known exception (ci/check-commits.exceptions) is skipped: check the first SHA listed there when
# the file and that commit are present; a tree without the file skips this case.
exf="$here/ci/check-commits.exceptions"
ex=$(grep -m1 -oE '^[[:space:]]*[0-9a-f]{40}' "$exf" 2>/dev/null) || ex=""
ex=${ex//[[:space:]]/}
if [ -z "$ex" ]; then
  echo "skip  listed exception: ci/check-commits.exceptions is not in this tree or lists no SHA"
elif git --git-dir="$here/.git" cat-file -e "$ex^{commit}" 2>/dev/null; then
  if (cd "$here" && ci/check-commits.sh "$ex^..$ex")  >"$t/out" 2>&1; then echo "ok    listed exception passes"
  else echo "FAIL  listed exception"; cat "$t/out"; fail=1; fi
fi

# GitHub web-UI squash: noreply@github.com committer is allowed only when the author passes.
mk_mail a "Anil Chinchawale" "anil@xdcindia.com" "GitHub" "noreply@github.com" "$good"
expect "web-UI squash with a passing author passes" 0
mk_mail a "Anil Chinchawale" "$RETIRED" "GitHub" "noreply@github.com" "$good"
expect "web-UI squash with a retired address author fails" 1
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

# --pr-body: the body comes from stdin or from a file argument; a stray argument or an unreadable
# file must not pass silently.
cd "$t"
printf 'Adds a fixture.\n' > "$t/good-body.md"
printf 'Adds a fixture.\n\nGenerated with a tool\n' > "$t/bad-body.md"
body() { # label want(0|1|2) args...: run --pr-body with the remaining args, stdin from good-body
  local label=$1 want=$2; shift 2
  local got=0
  "$here/ci/check-commits.sh" --pr-body "$@" >"$t/out" 2>&1 || got=$?
  [ "$got" = "$want" ] && echo "ok    $label" || { echo "FAIL  $label (exit $got, want $want)"; cat "$t/out"; fail=1; }; }
body "pr body on stdin passes" 0 < "$t/good-body.md"
body "attribution in pr body on stdin fails" 1 < "$t/bad-body.md"
body "pr body file passes" 0 "$t/good-body.md" < /dev/null
body "attribution in pr body file fails" 1 "$t/bad-body.md" < /dev/null
body "pr body file '-' reads stdin" 1 - < "$t/bad-body.md"
body "missing pr body file fails" 2 "$t/no-such-body.md" < /dev/null
body "stray argument after the pr body file fails" 2 "$t/bad-body.md" extra < "$t/good-body.md"
body "stray argument with a good body file fails" 2 "$t/good-body.md" extra < "$t/good-body.md"

# Historical main window used as a fixture (looked up by subject, no hard-coded SHAs):
# web-UI squashes, the retired address (built-in sha256 only), and two titles that start with WIP.
# That window is already on main; this is the only place those WIP titles are expected to fail.
cd "$here"
hist_git=(git --git-dir="$here/.git" --work-tree="$here")
hist_end=$("${hist_git[@]}" log origin/main --format=%H --grep='^XDPoS_getBlockInfoByEpochNum matches the deployed geth-XDC build' | head -1)
hist_first=$("${hist_git[@]}" log origin/main --format=%H --grep='^Restart after header pruning: check the genesis from the chain marker' | head -1)
wip_heap=$("${hist_git[@]}" log origin/main --format=%h --grep='^WIP: heap growth repro' | head -1)
wip_snap=$("${hist_git[@]}" log origin/main --format=%h --grep='^WIP: snapshot seed' | head -1)
squash_sec=$("${hist_git[@]}" log origin/main --format=%h --grep='SECURITY.md: link the private vulnerability report form' | head -1)
squash_v1=$("${hist_git[@]}" log origin/main --format=%h --grep='^XDPoS_getBlockInfoByEpochNum: answer a V1 epoch as XDPoSChain v3' | head -1)
hist_have=1
for c in "$hist_end" "$hist_first" "$wip_heap" "$wip_snap" "$squash_sec" "$squash_v1"; do
  [ -n "$c" ] && "${hist_git[@]}" cat-file -e "$c^{commit}" 2>/dev/null || hist_have=0
done
[ "$hist_have" = 1 ] && { "${hist_git[@]}" cat-file -e "$hist_first^^{commit}" 2>/dev/null || hist_have=0; }
if [ "$hist_have" = 0 ]; then
  echo "skip  historical fixture range: its commits are not in this repository"
else
  hist_base=$("${hist_git[@]}" rev-parse "$hist_first^")
  if "${hist_git[@]}" -c safe.directory="$here" log -1 --format=%H >/dev/null 2>&1; then :; fi
  if CHECK_COMMITS_RETIRED_EMAIL_SHA256='' "$here/ci/check-commits.sh" "$hist_base..$hist_end" >"$t/out" 2>&1; then
    echo "FAIL  historical fixture range should fail on WIP titles"; cat "$t/out"; fail=1
  else
    ok=1
    grep -q "$wip_heap: title starts with WIP or Draft" "$t/out" || { echo "FAIL  historical WIP heap title"; ok=0; }
    grep -q "$wip_snap: title starts with WIP or Draft" "$t/out" || { echo "FAIL  historical WIP snapshot title"; ok=0; }
    grep -q "$squash_sec: " "$t/out" && { echo "FAIL  historical web-UI squash (SECURITY) should pass"; ok=0; }
    grep -q "$squash_v1: " "$t/out" && { echo "FAIL  historical web-UI squash (V1 epoch) should pass"; ok=0; }
    # Unlisted commits by the retired address in the window fail on the author identity.
    fail_n=$(grep -c 'author is not a maintainer identity' "$t/out" || true)
    [ "$fail_n" -ge 1 ] || { echo "FAIL  historical retired address failure missing"; ok=0; }
    if [ "$ok" = 1 ]; then echo "ok    historical fixture range (WIP fail, squashes pass, retired address fails)"; else cat "$t/out"; fail=1; fi
  fi
fi
exit $fail
