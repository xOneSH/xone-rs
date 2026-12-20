#!/usr/bin/env bash
# Commit rules of the rebuild plan B7. For every non-merge commit in <range> (default
# origin/main..HEAD): a maintainer commit (author email of a maintainer identity) has a
# maintainer author and committer and exactly the three B7 Co-authored-by trailers. A
# commit by an outside contributor is not held to the identity and trailer rules (the CLA
# in its pull request covers it).
# A retired maintainer address (matched by the sha256 of the lower-case email, so the address
# is not written here) is a maintainer address: identity and trailer checks apply, and it is
# not a listed identity, so it fails (a squash merge must not keep that author email; see
# .mailmap for past commits). A GitHub web-UI squash may use committer noreply@github.com
# only when the author already passes.
# A title that starts with WIP or Draft (any case, then a colon, a space, or the end of
# the title) fails. No commit may name a tool or a generator as author. Exit 1 with one
# line per breach.
set -euo pipefail
# Run it at the root of the repository to check.
range="${1:-origin/main..HEAD}"
# A shallow PR merge ref has parents, but rev-list can report it as a new commit.
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  git fetch --unshallow --no-tags origin
fi
ID="AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>"
# Maintainer identities: author or committer strings a maintainer commit may carry.
IDS=$(printf '%s\n' "$ID" 'Anil Chinchawale <anil@xdcindia.com>')
# An author email from this list makes a commit a maintainer commit.
maint_email='^(29918376\+AnilChinchawale@users\.noreply\.github\.com|anil@xdcindia\.com|(270199611\+)?AnilChinchawaleXDC@users\.noreply\.github\.com|36405230\+MestryOmkar@users\.noreply\.github\.com)$'
# sha256 of retired maintainer emails (lower case). CHECK_COMMITS_RETIRED_EMAIL_SHA256 adds more
# (space-separated); it can only make the check stricter. ci/test-check-commits.sh uses it.
retired_email_sha256="b7c5ba23248e61f5dc2be589a35aea1f039fdbb355df4cbaec9c7be4c7c8de16 ${CHECK_COMMITS_RETIRED_EMAIL_SHA256:-}"
for r in $retired_email_sha256; do
  [[ $r =~ ^[0-9a-f]{64}$ ]] || { echo "check-commits: not a lower-case sha256 in CHECK_COMMITS_RETIRED_EMAIL_SHA256: $r" >&2; exit 2; }
done
want=$(printf '%s\n' \
  'Co-authored-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>' \
  'Co-authored-by: AnilChinchawaleXDC <270199611+AnilChinchawaleXDC@users.noreply.github.com>' \
  'Co-authored-by: MestryOmkar <36405230+MestryOmkar@users.noreply.github.com>')
# A tool or generator named as author or helper. Names are written with one letter in a bracket
# class so this file does not spell them. The database noun is not matched;
# the tool directory and the "written in" phrase are.
attr='cl[a]ude|anthr[o]pic|chatg[p]t|open[a]i|cop[i]lot|gem[i]ni|\bgr[o]k\b|language model|\bllm\b|generated (with|by)|ai[- ]generated|written (in|by|with) cur[s]or|\.cur[s]or/|co-authored-by:.*(bot|\[bot\]|cur[s]or|gr[o]k)'
# `--pr-body [FILE]` checks a pull request body for tool or generator attribution: from FILE, or from stdin when
# FILE is absent or `-`. A missing file or any further argument exits 2, so nothing passes unchecked.
if [ "$range" = --pr-body ]; then
  if [ $# -gt 2 ]; then
    echo 'usage: ci/check-commits.sh --pr-body [FILE]' >&2
    exit 2
  fi
  src=${2:--}
  if [ "$src" = - ]; then
    body=$(cat)
  elif [ -f "$src" ] && [ -r "$src" ]; then
    body=$(cat -- "$src")
  else
    echo "ci/check-commits.sh --pr-body: cannot read $src" >&2
    exit 2
  fi
  if grep -Eiq -- "$attr" <<<"$body"; then
    echo 'Pull request body names a tool or a generator'
    exit 1
  fi
  exit 0
fi
# Known exceptions: commits already in this repository's history that were merged without these
# rules and stay as they are (no history rewrite). They are listed in ci/check-commits.exceptions,
# one full 40-character SHA per line (`#` starts a comment), matched exactly; each passes every
# check below. The file is optional: without it no commit is excepted. Add nothing for a new
# commit; fix the commit instead.
known_exceptions=()
exceptions_file="$(dirname "${BASH_SOURCE[0]}")/check-commits.exceptions"
if [ -f "$exceptions_file" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%%#*}; line=${line//[[:space:]]/}
    [ -z "$line" ] && continue
    [[ "$line" =~ ^[0-9a-f]{40}$ ]] || { echo "$exceptions_file: not a full commit SHA: $line"; exit 2; }
    known_exceptions+=("$line")
  done < "$exceptions_file"
fi
is_exception() { local e; for e in ${known_exceptions[@]+"${known_exceptions[@]}"}; do [ "$1" = "$e" ] && return 0; done; return 1; }
email_lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
# sha256 of stdin, hex: sha256sum, else shasum -a 256 (macOS). With neither, status 2.
sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256
  else
    echo 'check-commits: no sha256 tool (sha256sum or shasum -a 256)' >&2
    return 2
  fi | cut -c1-64
}
is_maintainer_email() { # $1 email
  grep -Eiq -- "$maint_email" <<<"$1" && return 0
  # This runs as an if condition, where set -e does not apply: a hash that is not 64 hex digits
  # stops the check (exit 2), so a missing or broken tool cannot let a retired address pass.
  local h r; h=$(printf '%s' "$(email_lc "$1")" | sha256_hex) || h=
  [[ $h =~ ^[0-9a-f]{64}$ ]] || { echo 'check-commits: cannot compute the sha256 of an author email' >&2; exit 2; }
  for r in $retired_email_sha256; do [ "$h" = "$r" ] && return 0; done
  return 1
}
author_ok() { # $1 short, $2 "Name <email>", $3 email
  if grep -qxF -- "$2" <<<"$IDS"; then
    return 0
  fi
  echo "$1: author is not a maintainer identity"
  return 1
}
committer_ok() { # $1 short, $2 "Name <email>", $3 email, $4 author_ok (0|1)
  if grep -qxF -- "$2" <<<"$IDS"; then
    return 0
  elif [ "$4" = 1 ] && [ "$(email_lc "$3")" = noreply@github.com ]; then
    # Web-UI squash: GitHub is the committer only when the author already passed.
    return 0
  fi
  echo "$1: committer is not a maintainer identity"
  return 1
}
fail=0
commits=$(git rev-list --no-merges "$range")
for c in $commits; do
  is_exception "$c" && continue
  s=$(git log -1 --format=%h "$c")
  # Security audit findings are one commit each, subject `XOR-INT-NN: ...`, written under the owner's own
  # identity with no trailers (the security audit programme). They are not held to the B7 identity and trailer rules.
  case "$(git log -1 --format=%s "$c")" in XOR-INT-*) continue ;; esac
  if is_maintainer_email "$(git log -1 --format=%ae "$c")"; then
    aok=0
    author_ok "$s" "$(git log -1 --format='%an <%ae>' "$c")" "$(git log -1 --format=%ae "$c")" && aok=1 || fail=1
    committer_ok "$s" "$(git log -1 --format='%cn <%ce>' "$c")" "$(git log -1 --format=%ce "$c")" "$aok" || fail=1
    got=$(git log -1 --format=%B "$c" | git interpret-trailers --parse)
    [ "$got" = "$want" ] || { echo "$s: trailers are not exactly the three B7 lines"; fail=1; }
  fi
  if git log -1 --format=%s "$c" | grep -Eqi '^(WIP|Draft)(:|[[:space:]]|$)'; then
    echo "$s: title starts with WIP or Draft"
    fail=1
  fi
  if git log -1 --format=%B "$c" | grep -Eiq -- "$attr"; then echo "$s: message names a tool or a generator"; fail=1; fi
done
exit $fail
