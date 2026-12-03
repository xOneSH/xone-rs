#!/usr/bin/env bash
# Commit rules of the rebuild plan B7. For every non-merge commit in <range> (default
# origin/main..HEAD): a maintainer commit (author email of a maintainer identity) has a
# maintainer author and committer and exactly the three B7 Co-authored-by trailers. A
# commit by an outside contributor is not held to the identity and trailer rules (the CLA
# in its pull request covers it).
# anil24593@gmail.com is a maintainer address: identity and trailer checks apply, but a
# match is a warning, not a failure. A GitHub web-UI squash may use committer
# noreply@github.com only when the author already passes (including that warning path).
# A title that starts with WIP or Draft (any case, then a colon, a space, or the end of
# the title) fails. No commit may name a tool or an AI as author. Exit 1 with one line
# per breach. Warnings go to stdout and do not change the exit code.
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
maint_email='^(29918376\+AnilChinchawale@users\.noreply\.github\.com|anil@xdcindia\.com|(270199611\+)?AnilChinchawaleXDC@users\.noreply\.github\.com|36405230\+MestryOmkar@users\.noreply\.github\.com|anil24593@gmail\.com)$'
# Listed maintainer address that warns instead of failing the identity check.
warn_email='^anil24593@gmail\.com$'
want=$(printf '%s\n' \
  'Co-authored-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>' \
  'Co-authored-by: AnilChinchawaleXDC <270199611+AnilChinchawaleXDC@users.noreply.github.com>' \
  'Co-authored-by: MestryOmkar <36405230+MestryOmkar@users.noreply.github.com>')
# a tool or an AI named as author, helper or generator
attr='claude|anthropic|chatgpt|openai|copilot|gemini|generated (with|by)|ai[- ]generated|co-authored-by:.*(bot|\[bot\])'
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
warn_ident() { echo "$1: warning: $2 uses anil24593@gmail.com; use a listed maintainer identity"; }
author_ok() { # $1 short, $2 "Name <email>", $3 email
  if grep -qxF -- "$2" <<<"$IDS"; then
    return 0
  elif printf '%s' "$(email_lc "$3")" | grep -Eq -- "$warn_email"; then
    warn_ident "$1" author
    return 0
  fi
  echo "$1: author is not a maintainer identity"
  return 1
}
committer_ok() { # $1 short, $2 "Name <email>", $3 email, $4 author_ok (0|1)
  if grep -qxF -- "$2" <<<"$IDS"; then
    return 0
  elif printf '%s' "$(email_lc "$3")" | grep -Eq -- "$warn_email"; then
    warn_ident "$1" committer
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
  if git log -1 --format=%ae "$c" | grep -Eiq -- "$maint_email"; then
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
  if git log -1 --format=%B "$c" | grep -Eiq -- "$attr"; then echo "$s: message names a tool or an AI"; fail=1; fi
done
exit $fail
