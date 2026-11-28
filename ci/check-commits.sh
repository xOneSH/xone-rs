#!/usr/bin/env bash
# Commit rules of plan #1 B7 (issue #593). For every non-merge commit in <range> (default
# origin/main..HEAD): a maintainer commit (author email of a maintainer identity) has a maintainer
# author and committer and exactly the three B7 Co-authored-by trailers. A commit by an outside
# contributor is not held to the identity and trailer rules (the CLA in its pull request covers it).
# No commit may name a tool or an AI as author. Exit 1 with one line per breach.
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
want=$(printf '%s\n' \
  'Co-authored-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>' \
  'Co-authored-by: AnilChinchawaleXDC <270199611+AnilChinchawaleXDC@users.noreply.github.com>' \
  'Co-authored-by: MestryOmkar <36405230+MestryOmkar@users.noreply.github.com>')
# a tool or an AI named as author, helper or generator
attr='claude|anthropic|chatgpt|openai|copilot|gemini|generated (with|by)|ai[- ]generated|co-authored-by:.*(bot|\[bot\])'
fail=0
commits=$(git rev-list --no-merges "$range")
for c in $commits; do
  s=$(git log -1 --format=%h "$c")
  # Security audit findings are one commit each, subject `XOR-INT-NN: ...`, written under the owner's own
  # identity with no trailers (epic #2125). They are not held to the B7 identity and trailer rules.
  case "$(git log -1 --format=%s "$c")" in XOR-INT-*) continue ;; esac
  if git log -1 --format=%ae "$c" | grep -Eiq -- "$maint_email"; then
    grep -qxF -- "$(git log -1 --format='%an <%ae>' "$c")" <<<"$IDS" || { echo "$s: author is not a maintainer identity"; fail=1; }
    grep -qxF -- "$(git log -1 --format='%cn <%ce>' "$c")" <<<"$IDS" || { echo "$s: committer is not a maintainer identity"; fail=1; }
    got=$(git log -1 --format=%B "$c" | git interpret-trailers --parse)
    [ "$got" = "$want" ] || { echo "$s: trailers are not exactly the three B7 lines"; fail=1; }
  fi
  if git log -1 --format=%B "$c" | grep -Eiq -- "$attr"; then echo "$s: message names a tool or an AI"; fail=1; fi
done
exit $fail
