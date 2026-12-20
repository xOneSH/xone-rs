#!/usr/bin/env bash
# notes-watch.sh
# Read the ethPandaOps notes listing, fetch the raw text of the notes that matter to us (slug pq-* or
# daisugi-*, "onboard" or "schedule" in the title or slug, and every note that last returned HTTP 403),
# take a sha256 of each, compare with notes-state.json and write a dated record to records/notes-<UTC stamp>.md.
# The record lists new notes, changed notes and notes that went from 403 to text (and the reverse).
# Read-only towards the remote: plain GET, no login, no cookies. Nothing is sent anywhere else.
# It does NOT schedule itself. The owner decides when it runs.
# Limits: at most one run per hour (a timestamp in the state file), and a stop after three failed fetches in a row.
# Exit 0: nothing changed. Exit 10: something changed (see the record). Exit 2: three failed fetches in a row.
# Exit 3: the last run was less than one hour ago; nothing was fetched.
# Env: NOTES_BASE (default https://notes.ethereum.org), NOTES_TEAM (default ethpandaops),
#      NOTES_STATE (default notes-state.json next to this script), NOTES_OUT (default records/ next to this script),
#      NOTES_NOW (epoch seconds; for tests only),
#      NOTES_MANIFEST (default networks.toml beside this script). Every [[note]] slug is fetched even
#      when the filter below would skip it. A 404 on one of those slugs is "not published" and does
#      not count toward the three-failure stop. A pin listed in the manifest and absent from the
#      downloaded text is a pin move.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${NOTES_BASE:-https://notes.ethereum.org}
team=${NOTES_TEAM:-ethpandaops}
state=${NOTES_STATE:-$here/notes-state.json}
outdir=${NOTES_OUT:-$here/records}
now=${NOTES_NOW:-$(date +%s)}
min_gap=3600
max_fail=3
ua="notes-watch/1.0 (read-only)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$outdir"
[ -f "$state" ] || echo '{"last_run_epoch":0,"notes":{}}' > "$state"

# Once per hour: the timestamp is written before the first fetch, so a failed run also counts.
last=$(jq -r '.last_run_epoch // 0' "$state")
if [ $((now - last)) -lt "$min_gap" ]; then
  echo "notes-watch: last run $(date -u -d "@$last" '+%Y-%m-%d %H:%M UTC'), less than one hour ago; nothing fetched" >&2
  exit 3
fi
jq --argjson t "$now" '.last_run_epoch = $t' "$state" > "$work/s" && mv "$work/s" "$state"

stamp=$(date -u -d "@$now" +%Y%m%dT%H%M%SZ)
out=$outdir/notes-$stamp.md
fails=0
code=000
# get <url> <file> [soft]: set $code to the HTTP status (000 if curl failed). Anything but 200 and 403
# is a failed fetch; the third one in a row ends the run (this runs in the main shell, not a subshell,
# so the exit counts). A soft 404 is a manifest note that is not published yet: it does not count.
get() {
  code=$(curl -q -sS --max-time 30 -A "$ua" -o "$2" -w '%{http_code}' "$1" 2>/dev/null) || code=000
  if [ "$code" = 200 ] || [ "$code" = 403 ] || { [ "$code" = 404 ] && [ "${3:-}" = soft ]; }; then fails=0; else
    fails=$((fails + 1))
    if [ "$fails" -ge "$max_fail" ]; then
      {
        echo "# ethPandaOps notes watch, $(date -u -d "@$now" '+%Y-%m-%d %H:%M UTC')"
        echo
        echo "Stopped after $max_fail failed fetches in a row (last: HTTP $code). The note state was not updated."
      } > "$out"
      echo "$out"
      echo "notes-watch: $max_fail failed fetches in a row; stopped" >&2
      exit 2
    fi
  fi
}

new_state=$(jq '.' "$state")
# Without a listing nothing else can run, so a failed listing ends the run at once (exit 2, state kept).
get "$base/api/@$team/overview" "$work/list.json"
if [ "$code" != 200 ] || ! jq -e '.notes | type == "array"' "$work/list.json" > /dev/null 2>&1; then
  echo "notes-watch: listing failed (HTTP $code)" >&2
  exit 2
fi

# Filter: slug pq-* or daisugi-*, "onboard" or "schedule" in title or slug, or a 403 in the saved state.
jq -r --slurpfile st "$state" '
  [.notes[] | {slug: (.permalink // .shortId // .id), title: (.title // ""), last: (.lastchangeAt // "")}
   | select(.slug != null)
   | select((.slug | test("^(pq-|daisugi-)"))
            or ((.title + " " + .slug) | test("onboard|schedule"; "i"))
            or (($st[0].notes[.slug].status // 0) == 403))]
  | .[] | [.slug, .title, .last] | @tsv' "$work/list.json" > "$work/wanted.tsv"

# [[note]] slugs from the manifest, including ones the filter does not match (orb-*, hegota-*).
manifest=${NOTES_MANIFEST:-$here/networks.toml}
declare -A manifest_slug=()
if [ -f "$manifest" ]; then
  while read -r slug; do
    [ -n "$slug" ] || continue
    manifest_slug["$slug"]=1
    grep -q "^${slug}"$'\t' "$work/wanted.tsv" && continue
    title=$(NOTES_MANIFEST="$manifest" "$here/manifest.py" note "$slug" name 2>/dev/null || echo "$slug")
    printf '%s\t%s\t\n' "$slug" "$title" >> "$work/wanted.tsv"
  done < <(NOTES_MANIFEST="$manifest" "$here/manifest.py" notes 2>/dev/null || true)
fi

new=() changed=() opened=() blocked=() pin_moved=()
while IFS=$'\t' read -r slug title last; do
  [[ $slug =~ ^[A-Za-z0-9._-]+$ ]] || continue
  soft=""
  [ -n "${manifest_slug[$slug]:-}" ] && soft=soft
  get "$base/@$team/$slug/download" "$work/raw" "$soft"
  prev_status=$(jq -r --arg s "$slug" '.notes[$s].status // empty' "$state")
  prev_sha=$(jq -r --arg s "$slug" '.notes[$s].sha256 // empty' "$state")
  case $code in
    200) sha=$(sha256sum "$work/raw" | cut -d' ' -f1) ;;
    403) sha="" ;;
    404)
      # A manifest note that is not published yet is recorded, and is not a failed fetch.
      [ "$soft" = soft ] || continue
      sha=""
      ;;
    *) continue ;; # failed fetch: keep the old entry
  esac
  line="- \`$slug\` ($title), last change $last"
  if [ -z "$prev_status" ]; then
    new+=("$line, HTTP $code${sha:+, sha256 \`${sha:0:16}\`}")
  elif [ "$prev_status" = 403 ] && [ "$code" = 200 ]; then
    opened+=("$line, sha256 \`${sha:0:16}\`")
  elif [ "$prev_status" = 200 ] && [ "$code" = 403 ]; then
    blocked+=("$line, was sha256 \`${prev_sha:0:16}\`")
  elif [ "$code" = 200 ] && [ "$sha" != "$prev_sha" ]; then
    changed+=("$line, sha256 \`${prev_sha:0:16}\` -> \`${sha:0:16}\`")
  fi
  if [ "$code" = 200 ] && [ -n "${manifest_slug[$slug]:-}" ]; then
    pins=$(NOTES_MANIFEST="$manifest" "$here/manifest.py" note "$slug" pins 2>/dev/null || true)
    for p in $pins; do
      grep -q "$p" "$work/raw" || pin_moved+=("$line, pin \`$p\` is no longer in the note")
    done
  fi
  new_state=$(jq --arg s "$slug" --arg t "$title" --arg l "$last" --arg h "$sha" --argjson c "$code" \
    '.notes[$s] = {title: $t, lastchange: $l, status: $c, sha256: $h}' <<< "$new_state")
done < "$work/wanted.tsv"

total=$(wc -l < "$work/wanted.tsv")
section() { # section <title> <items...>
  local t=$1; shift
  echo "## $t"; echo
  if [ $# -eq 0 ]; then echo "None."; else printf '%s\n' "$@"; fi
  echo
}
{
  echo "# ethPandaOps notes watch, $(date -u -d "@$now" '+%Y-%m-%d %H:%M UTC')"
  echo
  echo "Source: $base/api/@$team/overview. Notes checked: $total."
  echo
  section "New notes" "${new[@]}"
  section "Changed notes" "${changed[@]}"
  section "Notes that went from 403 to text" "${opened[@]}"
  section "Notes that went from text to 403" "${blocked[@]}"
  section "Pin moves" "${pin_moved[@]}"
  [ $((${#new[@]} + ${#changed[@]} + ${#opened[@]} + ${#blocked[@]} + ${#pin_moved[@]})) -ne 0 ] || echo "No change."
} > "$out"
jq '.' <<< "$new_state" > "$work/s" && mv "$work/s" "$state"
echo "$out"
[ $((${#new[@]} + ${#changed[@]} + ${#opened[@]} + ${#blocked[@]} + ${#pin_moved[@]})) -eq 0 ] || exit 10
