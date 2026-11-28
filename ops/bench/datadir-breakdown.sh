#!/usr/bin/env bash
# Per-directory and per-table size breakdown of a node datadir (#149).
# Does not invent measurements. Pipe the output into the comparison doc.
set -euo pipefail
dir=${1:?usage: datadir-breakdown.sh <datadir>}
[ -d "$dir" ] || { echo "not a directory: $dir" >&2; exit 1; }
echo "# Datadir breakdown"
echo
echo "- path: \`$dir\`"
echo "- host: $(hostname)"
echo "- collected: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo
echo "## Top-level"
echo
echo "| path | size |"
echo "| --- | ---: |"
# Follow the usual layout: mdbx, ancient/segments, logs, jwt, nodekey, …
du -h -d 2 "$dir" 2>/dev/null | sort -h | awk '{print "| `"$2"` | "$1" |"}'
echo
echo "## Files over 10M"
echo
echo "| path | size |"
echo "| --- | ---: |"
find "$dir" -type f -size +10M -printf '%s\t%p\n' 2>/dev/null \
  | sort -n \
  | awk '{sz=$1; $1=""; printf "| `%s` | %s |\n", substr($0,2), sz}'
echo
if command -v mdstat >/dev/null 2>&1; then
  echo "## Engine stats"
  echo
  echo '```'
  mdstat "$dir" 2>/dev/null || true
  echo '```'
fi
