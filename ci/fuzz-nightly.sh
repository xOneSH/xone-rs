#!/usr/bin/env bash
# Nightly-style fuzz run: build every cargo-fuzz target in fuzz/ and run each for a fixed
# time. Fails on the first crash and leaves the input in fuzz/artifacts/<target>/.
#
#   ci/fuzz-nightly.sh [seconds-per-target] [target ...]
#
# Env: FUZZ_TOOLCHAIN (default nightly), FUZZ_JOBS (targets run in parallel, default 1).
# Needs cargo-fuzz, a nightly toolchain and a C++ compiler (libfuzzer-sys builds libFuzzer).
set -euo pipefail
cd "$(dirname "$0")/../fuzz"
# The profile differential targets need the fuzz crate feature pq-profiles-lab (its optional edge to the profile
# crate). The public tree leaves them out and lists fuzz/fuzz_targets/pq_profile_*.rs in
# ci/public-snapshot-exclude.txt: build without the feature then, and only then. Absent and not listed fails.
prof_glob='fuzz/fuzz_targets/pq_profile_*.rs'
prof=0
for f in ../$prof_glob; do [ -e "$f" ] && prof=1; done
if [ "$prof" = 1 ]; then
  feat="--features pq-profiles-lab"
elif sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//' ../ci/public-snapshot-exclude.txt | grep -qxF -- "$prof_glob"; then
  feat=""
  echo "fuzz-nightly: SKIPPED the profile differential targets: $prof_glob is left out of this tree (listed in ci/public-snapshot-exclude.txt)"
else
  echo "fuzz-nightly: FAIL: no $prof_glob in this tree, and ci/public-snapshot-exclude.txt does not list it" >&2
  exit 1
fi
# Every [[bin]] of fuzz/Cargo.toml must point at a file that exists: cargo fuzz list, metadata and build all refuse
# the manifest otherwise, with an error that reads like a lockfile problem. Name the missing file instead.
missing=$(awk '/^\[\[bin\]\]/ { inb=1; nm=""; next } /^\[/ { inb=0 }
  inb && /^name *= */ { nm=$0; sub(/^name *= *"/, "", nm); sub(/".*/, "", nm) }
  inb && /^path *= */ { p=$0; sub(/^path *= *"/, "", p); sub(/".*/, "", p); print nm " fuzz/" p }' Cargo.toml |
  while read -r n f; do [ -e "../$f" ] || echo "$n:$f"; done)
if [ -n "$missing" ]; then
  for m in $missing; do echo "fuzz-nightly: FAIL: fuzz/Cargo.toml [[bin]] ${m%%:*} points at ${m#*:}, which is not in this tree" >&2; done
  exit 1
fi
secs="${1:-300}"
shift || true
tc="${FUZZ_TOOLCHAIN:-nightly}"
jobs="${FUZZ_JOBS:-1}"
if [ "$#" -gt 0 ]; then
  targets=("$@")
else
  # a read loop, not mapfile: macOS ships bash 3.2
  targets=()
  while IFS= read -r t; do targets+=("$t"); done < <(cargo "+$tc" fuzz list)
fi
[ "${#targets[@]}" -gt 0 ] || { echo "fuzz-nightly: no targets" >&2; exit 1; }
# fuzz/ is a workspace member, so the root Cargo.lock pins it; cargo fuzz build would rewrite a
# stale lock silently.
cargo "+$tc" metadata --locked --format-version 1 >/dev/null ||
  { echo "fuzz-nightly: cargo metadata --locked failed (every [[bin]] file exists, so Cargo.lock is likely stale); run 'cargo metadata --offline' at the root and commit it" >&2; exit 1; }
# $feat: pq-profiles-lab when the profile differential targets are in this tree (see above).
cargo "+$tc" fuzz build $feat
mkdir -p artifacts
fail=0
run() {
  local t="$1" log
  log="artifacts/$t.log"
  if cargo "+$tc" fuzz run $feat "$t" -- "-max_total_time=$secs" -rss_limit_mb=4096 >"$log" 2>&1; then
    echo "ok    $t ($(grep -c . "$log") log lines)"
  else
    echo "CRASH $t: see fuzz/artifacts/$t/ and fuzz/$log" >&2
    return 1
  fi
}
export -f run
export secs tc feat
printf '%s\n' "${targets[@]}" | xargs -P "$jobs" -I{} bash -c 'run {}' || fail=1
exit "$fail"
