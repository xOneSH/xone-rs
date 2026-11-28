#!/usr/bin/env bash
# Nightly-style fuzz run (#2082): build every cargo-fuzz target in fuzz/ and run each for a fixed
# time. Fails on the first crash and leaves the input in fuzz/artifacts/<target>/.
#
#   ci/fuzz-nightly.sh [seconds-per-target] [target ...]
#
# Env: FUZZ_TOOLCHAIN (default nightly), FUZZ_JOBS (targets run in parallel, default 1).
# Needs cargo-fuzz, a nightly toolchain and a C++ compiler (libfuzzer-sys builds libFuzzer).
set -euo pipefail
cd "$(dirname "$0")/../fuzz"
secs="${1:-300}"
shift || true
tc="${FUZZ_TOOLCHAIN:-nightly}"
jobs="${FUZZ_JOBS:-1}"
if [ "$#" -gt 0 ]; then
  targets=("$@")
else
  mapfile -t targets < <(cargo "+$tc" fuzz list)
fi
[ "${#targets[@]}" -gt 0 ] || { echo "fuzz-nightly: no targets" >&2; exit 1; }
cargo "+$tc" fuzz build
mkdir -p artifacts
fail=0
run() {
  local t="$1" log
  log="artifacts/$t.log"
  if cargo "+$tc" fuzz run "$t" -- "-max_total_time=$secs" -rss_limit_mb=4096 >"$log" 2>&1; then
    echo "ok    $t ($(grep -c . "$log") log lines)"
  else
    echo "CRASH $t: see fuzz/artifacts/$t/ and fuzz/$log" >&2
    return 1
  fi
}
export -f run
export secs tc
printf '%s\n' "${targets[@]}" | xargs -P "$jobs" -I{} bash -c 'run {}' || fail=1
exit "$fail"
