#!/usr/bin/env bash
# Optional non-portable release artifacts (refs #2370, tracker #2353).
#   ci/build-maxperf.sh              # fat LTO, default (portable) target-cpu
#   ci/build-maxperf.sh --cpu-v3     # also -C target-cpu=x86-64-v3
#   ci/build-maxperf.sh --pgo-help   # print cargo-pgo steps; does not train
# This is not the published `release` tarball. The JIT path in #2370 / #536 is on hold.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  sed -n '2,6p' "$0" | sed 's/^# \?//'
}

cpu_v3=0
while [ $# -gt 0 ]; do
  case "$1" in
    --cpu-v3) cpu_v3=1 ;;
    --pgo-help)
      cat <<'PGO'
PGO (optional, cargo-pgo). Train only on the #2353 fixtures or an equivalent
local replay; do not ship a PGO binary trained on a different machine's CPU
as the default artifact.

  cargo install cargo-pgo --locked
  cargo pgo instrument -- cargo build --profile maxperf --no-default-features -p xone
  # run the five-fixture engine-API replay (fresh datadir, newPayloadV4 + FCU) against the
  # instrumented binary, or `ci/build-maxperf.sh` does not do this itself
  cargo pgo optimize -- cargo build --profile maxperf --no-default-features -p xone

Measure all five fixtures before and after. Keep a step only when the compute
fixture moves by more than host noise (about 10 %). See docs/ops/release-builds.md.
PGO
      exit 0
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

export CARGO_INCREMENTAL=0
flags=()
if [ "$cpu_v3" -eq 1 ]; then
  # A separate artefact for Haswell-or-newer hosts. Not the portable default.
  flags+=(--config 'build.rustflags=["-C","target-cpu=x86-64-v3"]')
fi
set -x
cargo build --profile maxperf --no-default-features --locked -p xone "${flags[@]}"
set +x
bin=target/maxperf/xone
ls -l "$bin"
echo "built $bin (profile=maxperf${cpu_v3:+, target-cpu=x86-64-v3})"
