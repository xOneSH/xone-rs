#!/usr/bin/env bash
# #2616: RUSTC_WRAPPER for ci/coverage-select.sh. Instruments only the crates whose regions the
# block set must cover (xone-evm, xone-executor, xone-consensus) plus the selecting test, which
# also gets --cfg xone_coverage. Every other crate builds as usual.
rustc=$1; shift
crate=""
prev=""
for a in "$@"; do
  [ "$prev" = "--crate-name" ] && crate=$a
  prev=$a
done
case "$crate" in
  xone_evm|xone_executor|xone_consensus) exec "$rustc" "$@" -C instrument-coverage ;;
  coverage_blocks) exec "$rustc" "$@" -C instrument-coverage --cfg xone_coverage ;;
  *) exec "$rustc" "$@" ;;
esac
