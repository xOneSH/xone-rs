# EEST benchmark fixtures (#2670)

The execution-specs benchmark release (`PIN`, `tests-benchmark@v0.0.11`): worst-case blocks for
each opcode, precompile and scenario, filled at set gas limits (`for_<fork>_at_<gas>M`). From
v0.0.11 the fixtures also check receipts and post-state, so they are a correctness gate as well
as a speed one. They are ordinary blockchain fixtures, run with `xone evm blocktest --state.eth`.

- `fetch.sh [gas...]`: download the release tarball (sha256 from `PIN`) and extract the given gas
  values (default `0060M`; the release has 0001M, 0005M, 0010M, 0030M, 0060M, 0100M, 0150M).
- `run.py <xone> [--out results.json] [--compare old.json] [--slowdown 25] [--update]`: one
  blocktest per file. Prints run and passed per gas value, the overall Mgas/s and the ten slowest
  files. Fails on a failed case, on fewer passes than `baseline.json`, or with `--compare` on a
  file more than `--slowdown` percent slower than the old results (files under 0.5 s are not
  compared). The time is the wall time of the whole run of a file (JSON decode and genesis
  included), so Mgas/s is a lower bound on block execution speed.
- Nightly: the `eest-bench` job in `.github/workflows/ci.yml`.

## Runs

- 2026-11-26 IST, `for_amsterdam_at_0060M`, local release build, `--jobs 1`: 123 files,
  1,220 cases run, 1,220 passed; 985 Mgas/s over all files. Slowest: the point-evaluation
  precompile (16.6 Mgas/s uncachable, 23.8 cachable); `point_evaluation.json` takes 4.9 s against
  3.5 s for geth `evm blocktest` v1.17.10 on the same host. The cause was not the `portable`
  build (no change without it) but the c-kzg trusted-setup load (precompute 8, about 2.5 s)
  that revm's `c-kzg` feature does before the first call. With the precompile on blst (#2946):
  the 1M file 2.6 s to 0.05 s, `point_evaluation_uncachable` at 150M 6.0 s to 3.3 s (geth
  3.1 s wall, 6.7 s CPU). The cost per call is about the same on both paths.

benchmarkoor (ethpandaops) has no xone client yet; adding one is an upstream change (#2936).
