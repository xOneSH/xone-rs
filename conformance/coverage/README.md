# Coverage-minimal real-history block set (#2616)

`ci/coverage-select.sh` builds `crates/xone-node/tests/coverage_blocks.rs` with LLVM region coverage
in `xone-evm`, `xone-executor` and `xone-consensus` only (`ci/coverage-rustc.sh`). It imports the
committed replay vectors that start at genesis (`apothem-0-1800`, `net2040-0-899`) block by block.
After each block it reads and resets the profiler counters, so each block gives one bitmap of the
regions it ran. Equal bitmaps collapse to one pattern. A greedy set cover then picks the blocks whose
union runs every region that the whole range runs.

| File | What |
|---|---|
| `blocks.json` | blocks imported, distinct patterns, counters run, the selected blocks |
| `report.txt` | `llvm-cov report` of the three crates over the whole range |
| `uncovered.txt` | `file:line` of every function of the three crates that no block enters |

Run (needs `rustup component add llvm-tools`):

```
ci/coverage-select.sh                 # writes this directory
OUT=/tmp/cov ci/coverage-select.sh    # writes elsewhere
```

The `coverage` workflow runs the script on pull requests that touch the three crates and every
week. It fails when the selected blocks or the count of counters run differ from `blocks.json`. When
that happens, rerun the script and commit its output: a new region run or a lost region shows in the
diff. `coverage_blocks` without `--cfg xone_coverage` is an ordinary test: it imports the same ranges
in the normal test run.

## Run of 2026-11-26

2,699 blocks give 30 patterns, and 7 blocks cover all of them: Apothem 1, 2, 3, 450, 1195 and 1800,
and net2040 811. Two runs gave the same set. Regions: 1,779 of 24,702 run (7.2 %). The early ranges
hold few transactions, so most of the executor and almost all penalty and V2 consensus code are in
`uncovered.txt`.

## Not yet

- **Ranges with more traffic.** The Apothem V2 window vectors need the pivot state, which is not in
  the tree. Ranges of XDC mainnet and Ethereum mainnet need an archive datadir, which is a live run.
- **Branch coverage.** `-Z coverage-options=branch` is nightly only, so this is region coverage.
- **Standalone replay of each selected block.** This needs a witness fixture per block (`xone evm
  witness replay`). For now the selected blocks replay inside their ranges, which take seconds.
