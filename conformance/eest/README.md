# Execution-spec fixtures

`xone-replay run` remains the authoritative gate: sequential replay on xOne's
own persisted state. Official EEST / execution-specs fixtures are an
independent source, pinned here.

- `PIN` — `ethereum/execution-specs` release `tests@v21.0.3`. The archive
  sha256 is recorded in `PIN`. `fetch.sh` downloads `fixtures.tar.gz`
  (not vendored), verifies that hash, and extracts `fixtures/state_tests`.
  A missing or `unfetched` hash cannot mark a gate green. The official
  fixture run is logged in `conformance/statetest/RUNS.md`; it is not itself
  the sequential-replay gate.
- `SKIPS.json` — skips; each cites an open issue (today: the Engine API fixtures, which Hive
  runs with `eels/consume-engine`; open failures are tracked with the Hive Engine pass-rate work).
- `ci.py`, `baseline.json` — nightly gate: runs `statetest`, `blocktest` and `t9n`
  `--state.eth` for every `for_*` directory of the pin, Frontier to Amsterdam, BPO and
  fork-transition networks included. It fails on fewer passes than `baseline.json`,
  on a baseline row with no fixtures, on a failure not in its `allow` list (each entry cites an
  open issue), and on the ratchet: an `allow` entry no failure uses, or more entries than
  `allow_max`. `ci.py <xone> --update` records counts and lowers `allow_max`, never raises it.
- Oracle-prestate replay is `xone-replay diagnostic-prestate` and is
  labelled DIAGNOSTIC; it cannot mark a gate green.

Property tests already in the tree: `crates/xone-state/tests/incremental.rs`
(unwind then re-execute yields the same root) and
`crates/xone-state/tests/siblings.rs` (sibling execution, including block
85,214,323). Seeded mutants live in `conformance/harness/tests/` and
`conformance/sweep/src/mutants.rs`.
