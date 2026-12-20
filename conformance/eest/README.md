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

## Hegota devnet-0 gate

- `PIN-hegota` pins `ethereum/execution-specs` release `tests-hegota-devnet@v0.1.0`: the
  archive `fixtures_hegota-devnet.tar.gz`, its size (1,863,606,261 bytes) and sha256. The archive is
  not vendored. `EEST_PIN=hegota conformance/eest/fetch.sh` downloads it, refuses it on a size or
  hash mismatch, and extracts under `conformance/eest/hegota/fixtures`. `FETCH_FORKS` (space
  separated) limits extraction to those `for_*` directories of state, blockchain and transaction tests.
- `baseline-hegota.json` lists the forks it gates (`forks`) and their pass counts. Run it with
  `python3 conformance/eest/ci.py <xone> --baseline conformance/eest/baseline-hegota.json --fixtures conformance/eest/hegota/fixtures`.
  The same rules apply as for `baseline.json`: fewer passes than the baseline, a listed fork with
  no fixtures, or a failure outside `allow` fails the run. The nightly `eest-hegota` job in
  `.github/workflows/ci.yml` runs it.
- The Engine API fixtures of this release run through Hive (`conformance/hive/README.md`).

## consume-engine on a booked host

`consume_engine.py` runs Hive `eels/consume-engine` one fork at a time (Osaka, Amsterdam, then the 195 BPO2ToAmsterdamAtTime15k transition cases) and is resumable. The full
set is 7842 cases (7647 + 195, computed, not yet run; the baseline in `expected-failures.json` stays 7647 until a run passes) and needs about 95 minutes with no other load, so run it on a
booked host (not a shared build host). Needs Docker, Go (the runner builds `hive` if missing) and a Hive checkout at the pinned commit
(`conformance/hive/README.md`):

```text
python3 conformance/eest/consume_engine.py <hive-checkout> <xone-binary> --out /data/eest-run --forks Osaka,Amsterdam,BPO2ToAmsterdamAtTime15k
```

- Each finished fork is written to `--out/<fork>.json` at once. Run the same command again after a
  kill or a deadline: finished forks are skipped. `--rerun` discards them. `--forks` takes one fork
  per call, so the forks can run on different hosts into one `--out` copy.
- Hive also writes a suite file when it is stopped (SIGTERM, time limit). A fork counts as finished
  only when Hive exited 0 and no case was "terminated by host"; otherwise it is NOT RUN. A finished
  fork records the binary hash, EELS tag and Hive commit; a rerun skips it only when all three match.
  The verdict is COMPLETE, with exit code 0, only when every fork passed and the summed passed count
  reaches the baseline in `conformance/hive/expected-failures.json`. Otherwise INCOMPLETE, exit 1.
- Test with `cd conformance/eest && python3 -m unittest test_consume_engine`.
