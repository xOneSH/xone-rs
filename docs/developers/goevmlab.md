# Differential fuzzing with goevmlab

`xone evm statetest --json <fixture>` prints an EIP-3155 trace to stderr, in the format of geth's `evm statetest --json`:
one JSON object per opcode (`pc`, `op`, `gas`, `gasCost`, `memSize`, `stack`, `depth`, `refund`, `opName`, and `error` when there is one),
then `{"output","gasUsed"}` for each case and `{"stateRoot"}` after it. The usual `[{name,pass,fork,stateRoot}]` line still goes to stdout.

[goevmlab](https://github.com/holiman/goevmlab) compares these traces across clients. To add xone, use its geth driver with the binary swapped:

```sh
go run ./cmd/generic-fuzzer --geth /path/to/xone-evm-wrapper --evmone ... --fork Cancun
# xone-evm-wrapper:
#!/bin/sh
exec xone evm statetest --state.eth "$@"
```

Pass `--state.eth` for Ethereum forks from Istanbul on. Without it, XDC rules apply (68-gas calldata until Prague, XDCx precompiles).
The first diverging line is the bug. Report it with the fixture.

Limits: legacy and EEST `txbytes` transactions only, and storage is not in the trace (geth's `--json` leaves it out too).
The trace stops at the struct logger's bounds (`MAX_STRUCT_LOG_STEPS`, `MAX_TRACE_BYTES` in `crates/xone-executor/src/trace.rs`) with a `trace step limit` step, so a generated test with a longer trace is reported as a mismatch against geth even when the state roots agree; rerun it with `xone evm statetest --state.eth` and geth's `evm statetest` and compare the roots before filing it.
## Run it

`conformance/goevmlab/run.sh <xone-binary> [minutes]` builds goevmlab and geth's `evm` at pinned versions, wraps xone as a
second geth-format VM, and runs `generic-fuzzer` until a mismatch or the time limit. Add clients with `NETHTEST`, `BESU_EVMTOOL`,
`EVMONE` or `REVME`. A mismatch exits 1 and leaves the test and its traces in `$OUT`; reduce it with the `minimizer` and compare
with `tracediff` (both built into the same `bin/`). `.github/workflows/evmlab.yml` runs the same script nightly for 60 minutes, followed by a `MODE=evm2` step on a bounded corpus (`COUNT=1000`); that second step exists but has not run on Actions yet (billing hold).

## revm vs evm2 (`MODE=evm2`)

`MODE=evm2 conformance/goevmlab/run.sh <xone-binary> [minutes]` runs goevmlab with two VMs, both the
given xone binary on the block executor: `--exec.backend revm` and `--exec.backend evm2` (the node
default on every network since 6 Dec 2026). Both join through goevmlab's revme driver (`revme-0` is revm, `revme-1` is
evm2). xone's evm2 path prints no EIP-3155 step trace (`--json` traces the block executor on revm
only), so this mode runs goevmlab with `--skiptrace`: every generated test is compared on its
post-state root, not step by step. The evm2 wrapper also stops the run when xone logs a
`DIVERGENCE` (evm2 rejected a transaction revm ran; kept in `$OUT/evm2-divergence.log`), and lists
each test in which evm2 handed a transaction to revm in `$OUT/evm2-on-revm.log`. A crash or any exit
other than 0 or 1 is a goevmlab "error running vm" and fails the run.

`COUNT=n` replaces the timed fuzz with a bounded corpus: `generic-generator` writes `n` tests to
`$OUT/corpus` (kept, so a run can be repeated on the same files) and `runtest` runs each once on both
engines. `FORK` picks the fork (default Osaka). Only Ethereum rules (`--state.eth`): goevmlab
generates Istanbul and later, and `xone evm statetest` runs XDC rules only up to ConstantinopleFix.
No geth in this mode; the default mode (`MODE=geth`) still compares xone's revm trace with geth.
