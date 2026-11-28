# Differential fuzzing with goevmlab (#2666)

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
## Run it

`conformance/goevmlab/run.sh <xone-binary> [minutes]` builds goevmlab and geth's `evm` at pinned versions, wraps xone as a
second geth-format VM, and runs `generic-fuzzer` until a mismatch or the time limit. Add clients with `NETHTEST`, `BESU_EVMTOOL`,
`EVMONE` or `REVME`. A mismatch exits 1 and leaves the test and its traces in `$OUT`; reduce it with the `minimizer` and compare
with `tracediff` (both built into the same `bin/`). `.github/workflows/evmlab.yml` runs the same script nightly for 60 minutes.
