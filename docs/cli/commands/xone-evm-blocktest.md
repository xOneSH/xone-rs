# xone evm blocktest

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run a BlockchainTests fixture and print geth's [{name,pass,fork}] line. With --state.eth, Istanbul and later run under Ethereum rules. Block RLP uses this client's header encoding. Exit 1 if a case fails or none ran.

Usage: xone evm blocktest [OPTIONS] <fixture.json>

Arguments:
  <fixture.json>


Options:
      --state.chainid <value>
          [default: 1]

      --state.eth
          Use Ethereum fork rules so official EEST fixtures can run.

      --exec.parallel
          Run each block that has a blockAccessList on the BAL-scheduled parallel path; a mismatch falls back to serial.

      --exec.diff
          Run each case on revm and on evm2 and fail the cases whose outcome differs (one passes, or the failure text differs); prints DIVERGENCE with both. Needs `--features evm2-backend`; --exec.backend is ignored.

      --exec.backend <revm|evm2>
          Engine of the block executor's transactions. revm (default) as before; evm2 runs each plain EVM transaction on evm2 1.0.0 (needs a build with `--features evm2-backend`, a startup error otherwise). System calls, EIP-8141 frame transactions, traced runs and transactions evm2 refuses stay on revm; the counts go to stderr.

          [default: revm]
          [possible values: revm, evm2]

  -h, --help
          Print help
```
