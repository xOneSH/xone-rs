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
          Use Ethereum fork rules so official EEST fixtures can run (#10).

      --exec.parallel
          Run each block that has a blockAccessList on the BAL-scheduled parallel path (#2088); a mismatch falls back to serial.

  -h, --help
          Print help
```
