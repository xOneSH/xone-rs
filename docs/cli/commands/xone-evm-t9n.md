# xone evm t9n

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run EEST transaction_tests fixtures (geth evm t9n): per fork, decode the bytes, recover the sender, compute the hash and intrinsic gas, apply the fork's validity rules and compare with the fixture (#2632). One JSON row per case on stdout; exit 1 when a case fails.

Usage: xone evm t9n [OPTIONS] <file|dir>

Arguments:
  <file|dir>
          A fixture file or a directory of them.

Options:
      --state.chainid <id>
          [default: 1]

      --state.eth
          Accepted for the EEST gate; t9n always applies Ethereum rules.

  -h, --help
          Print help
```
