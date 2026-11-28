# xone evm statetest

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run a GeneralStateTests / EEST state_test fixture and print geth's [{name,pass,fork,stateRoot}] line. With --state.eth, Istanbul and later run under Ethereum rules (#10). Exit 1 if a case fails or none ran.

Usage: xone evm statetest [OPTIONS] <fixture.json>

Arguments:
  <fixture.json>


Options:
      --state.chainid <value>
          [default: 1]

      --state.eth
          Use Ethereum fork rules (EIP-2028 at Istanbul, EIP-2929 at Berlin, no XDCx precompiles) so official EEST fixtures can run (#10).

      --json
          Print the EIP-3155 trace of each case to stderr, one JSON object per opcode, then {"output","gasUsed"} and {"stateRoot"}, as geth's `evm statetest --json` (#2666; the goevmlab xone driver).

  -h, --help
          Print help
```
