# xone evm run

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run EVM bytecode under the rules of a network and block (or an Ethereum fork) and print the return data, the gas used and the status; --trace prints each step, --bench times repeated runs (geth evm run, #2603).

Usage: xone evm run [OPTIONS] [hex]

Arguments:
  [hex]
          The bytecode, hex.

Options:
      --codefile <value>
          File with the bytecode as hex; - reads stdin.

      --input <value>
          Call data, hex (default empty).

      --gas <value>
          Gas limit of the call (default 10000000).

      --value <value>
          Value sent, wei (default 0).

      --sender <value>
          Caller address.

      --receiver <value>
          Address that holds the code.

      --chain <value>
          Built-in network whose rules apply (default mainnet).

      --block <value>
          Block number whose rules apply (default: past every scheduled fork).

      --fork <value>
          Ethereum fork name (Frontier to Amsterdam) with Ethereum rules, instead of --chain/--block.

      --create
          Run the code as init code (a contract creation).

      --trace
          Print a step trace (pc, op, gas, cost, depth, stack).

      --bench
          Repeat the run (at least 10 times, about 1 s) and print the time per run.

      --json
          Print one JSON object.

  -h, --help
          Print help
```
