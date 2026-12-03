# xone db unwind

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Roll a stopped node's chain head back to block N. Uses the same unwind as a peer reorg (Core::unwind_to). Refuses to go below the committed block or above the current head. The node must not be running.

Usage: xone db unwind [OPTIONS] --to <n>

Options:
      --datadir <dir>


      --to <n>
          Block number to become the new head.

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

  -h, --help
          Print help
```
