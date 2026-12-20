# xone snapshot export

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write an anchored snapshot of the datadir's own state at --at (default: the latest committed epoch switch, on V1 the highest sealed block).

Usage: xone snapshot export [OPTIONS] --datadir <dir> --out <file>

Options:
      --datadir <dir>


      --out <file>


      --at <block>


      --max-age <seconds>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040, qnet]

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis)

      --chainspec <file>
          Fork table of a private chain (as --chainspec)

  -h, --help
          Print help
```
