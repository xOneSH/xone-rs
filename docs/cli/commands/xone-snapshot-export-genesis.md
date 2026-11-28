# xone snapshot export-genesis

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write the state at --at as a reusable XDC genesis JSON for a new private chain (#1203). Requires a new --chain-id and --validators. The source state root is recomputed and checked before writing. The fork table is written next to the genesis file, or to --forks-out.

Usage: xone snapshot export-genesis [OPTIONS] --datadir <dir> --out <file> --chain-id <id> --validators <addr,addr>

Options:
      --datadir <dir>


      --out <file>


      --at <block>
          Block number to export (default: the current head).

      --chain-id <id>
          Chain id of the new private network. Must differ from the source.

      --validators <addr,addr>
          Comma-separated masternode addresses for the new chain. The source validator set is not reused.

      --period <seconds>
          Block period of the new chain (default: the source period, at least 1).

      --max-accounts <n>
          Refuse the export when the state has more than this many accounts (default 1000000).

      --forks-out <file>
          Where to write the fork table (default: <out>.forks.json).

      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040]

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis)

      --chainspec <file>
          Fork table of a private chain (as --chainspec)

  -h, --help
          Print help
```
