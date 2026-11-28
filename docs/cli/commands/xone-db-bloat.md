# xone db bloat

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write a large synthetic state into an empty datadir on the disk-state store (#2589): a dev chain (id 1337) whose genesis holds --accounts reader contracts of --slots-per-account storage slots each, all derived from --seed, so the same flags give the same state and genesis hash. The plan is kept in bloat.json for xone bench cold-sload. The genesis is built in memory (about 100 bytes per slot).

Usage: xone db bloat [OPTIONS] --datadir <dir>

Options:
      --datadir <dir>


      --accounts <n>
          [default: 1000]

      --slots-per-account <n>
          [default: 10000]

      --seed <n>
          [default: 0]

      --gas-limit <gas>
          Block gas limit of the genesis; cold-sload fills each block to it.

          [default: 30000000]

  -h, --help
          Print help
```
