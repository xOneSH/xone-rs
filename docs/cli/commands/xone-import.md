# xone import

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Import a geth block file into the datadir (--datadir and the network flags), through the node's block validation and durable commit, from the datadir's head on. --verify-only imports the file the same way into a new temporary datadir instead (from the genesis of --network, default apothem, or of --override.genesis) and removes it afterwards; nothing is kept.

Usage: xone import [OPTIONS] <file>

Arguments:
  <file>


Options:
      --verify-only
          Import into a temporary datadir, removed afterwards, with the node's validation and executor; keep nothing

      --no-compact


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040, qnet]

  -h, --help
          Print help
```
