# xone db drop

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Remove the chain data of a stopped node (database, segments, checkpoints, indexes) so it syncs again from genesis. Keeps the keystore, node key, config, chain marker, signer safety record and key-manager state. Refuses a running node and a segment tree outside the datadir. Lists the paths and changes nothing without --yes.

Usage: xone db drop [OPTIONS] --chain-data

Options:
      --chain-data
          Remove the chain data (the only drop there is).

      --yes
          Confirm the drop.

      --datadir <dir>


  -h, --help
          Print help
```
