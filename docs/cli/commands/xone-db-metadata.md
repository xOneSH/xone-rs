# xone db metadata

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Print what a datadir holds: chain id, network, genesis, schema, head, committed block, finalized and safe hashes, stage checkpoints, archive or full, state window, transaction index floor and frozen segment ranges (#2692). Read-only; works while the node runs. A value the datadir does not record prints as unknown.

Usage: xone db metadata [OPTIONS]

Options:
      --datadir <dir>


      --json
          One JSON object instead of key: value lines.

  -h, --help
          Print help
```
