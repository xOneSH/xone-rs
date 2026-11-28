# xone db re-execute

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run a stored block range again in parallel chunks, each from the state of its first block's parent, and compare gas used and every receipt with the stored ones (#2583). Prints one JSON line per bad block and a summary. Stops at the first bad block unless --keep-going. Exit 1 if any block is bad. The node must be stopped.

Usage: xone db re-execute [OPTIONS] --from <n> --to <n>

Options:
      --datadir <dir>


      --from <n>
          First block (at least 1).

      --to <n>
          Last block.

      --tasks <n>
          Worker threads (default 4).

      --chunk <n>
          Blocks per chunk (default 5000).

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

      --keep-going
          List every bad block instead of stopping at the first.

  -h, --help
          Print help
```
