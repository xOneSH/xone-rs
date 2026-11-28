# xone db checksum

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Print a content checksum of one chain.mdbx table (#1151), so two hosts can compare a table without copying a datadir. Read-only; works while the node runs. The digest is keccak256 of length-prefixed key/value rows in key order over the selected range.

Usage: xone db checksum [OPTIONS] --table <name>

Options:
      --datadir <dir>


      --table <name>


      --from <hexkey>
          First key included (inclusive, optional 0x)

      --to <hexkey>
          Key where the walk stops (exclusive)

      --limit <n>
          Stop after this many rows (summary says truncated)

  -h, --help
          Print help
```
