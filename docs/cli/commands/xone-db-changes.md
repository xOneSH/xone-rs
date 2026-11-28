# xone db changes

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Changes of one account, or one storage slot with --slot, over a block range (#524), read-only: one JSON line per changing block with the value before and after it, then a summary. Reads the archive history index when the datadir has one, else the retained changesets; works while the node runs.

Usage: xone db changes [OPTIONS] --address <0x..>

Options:
      --datadir <dir>


      --address <0x..>


      --slot <0x..>
          Storage slot (32-byte hex); without it the account itself

      --from <n>
          First block (inclusive)

          [default: 0]

      --to <n>
          Last block (inclusive); default the newest

      --limit <n>
          At most this many changes (summary says truncated)

          [default: 100]

  -h, --help
          Print help
```
