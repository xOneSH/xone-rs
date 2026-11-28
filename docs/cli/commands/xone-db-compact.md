# xone db compact

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Rewrite chain.mdbx without free pages (#176, #1202). Takes the datadir lock: the node must be stopped. Replaces the database in place; --keep-old leaves the previous copy as chain.mdbx.old. --if-due skips the work when the last compaction is still within the interval. This is the foreground alternative to --db.autocompact.

Usage: xone db compact [OPTIONS]

Options:
      --datadir <dir>


      --keep-old


      --if-due
          Do nothing when the last compaction is still within the interval.

      --interval <secs>
          Minimum interval in seconds for --if-due (default 86400).

  -h, --help
          Print help
```
