# xone db diff

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Compare the rows of two datadirs' chain.mdbx (#843), read-only: one JSON line per changed, missing_right or extra_right row, then a summary. Different schema or genesis gives one incompatible line and exit 3; differences exit 1; identical exit 0.

Usage: xone db diff [OPTIONS] --left <datadir> --right <datadir>

Options:
      --left <datadir>


      --right <datadir>


      --table <name>
          Table to compare (repeatable); default all

      --from <hexkey>
          First key compared (inclusive)

      --to <hexkey>
          Key where comparison stops (exclusive)

      --max-diffs <n>
          Stop after this many difference lines (summary says truncated)

          [default: 100]

  -h, --help
          Print help
```
