# xone db reward-backfill

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write the Rewards rows (--store-reward) of epoch switches imported before the flag was on, for blocks --from to --to (default: the whole chain). Each row is recomputed by the code an import runs, from the state of the parent block and the stored signing window, so it needs an archive datadir (--gcmode archive) with bodies and receipts for the window; a pruned datadir is refused. A row that exists is kept unless --overwrite. Each row is its own transaction; run again to resume. The node must be stopped.

Usage: xone db reward-backfill [OPTIONS]

Options:
      --datadir <dir>


      --from <n>
          First block (default 1).

      --to <n>
          Last block (default the head).

      --overwrite
          Replace a row that exists.

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

  -h, --help
          Print help
```
