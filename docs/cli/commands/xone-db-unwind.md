# xone db unwind

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Roll a stopped node's chain head back to block N (#1019). Uses the same unwind as a peer reorg (Core::unwind_to). Refuses to go below the committed block or above the current head. The node must not be running.

Usage: xone db unwind [OPTIONS] --to <n>

Options:
      --datadir <dir>


      --to <n>
          Block number to become the new head.

  -h, --help
          Print help
```
