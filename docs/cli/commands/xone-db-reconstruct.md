# xone db reconstruct

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Rebuild historical post-states from a complete retained block history (#1200). Starts at the nearest verified state, replays in bounded batches, writes a versioned frontier atomically, and refuses a gap or a request that would move the frontier backward. The node must be stopped.

Usage: xone db reconstruct [OPTIONS]

Options:
      --datadir <dir>


      --from <n>
          First block (default: 0).

      --to <n>
          Last block (default: the current head).

      --batch <n>
          Blocks per atomic commit (default 64).

  -h, --help
          Print help
```
