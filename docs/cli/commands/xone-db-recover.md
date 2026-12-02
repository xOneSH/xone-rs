# xone db recover

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Finish MDBX recovery after an unclean stop (kill -9, crash, full disk) of a node that commits without fsync, so the read-only db commands open chain.mdbx again. Opens chain.mdbx read-write with the node's default geometry (its maximum raised to fit a larger file) and closes it: no sync, no network, no replay. Takes the datadir lock, so the node must not be running. Refuses when less than one growth step (64 MiB) is free: free some space first.

Usage: xone db recover [OPTIONS]

Options:
      --datadir <dir>


  -h, --help
          Print help
```
