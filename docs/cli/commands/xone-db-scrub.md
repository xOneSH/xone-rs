# xone db scrub

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Offline cryptographic check of stored state rows (#522): every HashedAccounts and HashedStorages value is decoded, keys have the expected length, and a damaged row is reported. Read-only; works while the node runs. Exit 1 if any row fails.

Usage: xone db scrub [OPTIONS]

Options:
      --datadir <dir>


      --limit <n>
          Stop after this many errors (default 20).

  -h, --help
          Print help
```
