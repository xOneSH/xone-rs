# xone db copy

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Make a coherent physical copy of chain data for recovery (#844). Copies chain.mdbx (compacted) and non-custody files under <datadir>/xone to <to>/xone, then writes COPY.manifest last. Custody files (nodekey, keystore, safety, jwt, passwords) are not copied, so the destination can be opened as a follower. The node must be stopped, or pass --online for a hot copy.

Usage: xone db copy [OPTIONS] --to <dir>

Options:
      --datadir <dir>


      --to <dir>
          Destination datadir (must be empty or new).

      --chain-id <n>
          Chain id recorded in the manifest (default 0).

      --online
          Copy while the node runs (#2691): one read transaction of chain.mdbx fixes the copy point; segment files are cut to its manifest and newer ones left out.

  -h, --help
          Print help
```
