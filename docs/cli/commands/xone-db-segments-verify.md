# xone db segments verify

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Read every frame of every segment file, check its CRC-32C and that each header hashes to the canonical hash in chain.mdbx. A torn tail is allowed only in the active file. Prints each bad frame and exits 1.

Usage: xone db segments verify [OPTIONS]

Options:
      --datadir <dir>


      --json
          One JSON object instead of a table.

  -h, --help
          Print help
```
