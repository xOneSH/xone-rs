# xone db segments

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
List or check the frozen history files (headers, bodies, receipts; #2686). Read-only; works while the node runs.

Usage: xone db segments <COMMAND>

Commands:
  ls      Each segment file with its first and last block, frame count, size and format version.
  verify  Read every frame of every segment file, check its CRC-32C and that each header hashes to the canonical hash in chain.mdbx. A torn tail is allowed only in the active file. Prints each bad frame and exits 1.
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
