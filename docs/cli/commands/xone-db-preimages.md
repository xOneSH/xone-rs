# xone db preimages

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Export or import the address and slot preimages (#511), independently of chain data: a versioned file of length-prefixed records, each checked against its keccak.

Usage: xone db preimages <COMMAND>

Commands:
  export  Stream every preimage of the datadir to a file. Read-only; works while the node runs.
  import  Add the preimages of a file to the datadir; ones already present are counted and kept, a damaged or truncated file is refused.
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
