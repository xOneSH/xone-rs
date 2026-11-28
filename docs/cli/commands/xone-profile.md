# xone profile

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Portable setup profiles without secrets or host paths (#638).

Usage: xone profile <COMMAND>

Commands:
  export  Write a profile of a config file: every host path and secret becomes a <required:KEY> placeholder; paths inside the datadir travel relative to it. No key, keystore or password content is read.
  import  Preview a profile's required keys and write a config only once each is given with --set KEY=VALUE, given paths exist here and the result validates (else exit 2, nothing written).
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
