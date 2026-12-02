# xone upgrade

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Stage a signed upgrade binary, switch at a halt height, or roll back.

Usage: xone upgrade <COMMAND>

Commands:
  prepare   Verify a release signature and checksum and stage the binary under <datadir>/upgrades/<name>/
  status    Print the staged or active upgrade plan
  rollback  Roll back the upgrade plan to the previous binary without touching xone/safety/
  run       Supervise a node across a staged --halt.block upgrade and switch binaries when it exits at the halt (code 6)
  help      Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
