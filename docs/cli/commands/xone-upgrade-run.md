# xone upgrade run

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Supervise a node across a staged --halt.block upgrade and switch binaries on exit 0

Usage: xone upgrade run [OPTIONS] [args]...

Arguments:
  [args]...
          Arguments passed to the supervised xone process

Options:
      --datadir <dir>
          Node datadir

          [default: xone-data]

      --bin <path>
          Initial xone binary path (default: current executable)

      --auto-rollback
          Automatically roll back to previousBinary if the upgraded binary exits non-zero

  -h, --help
          Print help
```
