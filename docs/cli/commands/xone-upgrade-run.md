# xone upgrade run

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Supervise a node across a staged --halt.block upgrade and switch binaries when it exits at the halt (code 6)

Usage: xone upgrade run [OPTIONS] [args]...

Arguments:
  [args]...
          Arguments passed to the supervised xone process

Options:
      --datadir <dir>
          Node datadir

          [default: xone-data]

      --bin <path>
          xone binary for a first upgrade or no plan (default: current executable); a staged plan with a previousBinary runs that

      --auto-rollback
          Automatically roll back to previousBinary if the upgraded binary exits non-zero (not when a signal killed it)

  -h, --help
          Print help
```
