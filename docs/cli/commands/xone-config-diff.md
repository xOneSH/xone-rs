# xone config-diff

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Preview a config edit before saving it (#636): validates --to, lists each changed setting with its old and new value (secrets redacted) and what applying it takes. Equivalent TOML is no change. With --save a valid --to replaces --from atomically; an invalid one changes nothing (exit 2).

Usage: xone config-diff [OPTIONS] --to <file>

Options:
      --from <file>
          The config in use (absent: the defaults)

      --to <file>
          The edited config

      --save
          Replace --from with --to when it is valid

      --json


  -h, --help
          Print help
```
