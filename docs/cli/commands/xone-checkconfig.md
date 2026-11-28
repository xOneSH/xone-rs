# xone checkconfig

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Validate the effective config (flags, environment, --config file), resolve the genesis and chain spec and check them against the datadir's chain marker, without binding a port or writing anything. Exit 0 when a start would get past the configuration checks, 2 on an invalid setting, 1 on a chain mismatch.

Usage: xone checkconfig

Options:
  -h, --help
          Print help
```
