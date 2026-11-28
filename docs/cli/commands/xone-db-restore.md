# xone db restore

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Rebuild a copy from an object store through an adapter file: each part is checked against its sha256 before it is written, then the copy is checked as by verify-copy. A changed byte stops the restore.

Usage: xone db restore --from <adapter.toml> --to <dir>

Options:
      --from <adapter.toml>


      --to <dir>
          New or empty directory.

  -h, --help
          Print help
```
