# xone db backup

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Send a chain-data copy made by `db copy` to an object store through the commands of an adapter file (put, get, optional list; $FILE and $NAME in the environment). Files go in sha256-named parts, stored once, so a rerun resumes; MANIFEST.json goes last. No cloud SDK is linked; samples are in ops/backup-adapters/.

Usage: xone db backup [OPTIONS] --from <dir> --to <adapter.toml>

Options:
      --from <dir>
          The copy datadir (holds xone/COPY.manifest).

      --to <adapter.toml>


      --part-mb <n>
          Part size in MiB (default 64).

  -h, --help
          Print help
```
