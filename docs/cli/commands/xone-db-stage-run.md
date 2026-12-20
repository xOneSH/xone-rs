# xone db stage-run

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Deprecated, has no effect: the node never writes stage checkpoints, so no stage can run. Exits 1 with a deprecation error before it reads or copies the datadir. Removed in a later release.

Usage: xone db stage-run [OPTIONS] --copy <dir> --stage <name> --from <n> --to <n>

Options:
      --datadir <dir>


      --copy <dir>
          Empty destination for the isolated copy; must not already exist.

      --stage <name>
          headers, bodies, senders, execution or finish

      --from <n>


      --to <n>


  -h, --help
          Print help
```
