# xone db stage-run

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Reproduce one sync stage over a block range on a copy of the datadir (#851). Refuses the original, a live lock, a signer safety record, a missing prerequisite, or a checkpoint that is not from-1. Copies --datadir to --copy first, then runs the stage on the copy.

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
