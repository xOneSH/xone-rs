# xone db prune

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Delete bodies, receipts and (via receipts) logs below the configured retention of a stopped datadir (#177). Floors cannot rise into the consensus lookback. The node must not be running.

Usage: xone db prune [OPTIONS]

Options:
      --datadir <dir>


      --history.bodies <n>
          Blocks of bodies to keep; 0 keeps all.

      --history.receipts <n>
          Blocks of receipts to keep; 0 keeps all.

      --history.logs <n>
          RPC log window; receipts on disk follow --history.receipts.

  -h, --help
          Print help
```
