# xone db verify-history

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Re-derive the transactions root, withdrawals root, receipts root and logs bloom of every stored block from the body and receipts on disk and compare them with the canonical header (the checks an import runs). Blocks below the first stored body are pruned history and are counted and skipped; a block above it that lacks its body or receipts is a mismatch. Prints one JSON line per mismatch (at most --limit) and a summary. Nothing is written. Exit 1 if any block is bad. The node must be stopped.

Usage: xone db verify-history [OPTIONS]

Options:
      --datadir <dir>


      --from <n>
          First block (default 0).

      --to <n>
          Last block (default the head).

      --threads <n>
          Worker threads (default 4).

      --chunk <n>
          Blocks per chunk (default 2000).

      --limit <n>
          List at most this many mismatches; all are counted (default 20).

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

  -h, --help
          Print help
```
