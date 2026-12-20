# xone db clear

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Empty one optional table that the node refills or does not need (CodeAnalysis, LogIndex, SelectiveReceipts, TxStateHist, Witnesses, Rewards). Refuses any other table and a running node. Canonical tables (headers, bodies, state) and the segment families are refused by design, with no override flag and no --segment option: the node has no way to rebuild them, so use `xone db drop --chain-data` to resync from genesis. Prints the row count and changes nothing without --yes. Clearing LogIndex also drops its coverage row, and the node rebuilds the index from the first retained block once its head is fresh.

Usage: xone db clear [OPTIONS] <table>

Arguments:
  <table>


Options:
      --yes
          Confirm the clear.

      --datadir <dir>


  -h, --help
          Print help
```
