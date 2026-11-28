# xone init-state

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Install the state of one block of an Ethereum network (--chain) into an empty datadir from a JSONL state dump (geth `dump --iterative`; first line {"root": …}, then one account per line by address or by hashed key). The dump's root must be the block's state root, and the store checks the root of the rows before it writes anything. The datadir then runs as a minimal node from that block; the consensus client drives it on.

Usage: xone init-state [OPTIONS] --block <file> <jsonl>

Arguments:
  <jsonl>


Options:
      --block <file>
          The block as RLP [header, transactions, uncles, withdrawals?].

      --receipts <file>
          The block's receipts as an RLP list; required when the block has transactions.

  -h, --help
          Print help
```
