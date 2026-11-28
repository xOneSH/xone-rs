# xone bench build

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build a block on the datadir's head many times and print p50/p99 build time, gas and transactions per block, and the time in pool selection, execution and state root (#2590). The pool is filled with signed transactions from generated senders funded in a read overlay; nothing is committed, so every iteration builds on the same parent from the same pool.

Usage: xone bench build [OPTIONS]

Options:
      --preset <transfers|creates|mixed>
          transfers: value transfers to new accounts; creates: contract creations that write 8 storage slots; mixed: both, alternating.

          [default: transfers]

      --txs <n>
          Transactions in the pool.

          [default: 5000]

      --senders <n>
          Generated senders the transactions are spread over.

          [default: 500]

      --iterations <n>
          [default: 10]

      --warmup <n>
          Untimed builds before the timed ones.

          [default: 2]

  -h, --help
          Print help
```
