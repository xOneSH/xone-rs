# Heavy blocks from real history (`xone bench big-block`, #2582)

reth ships `reth-bb` for this. `xone bench big-block` merges the transactions of `--merge`
consecutive stored blocks into one payload, and runs `--count` payloads one after another from
the state of block `--from - 1`:

- each original block runs as one segment with its own header (number, time, fee recipient, base
  fee) on top of the earlier segments' state, so each transaction must give its stored receipt;
- the payload then takes one state root over the merged diff of its segments, which must equal
  the stored root of its last block.

Nothing is written to the store, so it runs on a stopped node's datadir; no copy or unwind is
needed. The blocks must be stored with bodies and receipts, and the parent of `--from` must have
state (the retained window, or reachable by re-execution).

```
xone --datadir <dir> [network flags] bench big-block --from 1000000 --merge 8 --count 10
```

Per payload it prints transactions, gas, execution and state-root time, Mgas/s and tx/s, and
whether every receipt and the merged root match; exit 1 on any mismatch. Commit cost and bytes
written are not measured (nothing is committed); `xone bench sync` covers those.
