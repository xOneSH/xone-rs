# Block-building benchmark (`xone bench build`, #2590)

`xone bench build` times what a producer (and `engine_getPayload`) does for one block, on the
head of a datadir, with nothing committed:

1. pool selection (`xone_builder::producer::build::select`, the same packer the producer uses),
2. execution of the selected body (`xone_executor::execute_unsealed`),
3. the state root on the head trie.

The pool holds `--txs` signed transactions from `--senders` generated keys. The senders are funded
in a read overlay, never on disk. Each iteration builds on the same parent from the same pool; the
fee recipient changes per iteration so the head trie cannot reuse the previous root.

```
xone --datadir <copy> [network flags] bench build --preset transfers|creates|mixed \
     --txs 5000 --senders 500 --iterations 10 --warmup 2
```

Output: p50 / p99 build time, transactions and gas per block, Mgas/s at p50, and the p50 split
between selection, execution and state root. Works on XDC (V1/V2) and Ethereum specs. Run it on
a copy of a datadir, or on a stopped node: it opens the store but writes no block.

Presets: `transfers` (value transfers to new accounts), `creates` (contract creations whose init
code writes 8 new storage slots), `mixed` (alternating).
