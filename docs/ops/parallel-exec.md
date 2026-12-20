# Parallel transaction execution

`--exec.parallel` opts in to a prototype scheduler that speculates plain
EVM transactions against the parent state, validates them in block order,
re-executes conflicts, and falls back to the existing serial `run_block`
loop after a bounded retry budget or when a block is ineligible.

Serial execution remains the default and the correctness oracle. Special
transactions, TRC21 token-fee transactions and traces stay on the serial
path. Workers never compute a state root or publish a canonical head.

## Amsterdam blocks with a block access list

An Amsterdam block runs in parallel only when newPayload delivered its
EIP-7928 block access list and the list hashes to the header commitment
(`offer_hint`, phase 1). Then, under the same `--exec.parallel` flag:

1. Prefetch: the parent view is warmed with every account and slot of the
   list before execution (phase 1, unchanged).
2. Schedule: transaction `i` runs on the parent state plus every change the
   list records at block access index `0..=i`. The list gives each
   transaction the writes of the ones before it, so the dependency graph
   needs no edges and every transaction runs at once (up to 8 workers).
3. Check: the run is kept only if the pre-execution changes and, for every
   transaction, the changes it makes are exactly the changes the list
   records at its index (values and count) and agree with its state diff.
   By induction every transaction then read the state the serial loop gives
   it. The block's own list is built from the per-transaction lists.
4. Fallback: no list, a list that does not match the run, a transaction
   error, a special or TRC21 transaction, a wide balance, a deleted account
   or wiped storage, or a view that is not `Sync`: the serial loop runs on
   the untouched state.
5. Light blocks stay serial: a block whose mean gas per transaction is
   below 100,000 (transfers) runs on the serial loop, which was 15-20 %
   faster than the list path for transfer blocks in `bal_bench`.

Default stays off.

## Measurements (box-local)

`cargo test --release -p xone-executor --lib bal_bench -- --ignored --nocapture`:
Amsterdam blocks of 30 Mgas in memory (no state root, no disk), median of 7
runs, i5-13500 (20 threads) shared with other jobs (load 10-13). Every run
gives the serial diff, receipts, gas and list hash.

| workload | txs | serial Mgas/s | BAL-parallel Mgas/s |
|---|---:|---:|---:|
| keccak chain (distinct inputs) | 24 | 150 | 739 |
| keccak loop (same 32 bytes) | 24 | 2575 | 873 |
| transfers, 1400 senders | 1400 | 1320 | 1269 |
| transfers, 1024 senders (nonce chains) | 1400 | 2230 | 1728 |

The keccak loop hashes the same input in every thread; `alloy-primitives`
`keccak-cache-global` serves it from one cache entry, which the threads
contend on. Small transactions do not gain: building an EVM and checking
each transaction costs about what running it does.

EEST `blockchain_tests/for_amsterdam` on the box (869 files, 4,750 cases;
`blocktest --exec.parallel` offers each block's `blockAccessList`): `xone evm blocktest --state.eth` passes 4,750 / 4,750 serially
and with `--exec.parallel`; with the flag 813 blocks ran on the list path.

Measured on box-local fixtures (loaded host), `--exec.parallel` was at or below serial on 4 of 5; the parallel-execution issue is closed. See [docs/perf/parallel-exec-2026-12-07.md](../perf/parallel-exec-2026-12-07.md).
