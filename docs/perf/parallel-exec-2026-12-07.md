# `--exec.parallel` measurement (7 Dec 2026)

Label: **shared build host under load (load average 14 to 19 during every run), box-local, not comparable to any published figure.** Measurement only: no executor code changed. Binary: `xone` release build of origin/main of 7 Dec 2026, copied to a scratch path before use. Host: i5-13500 class, 20 threads, 62 GB.

## 1. Engine replay at 1, 2, 4, 8 threads

Fixtures from `bench/engine-replay/gen` (go-ethereum 1.17.10, Prague, 1,024 senders): `transfers`, `erc20`, `swap`, `compute`, `storage`; 2 warmup plus 8 timed 60 Mgas blocks each (short, so spread is wide). Replay with `bench/engine-replay/run.py --clients xone`, one run at a time, fresh datadir each, `nice -n19`. Threads are `--cpu-cores N` (the worker count is `min(cpus, 8, txs)`). Serial is the default build (`--exec.backend` default evm2); `--exec.parallel` runs the revm path (the flag keeps transactions on revm), so a revm serial run is the fairer control and is given too.

Each cell is the minimum of 3 runs of the summed newPayload time. Speedup is serial / parallel. "Median block" is the median over blocks of the per-block minimum of 3; "worst block" is the lowest per-block speedup.

| fixture | serial evm2 s | serial revm s | 1 thr | 2 thr | 4 thr | 8 thr | 4 thr median block | 4 thr worst block |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| transfers | 0.522 | 0.486 | 0.41x | 0.63x | 0.74x | 0.85x | 0.71x | 0.56x |
| erc20 | 0.464 | 0.442 | 0.52x | 0.68x | 0.84x | 0.86x | 0.82x | 0.69x |
| swap | 0.437 | 0.373 | 0.58x | 0.76x | 1.01x | 0.89x | 0.98x | 0.73x |
| compute | 0.318 | 0.482 | 0.81x | 1.16x | 1.51x | 2.08x | 1.59x | 1.31x |
| storage | 0.183 | 0.208 | 0.82x | 0.85x | 0.88x | 0.84x | 0.91x | 0.64x |

Against the revm serial control at 4 threads: transfers 0.69x, erc20 0.80x, swap 0.87x, compute 2.28x, storage 1.00x. Worst block over 8 threads: transfers 0.63x, erc20 0.68x, swap 0.75x, compute 1.81x (best), storage 0.61x. Spread (max/min of 3 runs) 1.05 to 1.42.

**Keep rule (>= 1.3x median on erc20 and swap at 4 threads, no fixture slower than serial): not met.** erc20 0.82x, swap 0.98x at 4 threads; transfers, erc20 and storage are slower than serial at every thread count. Only `compute` (independent keccak work) gains.

## 2. Parallel EEST run

`xone evm blocktest --state.eth [--exec.parallel]` on every file under `tests@v21.0.3` `blockchain_tests` (11,824 files, 104,901 cases), one process per file.

| run | cases | passed | failed |
|---|---:|---:|---:|
| serial | 104,901 | 104,901 | 0 |
| `--exec.parallel` | 104,901 | 104,890 | 11 |

**11 divergences, all pass serially and fail in parallel**: `test_tx_gas_limit_after_floor_priced_txs` (4, Prague/Osaka), `test_system_contract_deployed_and_called_in_same_block` (4), `test_invalid_transaction_after_authorization` (2), `test_keyless_deployment_before_fork` (1). Failure text is `state: the code 0x... is not in the code store` (a block where a transaction runs code another transaction in the same block deployed or delegated to): the speculative path reads a code hash its parent view cannot resolve. Cause not diagnosed here. Tracked as its own bug, because `--exec.parallel` is a user-facing flag and a valid block that deploys and calls code in one block could be rejected.

Zero blocks ran on the BAL-scheduled path (`blocktest: 0 block(s) ran on the BAL-scheduled path` in every file), so this run exercises the speculative path only; the BAL path is covered by the `bal_bench` run in `docs/ops/parallel-exec.md`.

## 3. Zero diff on stored XDC ranges

New test `conformance/harness/tests/replay_parallel.rs` replays the committed vectors with the scheduler on and compares with the archive's header fields:

| range | blocks | divergences | blocks on the speculative path |
|---|---:|---:|---:|
| Apothem 0..=1,800 | 1,800 | 0 | 125 |
| net2040 0..=899 | 899 | 0 | 27 |

Not run: the Apothem V2 window (56,827,800 to 56,830,294) needs the 143 MB pivot state, which this host does not hold; wide-balance, TRC21 and special-transaction mainnet ranges need a host with stored blocks and archive state.

## Recommendation

This is a baseline of the existing speculate-on-parent-view path, which the parallel-execution issue already describes as running at serial speed. The numbers confirm that premise; they do not test the three mechanisms that issue proposes (multi-version overlay reads, balance-delta rebase, idle-worker re-execution). The keep rule (1.3x median on erc20 and swap at 4 threads) therefore stays unmet before the port, and the issue stays open. Measurements were taken at load average 14 to 19, so they should not alone decide the keep rule.

1. Code-store divergence (11 EEST cases): tracked separately as its own bug issue.
2. Full multi-version overlay reads during speculation (workers read the latest earlier write).
3. Rebase for wide balances through `WideJournal` semantics.
4. A cheaper 1-thread path (1 thread costs 0.41x to 0.82x: setup and validation overhead without any overlap).
5. Re-measure on a quiet host with longer fixtures after items 2 to 4; the keep rule is erc20 and swap at 1.3x at 4 threads.
