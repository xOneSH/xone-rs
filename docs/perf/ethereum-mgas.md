# Ethereum Mgas/s on the box (first numbers)

Status: first measurement, one host, one run each. It is not the three-run record that `docs/perf.md` section 4 asks for, and there is no reth or nethermind run on the same host. Nothing here claims parity or a lead.

Host: 8 vCPU, 15 GiB RAM, one virtual disk (ext4, shared with other jobs), kernel 6.12.113, Intel Xeon (virtualised). Build: a `xOneRS/v0.1.0` release build of `main`. Date 2026-11-19.

## 1. Full pipeline on Sepolia history (`xone bench sync`)

`xone --chain sepolia --datadir <new> bench sync <era1 dir> --from 1392640 --to 1490944`. The blocks below 1,392,640 are imported untimed from genesis (disk state, default retention). The timed window is the 12 densest era1 epochs of Sepolia (0.22 to 0.33 Mgas per block; the whole pre-merge history is 1.49 M blocks and 29.8 Ggas, mean 0.02 Mgas per block). It includes execution, state root, MDBX commit and history writes.

| Window | Blocks/s | Mgas/s | Written per block | Peak RSS | Datadir |
|---|---|---|---|---|---|
| Sepolia 1,392,640 to 1,490,944 (98,305 blocks, 583.7 s) | 168 | 28.4 | 418 KB | 4.7 GiB | 4.0 GB |

Stage split of the window (ms; stages overlap, so they do not sum to the wall time): exec 101,905, wait 355,235, commit 339,989, history 84,061. Execution is 17% of the window; the import waits for the commit. So a faster prewarm or a faster EVM would not move this number: the commit (about 418 KB written per block on this disk) is the limit. No prewarm change was made.

## 2. Execution only, synthetic 30 Mgas blocks (`gas_bench`)

`cargo test --release -p xone-executor --lib gas_bench -- --ignored --nocapture`. A block of 30 Mgas of one workload through the block path (`execute_simulated`), in-memory parent state, median of 7 runs. No state root, no disk, no system calls: an upper bound on execution, not a sync rate.

| Workload | Txs | Mgas/s (two runs) |
|---|---|---|
| keccak loop (compute, until out of gas) | 24 | 156 to 178 |
| SSTORE on new slots (one contract per tx) | 24 | 76,000 to 88,000 (22,100 gas buys a write that costs the overlay about 200 ns; says nothing about a disk-backed state) |
| plain transfers to new accounts | 1,400 | 3,600 to 4,400 |

## 3. Reth's published figures (not the same workload)

BNB Chain's Reth v1.0.0 benchmark ([blog, 2024-07-31](https://www.bnbchain.org/en/blog/diversifying-bnb-smart-chain-and-opbnb-execution-clients-with-reth)): 690 Mgas/s opBNB and 621 Mgas/s BSC historical sync, "pure execution time during backfills", on 16 and 32 core AWS hosts with NVMe; the same post gives 43.7 Mgas/s for opBNB live sync with execution, merklization and commit, and 134 Mgas/s for execution alone. These are other chains, other hardware and a different method.

What can be compared: row 1 (full pipeline, 28.4 Mgas/s) against Reth's live-sync figure including commit (43.7 Mgas/s), with the caveats above: different chain, 8 vCPU virtual disk against NVMe, and Sepolia blocks that are 100 times lighter than a 30 Mgas block. Row 2 (execution only, 156 to 178 Mgas/s for a keccak loop) is a compute microbenchmark on the same revm interpreter family; it is not comparable with Reth's mixed historical blocks.

## 4. Not done

Reth v2.11.0 and nethermind 1.39.3 on this host; Hoodi; mainnet blocks (the box holds mainnet era1 epochs 0 to 4 only: below 0.01 Mgas per block); three runs and the spread; a nightly regression gate; the mainnet sync-time projection. A heavy-block replay needs either a mainnet or Hoodi range with state, or EEST benchmark fixtures; neither is on the box.

## Commit path: incremental trie settle (the Ethereum performance measurement issue follow-up)

Profile of the Sepolia dense range (blocks 1,392,641 to 1,432,640, state built from genesis, 20k-block
sample): `publish.trie_finish` was 8.8 s of 57 s in the commit thread. It walked every resident account-trie
node after each block to clear dirty flags and re-stub clean nodes. It now walks only the nodes that
changed, and every 256th flush walks the whole trie.

ABBA on the box (A2 = main, B = this change, fresh copy of the same datadir each run, under
a shared bench lock, 40,000 blocks):

| run | wall | Mgas/s | commit split |
| --- | --- | --- | --- |
| A2 | 256.3 s | 40.5 | 103.8 s |
| B | 213.3 s | 48.7 | 76.0 s |
| B | 209.3 s | 49.6 | 74.1 s |
| A2 | 240.4 s | 43.2 | 101.4 s |

Mean A2 248.3 s (41.9 Mgas/s), B 211.3 s (49.2 Mgas/s): +17% Mgas/s, commit -27%. The head hash is the same
in all four runs. Other commit costs in the same profile (ms per 20k blocks): rows 29.5 s (flush 8.7 s,
tx index 6.3 s, state diff 6.4 s), stage 13.0 s, mdbx commit 3.1 s.
