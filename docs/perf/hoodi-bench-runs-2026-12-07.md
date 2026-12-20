# Hoodi 1..1000 bench runs, 2026-12-07

Every number below is from a shared build host under load; not a quiet-host or producer-class result.
Load average (1 min) was 10.9 to 16.5 at the start and end of the 35 runs. The host has 20 CPUs
(`nproc`); the runs were not pinned. All runs used `nice -n19`.

Setup: `xone` release build of origin/main. `xone --chain hoodi --datadir <fresh dir> [flags] bench sync /mnt/data/hoodi-10k/blocks-1-10000.rlp --from 1 --to 1000`.
Disk state (the hoodi default) unless stated. A fresh datadir for every run, deleted after it. The
largest datadir was 4.4 GB (cap: 20 GB). Wall time and bytes per block are the figures `bench sync`
prints (bytes written per block comes from the MDBX write counter).
Min is the lowest of 5 runs for each column, taken on its own.

## Batch commit (`--sync.batch-blocks`)

Head-hash equality, blocks 1..1000: all 30 disk-state runs (per-block, N=16, 64, 256, the 5
`--sync.overlap` runs and the 5 allocation-stats runs) ended on the same head
`0x7aeffcdbbbc5244aa0448ca1ad5ee8b3dbbf6beb61e4df3a7eabf6c0802311f1`; the 5 memory-state runs
(see the allocation section) ended on it too.

| variant (5 runs each) | wall min (s) | wall max (s) | bytes written per block, min | commit split min (ms) | exec split min (ms) | peak RSS min (MiB) |
|---|---|---|---|---|---|---|
| per-block (default, `batch-blocks 0`) | 30.81 | 37.06 | 9,623,306 | 19,272 | 10,497 | 4,220 |
| N=16 | 27.26 | 30.08 | 4,346,905 | 15,516 | 10,885 | 2,285 |
| N=64 | 26.25 | 27.95 | 1,895,117 | 15,034 | 10,490 | 1,449 |
| N=256 | 23.70 | 24.53 | 727,265 | 11,909 | 10,784 | 1,122 |

Runs of the three batch sizes and the per-block runs were not interleaved: per-block ran first,
then N=16/64/256 interleaved per round. The per-block min-of-5 over the five extra jemalloc runs
(the allocation table) is 29.35 s, so the per-block min moves by 1.5 s between two sets on this host.
No claim beyond these numbers. Not measured here: a quiet host, tip-of-chain behaviour, mainnet.

## Overlap on disk state

`--sync.overlap=true` with disk state: the node prints
`WARN --sync.overlap is ignored with --state.disk ...` (`Config::overlap_enabled`, the
fallback), and `bench sync` sets overlap from `cfg.overlap_enabled()`. So the five
`--sync.overlap=true` runs are per-block runs, not overlap runs:

| variant (5 runs) | wall min (s) | wall max (s) | bytes per block, min | commit split min (ms) |
|---|---|---|---|---|
| `--sync.overlap=true`, disk state (ignored) | 29.02 | 36.44 | 9,623,192 | 17,456 |

This is no A/B of the overlap code on disk state. The remaining items stay open: the A/B needs the
fallback lifted behind a test-only switch (code change), then a quiet-host min of N; the restart and
unwind gates on a real datadir; the keep-or-remove decision for the fallback.

## Disk-state vs memory-state exec and allocations

`_RJEM_MALLOC_CONF=stats_print:true`, "Merged arenas stats" `total:` row at exit (nmalloc and
nrequests). 5 runs each.

| state | wall min (s) | exec split min (ms) | nmalloc | nrequests |
|---|---|---|---|---|
| disk (default) | 29.35 | 10,149 | 12.51 M to 12.52 M | 54.17 M |
| memory (`--state.disk=false`) | 16.20 | 5,460 | 3.98 M to 4.00 M | 20.35 M |

The allocation counts differ by under 0.1 % between runs of the same state. Earlier figures in the
issue (2026-12-06): exec 14.97 s vs 5.53 s, requests 93.19 M vs 21.79 M,
nmalloc 26.36 M vs 4.89 M. This run does not show which change caused the change in the disk
numbers. User CPU time was not measured. Same head hash as the per-block build in every run.

Left (code, not in this PR): one read transaction per stub, fixed-size cold keys in
`diskflat.rs`, arena nodes and a non-zero `--state.trie-cache` default. The decoded-node cache
(`NodeCache` in `crates/xone-state/src/mpt.rs`) is already on main, but it is off while
`trie_cache_mb` is 0. All 35 runs used that default, so the cache was not exercised.

## Overlap A/B on disk state

Label: shared build host under load (load average 15 to 18, `nice -n19`). `xone bench sync` has a
bench-only switch, `XONE_BENCH_OVERLAP_DISK=1`, that lifts the disk-state fallback for that command
only; `Config::overlap_enabled` and the node are unchanged. Hoodi blocks 1..1000 of
`blocks-1-10000.rlp`, release build, disk state, a fresh datadir for each run (deleted after it),
5 interleaved pairs (off, on).

| variant | wall min (s) | wall runs (s) | bytes/block (min run) | commit (s, min) | history (s, min) | wait (s, min) |
|---|---|---|---|---|---|---|
| overlap off (default) | 31.23 | 31.28, 32.38, 34.81, 31.23, 33.33 | 9,623,302 | 18.83 | 0.35 | 18.86 |
| overlap on (`XONE_BENCH_OVERLAP_DISK=1`) | 31.57 | 41.74, 31.57, 36.15, 43.49, 35.99 | 9,655,554 | 29.53 | 3.59 | 12.59 |

Head hash in all 10 runs: `0x7aeffcdbbbc5244aa0448ca1ad5ee8b3dbbf6beb61e4df3a7eabf6c0802311f1`.
Every overlap run printed `0 ran again` (about 897 of 1000 blocks overlapped).

Reading: the overlap path now writes about the same bytes per block (+0.3 % at the min, up to +1.3 %
in other runs; the 2026-12-03 figure was +14 %), so the held-diff prune fix holds. It is still not faster:
the wall min is 1.1 % higher and the median is 15 % higher (36.15 s against 32.38 s). The `wait` split falls by
6 s but the commit thread takes 1.6x as long (undo and re-apply of the held diff, `history` 10x),
so the saving is lost. Host noise is large; the min of 5 is the figure to read.

Recommendation: keep the fallback (`--sync.overlap` ignored with `--state.disk`, with its warning).
Overlap on disk state is not faster and no case here shows a gain; the head hash held, so the
fallback is a speed choice, not a correctness one. Revisit only if per-block dirty tracking
without undo lands. Restart and unwind gates on a real datadir were not run.

## Last slice: profile and trie-cache A/B

Label: shared build host under load (load average 14 to 22, `nice -n19`, 20 threads). origin/main of 7 Dec 2026,
release build copied to a scratch path. Hoodi blocks 1..1000 of `blocks-1-10000.rlp`, disk
state, a fresh datadir for each run (deleted after it), one run at a time. The `--state.trie-cache`
default (0) is not changed here; that choice stays with the owner.

### A/B: `--state.trie-cache 0` against `256`

3 interleaved pairs (0, 256).

| `--state.trie-cache` | wall min (s) | wall runs (s) | exec min (ms) | exec runs (ms) | commit min (ms) | peak RSS (MiB, runs) |
|---|---|---|---|---|---|---|
| 0 (default) | 39.73 | 39.73, 39.84, 41.61 | 11,215 | 12,262, 11,215, 11,961 | 26,535 | 4,036, 4,499, 4,285 |
| 256 | 32.48 | 34.49, 32.48, 35.61 | 11,107 | 11,107, 11,272, 11,293 | 20,326 | 4,259, 4,339, 4,551 |

Head hash in all 6 runs: `0x7aeffcdbbbc5244aa0448ca1ad5ee8b3dbbf6beb61e4df3a7eabf6c0802311f1`.
Bytes written per block: 9.62 M in every run.

Reading: exec is the same (1 % at the min, inside the spread of the runs). The wall gain (18 % at the
min) is in the `commit` split (min 20,326 ms against 26,535 ms). That is where the cache acts: the
commit stage calls `trie_finish`, which settles pruned trie nodes into the cache or drops them, so a
cache effect shows in commit and not in exec. All 3 cache-256 wall runs (32.48 to 35.61 s) are faster
than all 3 cache-0 runs (39.73 to 41.61 s), and the runs were interleaved. This is a possible real
cache effect on a loaded host. Per-run commit times were not recorded (only the min), so the spread
inside one variant cannot be shown here. A re-run on a quiet host, with per-run commit times, is
needed before the owner sets the default. Peak RSS is about the same (the 256 MB cache is not visible
against 4 GB).

### Profile (default `--state.trie-cache 0`)

`samply record` at 1 kHz on one run (all threads, 46,597 samples). The binary was built from the same
tree with `strip=false` and line tables so the samples resolve to names (a separate build; that run
took 36.3 s wall, exec 14.3 s, head hash the same). Exec samples are the stacks under
`NodeExec::execute`: 17,134 samples (36.8 % of all).

| share of exec samples | self | what it is |
|---|---|---|
| 20.6 % | libc `0x1274ed` (no name) | unidentified libc code, not resolved (could be memcpy, malloc or free; its callers were not split, so some may be local) |
| 19.8 % | `__KeccakF1600` | keccak asm, external crate (`keccak-asm`) |
| 3.7 % | `xone_state::mpt::reference` | local |
| 3.5 % | `alloy_primitives::keccak_cache::compute` | external crate |
| 3.5 % | `DiskFlat::hashed_account` | local |
| 2.6 % | `XdcHandler::run_exec_loop` | local |
| 2.4 % | `xone_state::mpt::load` | local |

By inclusive share, `Trie::root_with` / `mpt::reference` / `mpt::encode` are 26 % (nearly all of it
keccak), `DiskFlat::hashed_account` (cold account read) is 31 %, and the state root
(`StateTrie::apply_inner`) is 37 %.

Decision: the 10 % bar is applied to self samples only. The top self samples are keccak asm and an unidentified libc call. No local function is
at or above 10 % of exec self samples (the largest is `mpt::reference` at 3.7 %), so no code was changed in
this slice. The inclusive hotspot `DiskFlat::hashed_account` (31 %) is left; it is the cold-read work listed below. What is left is the work already listed above: one read transaction per stub, fixed-size
cold keys in `diskflat.rs`, arena nodes, and the owner's decision on the `--state.trie-cache` default.
