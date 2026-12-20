# Disk state (`--state.disk`)

By default xone keeps the head state in memory: every row of `HashedAccounts` and
`HashedStorages` is loaded into a `MemFlat` at start, and every trie node is in memory. That is
fine for net2040 and too much for Apothem (327,356 accounts, about 158 M slots: over 40 GB).
`--state.disk` is the first of three steps to bound that (plan: the disk-backed state issue).

## Default

`--chain mainnet|sepolia|hoodi` turns the disk state on unless `--state.disk=false` is given: the
state of a public Ethereum network does not fit in memory (a Hoodi full sync on the memory state
reached 6.8 GB RSS by block 31,000 and took 142 s to load at start; on the disk state the same
datadir started with 0.8 GB of heap).

Since 2026-12-05 a **new** XDC mainnet (50) or Apothem (51) datadir takes
the disk state too, for the numbers in the 500,000-block table below and because the full Apothem
state in memory is over 40 GB. `--dev`, devnet and a custom genesis (`--override.genesis`,
`--chainspec`) keep the memory state. An existing datadir keeps the mode it was made with: a new
datadir records `disk` in `<datadir>/state-mode`, and a datadir that holds a store but no such file
(every datadir of an earlier build) starts in memory. An explicit `--state.disk` or
`--state.disk=false` always wins; a datadir started against its mode is refused as before.
When the memory state is selected under a cgroup memory limit (v2 `memory.max`, else v1
`memory.limit_in_bytes`), a start whose `HashedAccounts` and `HashedStorages` tables take half
that limit or more on disk logs a WARN that names `--state.disk`; the mode is not changed.

Cost of the default: storage writes were measured 3.8 times slower on disk state. This is the price
of the 12 to 20 times faster restart and the 8 times smaller RSS. A disk-state node still serves
snap/1 (through `snapserve::DiskSnap` windows, for the head and for blocks at or above the
kept-changeset base); snap serving pays the upload budget. No `--state.disk=false` is needed to serve snap.

## Part 1 (this flag)

- `DiskFlat` (`crates/xone-sync/src/mdbx/diskflat.rs`) answers `account` and `storage` from the
  MDBX tables behind two caches (sized by `--cache`: 5 % of it, so 100,000 accounts and 500,000 slots per generation at the default 4096 MB, so at most
  twice that), and scans the tables in pages of 20,000 rows.
- The store writes the tables in the block's own transaction, as before. After the commit the
  block's diff (and, for a deleted account, the slots of its changeset) is written through to the
  caches. An unwind reverts the tables first and then the caches. A cache entry is always what the
  table holds.
- A start does not load rows or replay blocks: the changesets of the retained window are read
  from the tables, the trie is built by one paged scan and its root is checked against the head
  header.
- A checkpoint (`state/ckpt-*.bin`) carries no state rows. The snap install does not write a
  state checkpoint either. A datadir of the memory state starts with the flag (the checkpoint rows are ignored); a datadir
  written with the flag must be started with it (its checkpoints have no rows; the node says so).
- A read that fails (a damaged page) sets a flag that stops the store before the next commit.

`Store::state_rows` (the in-memory copy) is still refused on disk state, so the node does not
load the whole state into memory to answer snap/1: it serves snap/1 through `snapserve::DiskSnap` windows. `xone snapshot export` streams the
tables (or the retained changeset window) with bounded pages, checks the pivot root
without building a `MemFlat`, and writes hashed account and slot rows when a preimage
is missing.

## Part 2: trie nodes on disk

With `--state.disk` the account trie and the storage tries are not in memory either.

- Table `TrieNodes`: a node whose RLP is 32 bytes or more is a row, keyed by position (geth's pathdb
  layout, one byte per nibble): `0 || nibbles` for the account trie, `1 || keccak(address) || nibbles`
  for a storage trie. A node below 32 bytes is inside its parent's row.
- A child that is on disk is a stub (its hash) until a walk loads it. The row must hash to the stub's
  reference, else the trie is marked failed and the store stops before the next commit.
- The store writes the rows a block changed, the rows of the nodes that went away and the rows of
  the storage tries of deleted accounts in the block's own transaction, with the `Meta` row
  `trieroot` (the state root those rows are). An unwind writes the rows of the older state in its own
  transaction. After the commit, clean nodes at depth 5 or below go back to stubs and the storage
  tries are dropped; the account trie keeps its top levels.
- A start uses the rows as they are when `trieroot` is the head header's state root; otherwise
  (a datadir from part 1, a damaged row after a manual edit) it clears `TrieNodes`, rebuilds it from
  the flat tables in one streamed pass (written and pruned every 100,000 accounts and every 200,000
  slots of one account), and checks the root against the head header before it writes the marker.
- Tests: `tests/persisted.rs` (xone-state, proptest): the persisted trie against the in-memory trie
  and `flat_root` over random writes, deletes, unwinds and restarts, with every node but the root a
  stub after each flush, and the row set equal after every step to that of a trie built from the
  final state in one go (no stale row, none missing); a damaged row is refused. `trie_rows.rs`
  (store): rows after blocks and an unwind equal a rebuild's; a missing or wrong marker or a damaged
  row is rebuilt.


## Check

`XONE_DISK_STATE=1 cargo test -p xone-fault -p xone-sync -p xone-state` runs the store and fault
suites over the disk state. The unit test `disk_flat_equals_mem_flat` drives a `DiskFlat` like the
store does (rows first, then the cache) against a `MemFlat` over random blocks, unwinds and
restarts, with caches of one entry and of many.

## Numbers (part 1)

Synthetic state through the real store (`xone-state-bench`, retention 8, 5,000 accounts and 20,000
slots per block, the trie still in memory). Anonymous memory after the run: 500,000 accounts and
2 M slots, memory state 1,329 MB, disk state 1,157 MB (13% less: the flat rows only; the caches
hold what the run wrote). Part 2 (trie nodes) and part 3 (snap download) are what bound memory.

Restart on Apothem, like for like (2026-12-04): two copies of one memory-state datadir at block
6,009,104 (8.7 GB, 1,024 blocks of changesets), one started once with `--state.disk` to move to the
disk state, then each restarted three times with `--maxpeers 0 --nodiscover` (no import, so the
height stays the same). "Ready" is process start to the first `eth_blockNumber` answer over HTTP.
Release build of main as of 2026-12-03, 20 cores, warm page cache, host load average 30 to 37.

| Mode | Ready (s), 3 runs | State loaded (ms) | 7,200-block window read (ms) | Peak RSS (MB) |
|---|---|---|---|---|
| memory | 1.09, 0.59, 0.99 | 60, 59, 90 | 219, 241, 418 | 96 |
| disk | 0.44, 0.59, 0.53 | 2, 1, 2 | 253, 264, 339 | 67 to 70 |

The only part that clearly depends on the mode is the state load: about 60 to 90 ms on memory
state against 1 to 2 ms on disk state. The spread of the ready times (one pair is 0.59 s against
0.59 s) is within the noise of this loaded host, so it is not a measured gain of the disk state.
Most of a restart is the history window, which both modes read. `signs_of_records` (sender recovery
of the window's transactions, measured with a temporary timer): 264 to 377 ms of CPU summed over
the recovery pool, which is capped at 8 threads (`available_parallelism().clamp(1, 8)`), so about 33
to 47 ms of wall time, or roughly 3 to 11 % of the measured ready times (approximate, the host was at
load 30 to 37). That is not clearly under the 10 % at which only the sign transactions would be
recovered. Pinned to one core it is 151 to 211 ms of a 1.29 to 1.47 s restart, about 12 to 14 % in
the same run, which is over the threshold. `signs_of_records` now recovers the sender of a sign
transaction only; any other stored transaction is decoded with a known sender (no ecrecover), since
the body was verified on import. The result is the same for a verified body. On a synthetic window of
7,200 blocks with one sign and two other signed transactions each, debug build, host load 55 to 60
(2026-12-05, `cargo test -p xone-node --lib`, a temporary timer): 27.7 s before, 13.7 s after. A
real XDC block carries mostly sign transactions, so the gain on Apothem is smaller; it was not
re-measured on a datadir.

Second restart measurement, quiet host (2026-12-05, 04:09 to 04:11 IST): two Apothem datadirs synced
to block 500,000 (`--halt.block 500000`), one with `--state.disk=false` (753 MB), one with
`--state.disk` (803 MB), each restarted three times per series, alternating, with `--maxpeers 0`
(no import, the height stays fixed). "Ready" is process start to the first `eth_blockNumber`
answer over HTTP (both answered 0x7a120). Release build of main (2026-12-05), 8 cores, load average
0.7 to 2.1. Series A: page cache warm after the first run. Series B: `drop_caches` before every
start.

| Series | Mode | Ready (ms), runs 1/2/3 | 7,200-block window read (ms) | RSS (MB) |
|---|---|---|---|---|
| A | memory | 10,244 / 2,549 / 2,248 | 183 / 66 / 70 | 641 to 713 |
| A | disk | 606 / 121 / 128 | 252 / 80 / 90 | 71 to 76 |
| B | memory | 5,236 / 2,916 / 2,612 | 100 / 72 / 88 | 598 to 609 |
| B | disk | 309 / 211 / 194 | 94 / 70 / 101 | 72 to 75 |

Memory-state log, run A2: store open about 1.6 s after process start, head ready 305 ms after open,
wide accounts at 795 ms, state root at 1,252 ms, core open at 2,839 ms. Disk state, run A2: core
open at 104 ms. At this height on an idle host, memory-state restart takes 2.2 to 2.9 s against
0.12 to 0.21 s on disk state (12 to 20 times) and about 8 times the RSS. The window read, with
`signs_of_records` on 8 threads, is 66 to 183 ms, about 2.5 to 3 % of a warm memory-state restart,
under the 10 % threshold. The state load, not the history window, separates the modes here. The
earlier block 6,009,104 table was within noise on a host at load 30 to 37. The owner decided on
2026-12-05 to default new XDC mainnet and Apothem datadirs to disk state (see Default).

The earlier net2040 figure (0.2 to 0.6 s on disk state at blocks 20,888 and 31,996 against 21 s on
memory state at block 46,075) compared different heights and is not a measurement of the mode; the
memory-state load grows with the state. Block 6,009,104 is an early Apothem height with a small
state, so these numbers bound neither mode at current Apothem or mainnet size; repeat on a
mainnet-sized datadir on a quiet host before choosing the default.

## Part 3: the snap download into the tables

With `--syncmode snap --state.disk` the download holds no state in memory.

- `xone_snap::client::sync` works over a `Backend` (the in-memory `StateStore` as before, or
  `xone_sync::mdbx::snapstate::SnapState`). `SnapState` writes every proven range straight into
  `HashedAccounts`, `HashedStorages` and `Bytecodes` of the store's own `chain.mdbx`, in one
  transaction with the cursor it belongs to (`SnapProgress`: the pivot root, the account cursor,
  the storage cursor of each account). The root of the held rows (for the heal and the final check)
  is streamed from the tables (`state_root_sorted`), a heal walk holds the accounts (they are
  hashed into a trie there) and the slots of one account whose storage trie differs.
- A run that dies resumes: `SnapState::open` reads the cursors, a stored range is not asked for
  again, and a pivot that differs from the stored one goes through `set_root` as a pivot that
  moved does (what came from the old root stays; the heal pass repairs the rest).
- The install is not a copy: `Install::rows_in_tables` says the rows are where they belong.
  `install_snapshot` streams their root and compares it with the pivot header, writes the headers,
  the bodies, the manifest and the anchor in one transaction (and empties `SnapProgress`), then
  builds the trie rows from the tables in one streamed pass (part 2). The checkpoint of the pivot
  carries no state rows.
- A datadir with rows of an unfinished download is not a new datadir: opening it as one
  (`init_anchor`) is refused, with the way out (resume with `--syncmode snap --state.disk`).
- Tests: `tests/snapstate.rs` (store): the same download as the memory store row for row, a kill at
  several requests resumed from the tables (no finished range asked for again), a pivot that moves.
  `state_root_sorted` and `storage_root_sorted` equal `root_of_sorted_rows` and the row roots.

## Growing the datadir volume

`ops/xone-storage-grow.sh /data/xone --add 100G` plans growing an ext4 or xfs filesystem on one
LVM logical volume. It prints the exact device (LV path, mapper path, LV UUID), the volume-group
free space, the backup and rehearsal prerequisites and the commands to run yourself
(`lvextend -L +100G <lv>`, then `resize2fs` or `xfs_growfs`). It runs none of them. It stops on a
non-LVM device, an ambiguous volume group, too little free space or a size that is not a growth;
it never formats or shrinks. Growing online changes no file in the datadir, so chain and node
identity stay the same.


## Frozen history chunks

Closed XSEG chunks below the committed floor may be rewritten as zstd-compressed version-2 files (ADR-005 section 6.5). Readers accept v1 and v2 side by side. `xone db compact-history` freezes a stopped datadir. Size comparisons against a live network belong with the Apothem datadir size issue.

`--chain mainnet --syncmode snap` with `--state.disk=false` is refused at config check: the mainnet state does not fit in memory.
