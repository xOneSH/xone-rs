# Execution witnesses (`xone evm witness`)

A versioned `XEW1` witness is the parent-state and ancestor inputs a block
touched: accounts (including XDC wide balances), storage slots, contract
code, `BLOCKHASH` ancestors, and the env values rewards may ask for
(masternodes, standby pool, burnt fees). The block header, parent header
and raw transactions travel with them. Issue: execution witness export.

`xone evm witness export` runs a t8n-style prestate (`--input.alloc`,
`--input.env`, `--input.txs`) and writes a JSON file (`--output`).
`xone evm witness replay --input <file>` executes that file with no other
database and prints `touchedStateRoot`, the receipt root, gas used and receipt
count. The printed `touchedStateRoot` is the root of a state made of the witness
entries alone: it equals the chain's root only when the prestate held
nothing the block did not read (a t8n prestate that the block reads
whole), so it is not compared with the header's root. Removing a required account, slot or code entry is a typed
`witness is missing …` error, not a silent empty read.

Replay without the original database is how roots and receipts are
checked. No chain-wide mismatch rate is claimed here; a measured report
from a live node is a separate run.

The format is JSON. Headers and account records are RLP hex so wide
balances keep their full width. The file is not a consensus object and
is not written into the node's store.

## Serving `debug_executionWitness` from a cache (`--witness.precompute <n>`)

`debug_executionWitness` executes the block on its parent state and proves every account and slot it read. With
`--witness.precompute <n>` the node makes that witness once, right after a block becomes the head, on a blocking
worker off the RPC threads, and keeps the last `<n>` in memory. A call for a kept block (matched by number and
hash) answers from memory; any other call executes as before. A head that moves to a lower number (a reorg)
drops the witnesses above it. `0` (the default) is off and nothing is made or kept. Issue: execution witness precompute.

The kept witness is the same answer, byte for byte, that a node without the flag gives for the same block of
the same datadir (test `a_precomputed_witness_equals_the_executed_one`).

`--witness.precompute` alone keeps the cache in memory only: a restart empties it, and the first call for each block after it
executes.

## Keeping witnesses in the datadir (`--witness.keep <n>`)

With `--witness.keep <n>` the node also writes each witness it makes to the `Witnesses` table of `chain.mdbx` and
keeps the last `<n>` blocks. The flag makes the witnesses by itself (the in-memory window is then 1); with
`--witness.precompute <m>` as well, memory keeps `<m>` and the datadir `<n>`. A call that the memory cache cannot
answer reads the row for that block hash; a row that is missing or does not decode is not an error, the block is
executed as before. After a restart the kept witnesses are served from the datadir (test
`witness_keep_serves_the_stored_witnesses_after_a_restart` kills the node with `kill -9`, restarts it and checks the
answers are equal and that `xone_witness_store_hits_total` counted them).

The table is additive. There is no schema bump: an older datadir gets the empty table on its first open with this
build, and an older build ignores it. Rows are `WIT1 ||` the JSON of the answer, keyed by block number and hash. They
are a cache keyed by hash: each write drops the rows above its height (a reorg) and those more than `<n>` blocks below
it; no unwind or prune touches them, because the restart replay of a memory-state node unwinds and imports the same
blocks again and each block finds its own row. `0` (the default) is off and writes nothing
(test `witness_precompute_alone_stores_nothing`). Each kept witness is one more write in the work of a new head; the measurement is below.

## Streaming the EIP-8025 input: `eth_subscribe("executionWitnesses")`

With `--witness.precompute` on, a WebSocket or IPC client can subscribe to `executionWitnesses` (`eth_subscribe`, or `debug_subscribe` with the debug namespace). Each new canonical head
sends one notification whose result is the `debug_getStatelessInput` hex (schema `0x1501`, Amsterdam blocks only), built from
the witness the node just made. With the flag off the subscription is refused: `executionWitnesses needs --witness.precompute`.

Each subscriber has a queue of 16 inputs. A consumer that does not keep up loses the oldest queued input, counted in
`xone_witness_stream_evicted_total`; it can fetch the gap with `debug_getStatelessInput`. After a reorg the new head's input is
sent and the queued inputs of the orphaned blocks are dropped. A queue the connection leaves full waits for the next head.

### Measured: `xone bench sync` with and without `--witness.keep` (2026-11-26, box, local)

Release build of `main` of 2026-11-26 plus the witness pass of `bench sync` (thin LTO off, 16 codegen units; 8 cores, one run at a
time, scratch datadir deleted after each run, memory state). Data: the replay vectors of `conformance/vectors/replay`
turned into block files (`apothem-0-1800`, `net2040-0-899`). They are small: early Apothem blocks hold few
transactions (about 62 Mgas over 1,800 blocks), so these figures show the cost of the mechanism, not the cost on
mainnet-size blocks. No mainnet or heavy-block measurement was made.

`xone bench sync` imports through the follower's path, which does not make witnesses. With a witness flag on, it then
makes and keeps the witness of the last 64 blocks, outside the timed import, and times three calls of
`debug_executionWitness` for the head. So the import figures below can only show that the flag leaves the import path
as it was; the cost of the flag is in the witness lines.

| Apothem blocks 1..1800, six runs each in ABBA order | blocks/s (per run) | mean |
|---|---|---|
| without a flag | 2712 2778 2655 2620 2995 3214 | 2829 |
| `--witness.keep 128` | 3085 3205 2828 2730 3203 3276 | 3055 |

The spread inside one setting (2620 to 3276) is larger than the gap between the settings, so there is no measurable
difference in import speed from the flag in this path (bytes written per block, 80,425, and the head hash are the same).

| Witness figures (64 witnesses per run) | Apothem 1..1795 (not an epoch block) | Apothem 1..1800 (epoch switch) | net2040 1..899 |
|---|---|---|---|
| make and keep, `--witness.keep 128` (ms each, mean of runs) | 2.2 to 2.4 (3 runs) | 2.5 to 2.8 (6 runs) | 10.3 to 11.0 (3 runs) |
| make only, `--witness.precompute 64` (ms each) | 2.0 (2 runs) | - | - |
| head witness, JSON bytes | 2,679 | 625,756 | 7,714 |
| head `debug_executionWitness`, executed (a node without the flags), ms | 1.0 to 1.3 | 2.0 to 2.6 | 6.5 to 6.9 |
| same, from the memory cache, ms | 0.00 to 0.01 | 0.09 to 0.12 | 0.01 |
| same, from the datadir after a restart (empty cache), ms | 0.02 to 0.07 | 2.55 to 3.05 | 0.03 to 0.05 |
| `Witnesses` table for 64 rows | 372 KiB | 984 KiB | 664 KiB |

Reading: writing a witness to the datadir costs about 0.2 to 0.4 ms on top of making it here (2.0 against 2.2 to 2.4 ms
per witness at 2.7 KB); the store write runs under the import lock (`with_store_mut`), so an import can wait that long
for each new head. That wait was not measured in a running node: this run makes the witnesses one after another, not on
a second thread beside the import. The memory cache answers in 0.01 ms or less on small heads; the datadir answers in
0.02 to 0.07 ms on them and in 0.03 to 0.05 ms on the net2040 head, well below executing (1.0 to 6.9 ms). The one case
where the datadir is not faster is the Apothem epoch-switch block: its witness is 626 KB, and reading and decoding the
JSON (2.6 to 3.1 ms) takes longer than executing the block (2.0 to 2.6 ms). The table took 5.8 KiB a row for ordinary Apothem blocks and 10.4 KiB for net2040
(pages included), so a window of 128 is about 0.75 and 1.3 MiB there, plus about 626 KB for each epoch-switch block;
sizes on mainnet were not measured. Peak RSS of the import was 183 MiB in every run.

`xone bench sync` needs memory state for the witness pass (`--state.disk=false` on mainnet, Sepolia and Hoodi, where
disk state is the default); on a disk-state datadir it stops with that hint.

A `--state.disk` node cannot make a witness at all (see `docs/ops/verify-stateless.md`), so neither flag helps there.

Metrics (Prometheus, `--metrics`):

| Series | Meaning |
|---|---|
| `xone_witness_cache_hits_total` | calls answered from the cache or, with `--witness.keep`, from the datadir |
| `xone_witness_store_hits_total` | of those, the calls answered from the datadir |
| `xone_witness_cache_misses_total` | calls that executed because the flag was on and the block was not kept; stays 0 with the flag off |
| `xone_witness_record_seconds` | histogram: time to make the witness of one new head |

A high miss count against hits means `<n>` is too small for the callers' lag.

## EIP-8025 stateless input

`debug_getStatelessInput(block)` returns the EIP-8025 `StatelessInput` of a block as hex, schema-prefixed SSZ (schema id `0x1501`, section "SSZ encoding" of EIP-8025). It uses the same witness as `debug_executionWitness`, plus the block, its execution requests, its block access list and the chain id. Only Ethereum rules and Amsterdam blocks are served; any other block gets a `schema mismatch` error, and a block with no witness gets `witness unavailable`. The `executionWitnesses` subscription is not implemented yet.
