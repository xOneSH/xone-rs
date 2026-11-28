# Synthetic state bloat and cold reads (`xone db bloat`, `xone bench cold-sload`, #2589)

Two commands measure how block execution slows as the state grows, the way Tempo's
`crates/state-bloat` gate does.

`xone db bloat` writes a dev chain (chain id 1337) into an empty datadir on the disk-state store.
Its genesis holds `--accounts` reader contracts with `--slots-per-account` storage slots each. All
addresses, slots and values come from `--seed` through keccak, so the same flags give the same
state and the same genesis hash. The plan is kept in `<datadir>/bloat.json`.

```
xone db bloat --datadir <dir> --accounts 1000 --slots-per-account 10000 --seed 0 --gas-limit 30000000
xone bench cold-sload --datadir <dir> --blocks 10
```

`xone bench cold-sload` opens that datadir and executes `--blocks` blocks on the head state. Each
block is filled up to the gas limit with calls to the reader contracts. Each call reads up to 512
slots that no earlier block of the run read, so every `SLOAD` is cold and goes to the store.
Nothing is committed: every block runs on the same parent. The time per block is execution with
its reads, without the state root.

The output is one JSON object: `openMs` (store open and the genesis check), `p50Ms`, `p99Ms` and
`maxMs` per block, `gasUsed`, `slotsRead`, and `diskReadBytes` (`/proc/self/io` `read_bytes`,
so page-cache hits are not counted). Drop the page cache before a run to measure a cold disk.

## Sample

A development box, 2,000,000 slots (200 accounts × 10,000), 705 MB datadir, 20 blocks of 30 M gas:

| step | result |
|---|---|
| `db bloat` | 20.1 s |
| open | 13.4 s |
| block p50 / p99 | 74.3 ms / 85.3 ms |
| slots read | 220,885 (about 11,000 per block) |
| disk read | 4.1 MB (the state was in the page cache) |

## Limits

- The genesis is built in memory (about 100 bytes per slot) and again at each open, because the
  store checks the genesis. This suits tens of millions of slots, not a streamed 100 GB state.
- The sample is not a reference: runs at 1×, 2× and 4× mainnet state size on reference hardware,
  IOPS and page-cache metrics, and a proposed regression threshold are still to do.
