# Supply tracer (`--vmtrace supply`)

`--vmtrace supply` writes one JSON line for each block the node executes (#2310). It follows geth's `--vmtrace supply`. The figures are raw balance deltas between the parent state and the block's new account values.

```sh
xone --vmtrace supply --vmtrace.jsonconfig '{"path":"/d/supply.jsonl","maxSize":268435456}'
```

## Config

| Key | Default | Meaning |
|---|---|---|
| `path` | `<datadir>/xone/supply.jsonl` | Output file, opened for append. |
| `maxSize` | `268435456` (256 MiB) | When the next line would pass this size, the file moves to `<path>.1` (one old file is kept) and a new file starts. At least 4096. |

An unknown tracer name, an unknown key, or `--vmtrace.jsonconfig` without `--vmtrace` stops the start.

## Fields

All amounts are decimal wei strings, because an XDC balance can be larger than 2^256.

| Field | Meaning |
|---|---|
| `block` | Block number. |
| `hash` | Block hash. |
| `parentHash` | Parent hash. Use it to follow the canonical chain (see below). |
| `minted` | Sum of all balance increases in the block. |
| `destroyed` | Sum of all balance decreases in the block, including accounts that were deleted. |
| `delta` | `minted - destroyed`: the net supply change. It is negative when a burn is larger than the issuance. |
| `coinbaseDelta` | Signed balance change of the block's coinbase. |
| `baseFeeTotal` | `baseFee * gasUsed` for blocks that have a base fee, else `null`. For information only: the base fee is already part of the deltas. |
| `accounts` | Number of accounts whose balance changed. |

## Notes

- XDPoS rewards are not split out. They show up in the deltas of the epoch-switch block, and the consensus code stays the only place where reward rules live.
- A record is written for every executed block, side blocks included. After a reorg, keep only the records whose `hash` is on the canonical chain. The tracer never rewrites the file.
- Import never waits on the file. Records go through a bounded queue to a writer thread. When the queue is full, or a write fails, the record is dropped and counted.
- Metrics (only while the tracer is on): `xone_supply_records_total` and `xone_supply_records_dropped_total`.
- Check: over any range of canonical blocks, the sum of `delta` equals the change in the total balance of the state. The `supply_trace` integration test checks this on Apothem blocks 1 to 905, which include the epoch switch at block 900.
