# History backfill after snap (#196)

A snap-synced datadir holds headers, bodies and receipts only from the snapshot
floor (`manifest.first_block`) up. This pass fills the gap down to an operator
barrier, without sharing the live follower's request inflight.

## Flags

- `--history.bodies-from N` — store bodies down to block `N`. Unset: keep the
  snap floor (no backfill). `0`: genesis.
- `--history.receipts-from N` — same for receipts (and the log index built from
  them). Unset: keep the snap floor. `0`: genesis.

Headers are fetched with every batch so the new rows can be linked to the
already-stored header of `first_block`. After a successful write, that
segment's `first_block` is lowered; `Held`, RPC history and pruning then
follow the new floor automatically.

## Path

1. The `backfill` service is started only when at least one flag is set.
2. It subscribes to peer events via `Peers::subscribe` (`try_send` fan-out).
   A slow backfill cannot stall the follow path, which still uses the reserved
   events channel.
3. Each batch is the next `128` blocks immediately below the current floor,
   not below the barrier.
4. Requests go to an eth/101 peer (request ids in a high band) in order:
   `GetBlockHeaders` reverse from `first_block - 1`, then `GetBlockBodies`,
   then `GetReceipts`.
5. The header chain must parent-hash-link to the held header. Bodies and
   receipts must match the header roots (`BodyVerifier`). A root mismatch
   drops that peer; the batch is not stored.
6. `Store::backfill_history` writes the frames. A chunk entirely below the
   current first chunk is a new file. A batch that overlaps the current first
   chunk prepends the new frames and shifts `SegIdx` offsets of the existing
   blocks in that file. The store refuses a batch that is not immediately
   below the current `first_block`.

Live archive equality, kill-9 restart and head-lag checks are operator runs
on a follower; this tree does not record those measurements.
