# Per-transaction historical state (`--history.tx-state`)

`--history.tx-state` opts in to storing an incremental state diff after each
transaction of a block (issue #547). The feature is off by default: the node
writes no extra rows and the ordinary per-block changeset cost is unchanged.

When it is on, a successful block commit also writes one `TxStateHist` row for
that block, in the same store transaction as the block itself. Each entry is
the change of that transaction relative to the state after the previous
transaction (or the parent, for the first). Post-loop rewards are not part of
the row. A reorg, unwind, or history prune deletes the displaced rows together
with the block's other history.

`debug_accountAt` and `debug_storageRangeAt` use the stored diffs when a row
is present and the requested index falls inside it, so two writes in the same
block can be read at distinct transaction boundaries without a replay. When
no row is present they keep their existing behaviour: `debug_accountAt`
replays from the parent, and `debug_storageRangeAt` reads post-block state.

No disk, RSS, or latency figures are claimed here. A measured report from a
live node is required before this can be considered a default.
