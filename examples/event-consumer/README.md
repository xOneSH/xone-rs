# Event consumer example

A resumable consumer of contract logs for an application on an xone node. Node 22 or later, no dependencies.

```sh
node --experimental-strip-types src/main.ts http://127.0.0.1:8545 ws://127.0.0.1:8546 <contract> <start-block>
node --experimental-strip-types --test test/consumer.test.ts      # the tests: no node needed
```

(The node needs `--http --ws` with `eth` in both API lists; the default lists already have it.)

What it does, and the file that does it:

| Situation | Behavior | Where |
|---|---|---|
| WebSocket drops | the loop reconnects (1 s doubling to 30 s) and runs `sync()` on open, which fills the gap from `eth_getLogs` in ranges of at most 500 blocks | `watchHeads`, `Consumer.sync` |
| Blocks arrive while it is down | every block above the cursor is applied once, in order; the cursor and the ledger move together after a block is applied, so a crash repeats no block and skips none | `Consumer.sync` |
| Reorg | the hash of the cursor block is checked before each catch-up; a replaced block is reverted from the ledger (last 128 blocks) and the replacement applied. A `removed: true` log calls `onRemoved` | `Consumer.sync`, `onRemoved` |
| The node no longer has the range | `eth_getLogs` answers `unsupported history`; the consumer throws `HistoryWindowError` with the missing range, does not move the cursor and `main.ts` exits 3. Recovery: use an archive node (`--gcmode archive`) or choose a newer start block on purpose | `HistoryWindowError` |
| Large values | quantities are `bigint`; `quantity()` rejects anything that is not a canonical hex quantity. `Number` is never used | `src/rpc.ts` |

The effect (here: ERC-20 Transfer volume per recipient) is a pair `apply` and `revert`; keep your own in the same
shape and persist the cursor with the effect in one transaction. The ledger in this example is in memory: after a
restart start from your stored cursor and accept that a reorg deeper than your stored state needs a resync.

Receipt waiting is bounded: `HttpRpc.waitForReceipt(hash, timeoutMs)` returns `null` on timeout; the transaction may
still be pending, so check `eth_getTransactionByHash` before you send it again.
