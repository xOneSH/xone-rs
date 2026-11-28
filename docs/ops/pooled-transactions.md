# Pooled transactions over eth/100 and eth/101 (#1205)

A peer may request transactions from this node's pool with `GetPooledTransactions` (message code
0x09). The node answers `PooledTransactions` (0x0a) with the exact consensus bytes it stored when
the transaction was admitted. Unknown hashes are omitted; an empty request or a request for only
unknown hashes gets an empty list. On eth/101 the request id is echoed.

The answer considers at most 1024 requested hashes and stops at 2 MiB of payload. A request larger
than that is truncated, not treated as a protocol error. Concurrent requests share the same
admission queue as body and receipts requests (`SERVING` plus a short wait queue); a flood beyond
that is dropped and the peer can ask again.

Code 0x08 (`NewPooledTransactionHashes` / legacy `OrderTxMsg`) is still drained without decoding.
This node does not yet announce or fetch by hash over 0x08.

No operator flag is required. The pool contents are those already subject to `--txpool.*`.
