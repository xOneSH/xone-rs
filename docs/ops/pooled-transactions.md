# Pooled transactions over eth/100 and eth/101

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

## Type 0x50 on a pq-devnet build

A pq-devnet build checks the post-quantum signature before it accepts a type 0x50 transaction. A bad signature spends a verify budget, and so does a signature that verifies and is then not admitted. Peers in one IPv4 prefix of 24 bits, or one IPv6 prefix of 48 bits, share a budget. Peers behind one proxy share it too, because they share the prefix. A refusal waits until the budget refills. The peer is not disconnected for it. Peers with no address share one budget, so a new node key does not start a fresh one. A second budget caps the total rate across every prefix, so holding many prefixes does not multiply it. A heavier signature scheme spends more of the budget than ML-DSA-65. Transactions this node already took, its journal and its reinjection, do not spend either budget. A signature that already verified is not verified again while that result is still cached.
