# xpre/2: block witness node hashes

Issue #1197. A peer can ask for the node hashes of a block execution witness (issue #467) and then fetch the advertised node bodies.

xpre/2 extends xpre/1. Codes 0 and 1 stay `GetPreimages` / `Preimages`. Codes 2 and 3 are:

```
GetBlockWitnessHashes(requestId, blockHash)
BlockWitnessHashes(requestId, blockHash, hashes[])
```

- The request id is echoed.
- Hashes are sorted and stable across requests for the same block.
- An unknown block is refused (it is not answered with an empty hash list).
- A node answers at most 4096 hashes. A follow-up request for more than 4096 node bodies is refused as oversized.
- Each peer is limited to 8 hash requests per second.

The node offers both `xpre/2` and `xpre/1`. A peer that only knows xpre/1 still shares preimages. Witness hashes require a negotiated xpre/2 session.

This protocol does not change XDC consensus rules. Serving a witness requires the node to hold a #467 witness for that block.
