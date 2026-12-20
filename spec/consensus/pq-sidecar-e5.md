# Consensus Sidecar (eth code 0xe5): Wire Format, Retention & Pruning (DRAFT)

> **Status:** Internal devnet specification for the XDPoS PQ Consensus v0.5 design (sections 5.3,
> 5.4 and 5.7). U7 (the PQ eth protocol version number and message_count bump) is still open, so
> this codec is a standalone library: no protocol version decodes or sends 0xe5 yet, and every
> existing version keeps refusing it as unknown. Nothing here activates on any live network
> without a fork-block decision by the owner.

## 1. Frame
One 0xe5 message body is the canonical RLP list

    [version, epoch, blockHash, schemeId, chunkIndex, chunkCount, payload]

| Field | Type | Rule |
|---|---|---|
| version | u8 | must be 1 |
| epoch | u64 | epoch of the block |
| blockHash | 32 bytes | block the sidecar belongs to |
| schemeId | u16 | non-zero PQ scheme id of the signatures |
| chunkIndex | u16 | 0 <= chunkIndex < chunkCount |
| chunkCount | u16 | 1 <= chunkCount <= 8 |
| payload | bytes | 1..=131072 bytes (128 KiB) |

- The whole body is at most 131,200 bytes; larger bodies are rejected before RLP decoding.
- Decoding is strict: non-canonical RLP, wrong list length, trailing bytes, or any field outside
  its rule fails closed.
- A sidecar of at most 128 KiB is one chunk. Larger sidecars (about 231 KB in the design paper)
  are split into consecutive chunks that share (epoch, blockHash, schemeId, chunkCount).

## 2. Store, Retention & Pruning
- Key: (epoch, blockHash). Each entry holds its chunks by chunkIndex.
- A chunk that repeats a stored index, or disagrees on schemeId or chunkCount, is rejected; the
  stored entry is unchanged.
- At most 16,384 entries.
- Retention: DEFAULT_SIDECAR_RETENTION_EPOCHS = 10 (about 5 hours at 900 blocks of 2 s).
  At an epoch switch to current_epoch, entries with epoch < current_epoch - 10 are pruned;
  epoch current_epoch - 10 is kept. Pruning is idempotent.
- The design paper ties pruning to an accepted epoch proof as well; that condition is added when
  epoch proofs land. Until then retention alone bounds the store.

## 3. Constant-Time & Side-Channel Notes
Sidecar frames and the store hold public signatures and public block identifiers only; no secret
key material is handled. Off-chain signers must still use constant-time implementations.
