# les/2: on-demand account and storage proofs

Issue #1198. A light follower can request a bounded set of account or storage proofs over LES and verify them against a pinned state root.

The node offers `les/2` with the official message count (22). Codes `0x0f` and `0x10` are `GetProofs` and `Proofs`:

```
GetProofs(requestId, proofs[])
Proofs(requestId, proofs[])
```

Each request names a block hash and a hashed account key (`keccak(address)`). A storage proof also carries `keccak(slot)`.

Verification rules:

- A path that verifies with no value is an empty account or slot.
- A path that is missing, or that does not verify against the pinned root, is unavailable. It is never treated as empty.
- At most 16 proofs are accepted in one request.
- Account values keep the XDC wide-balance RLP encoding.

A peer that does not offer les/2 is unchanged: snap/1 stays at eth-relative code 229.
