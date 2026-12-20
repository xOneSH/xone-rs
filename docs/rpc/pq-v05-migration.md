# v0.5 `PQRegistry` migration note for explorers and indexers

This note is for explorers, indexers and bridges that read post-quantum key state over JSON-RPC.
It describes what changes with the standalone v0.5 `PQRegistry` and which calls to use. The v0.5
registry is devnet-only: it is served only by a `pq-devnet` build, and no live network activates
it without a fork-block decision by the owner.

## Two registries

| Registry | Address | Read by |
|---|---|---|
| Account registry (type `0x50`) | `0x…5050` | `eth_getPqAccount` |
| Legacy role-key registry | `0x0000000000000000000000000000000000005051` | `eth_getPqRoleKey` |
| v0.5 standalone `PQRegistry` (Option A1) | `0x000000000000000000000000000000000000009b` | `eth_getPqV05Registry`, `eth_getPqV05Account`, `eth_getPqKeysRoot` |

The v0.5 execution path (epoch key commitments, the Stage 3 ECDSA freeze, `PQOwnerVault` and
Exit Path 2) reads and writes `0x…009b`. On the current devnet, consensus verification and
`eth_getPqRoleKey` still read role keys from `0x…5051`. Until those readers move to `0x…009b`,
a v0.5 devnet validator can be registered on both contracts, and an indexer should not treat a
key in one registry as proof of a key in the other.

## What to read

- Registry configuration and the latest committed epoch: `eth_getPqV05Registry`.
- One owner, voter or candidate: `eth_getPqV05Account`. Owner and voter keys are stored as
  `keccak256(abi.encode(schemeId, pk))` hashes, not as keys. Candidate keys are stored in full.
- The per-epoch active-key Merkle root: `eth_getPqKeysRoot`. A `null` root means the epoch has
  no commitment. Inclusion proofs are not served over RPC; recompute them from the candidate
  records if needed.
- The migration stage: `eth_getPqMigrationStage`. Stage 3 is the ECDSA freeze; from it, Exit
  Path 2 requests and post-freeze newcomer vaults are possible.

All four calls accept a block selector, so an indexer can pin reads to one block hash and follow
reorgs the same way it does for `eth_getStorageAt`.

## Direct storage reads

An indexer without the new methods can read `eth_getStorageAt` on `0x…009b`. Slots `0..=9` are
fixed: `0` packed configuration, `1` `ownerPqHash`, `2` `voterPqHash`, `3` `candidates`,
`4` `nonces`, `5` `vaults`, `6` `retiredKeys`, `7` `pqKeysRoot`, `8` `latestCommittedEpoch`,
`9` `exitBridgeNonces`. Mapping slots are `keccak256(abi.encode(key, baseSlot))`. Candidate
records occupy six consecutive slots from their mapping slot.

## Exit Path 2 and vaults

Exit Path 2 requests are recorded as `ExitPath2Requested(address indexed legacyOwner,
address indexed candidate, uint8 action, address sweepTo, uint64 withdrawBlock,
uint64 withdrawIndex, uint64 nonce)` logs from `0x…009b`. Index exits from these logs.
`action` is `0` for resign and `1` for withdraw. The consumed request counter is slot 9.
A newcomer vault address is slot 5 of the candidate.

The operator commands `xone pq v05`, `xone pq exit-path2` and `xone pq vault` read the same
state and build unsigned or signed calldata for Exit Path 2 and vault operations. They hold no
keys and send nothing.

## Compatibility

Existing methods keep their names and results. A node or build without the v0.5 methods answers
`-32601`; clients should fall back to direct storage reads. Method names and fields are
provisional while the v0.5 devnet is staged.
