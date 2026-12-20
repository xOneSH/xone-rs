# Standalone `PQRegistry` (Option A1): Address, Storage Slots 0–9 & Consensus Reader (DRAFT)

> **Status:** Internal devnet specification aligned with XDPoS PQ Consensus v0.5 (Section 6.5,
> Table 7) and `spec/consensus/pq-v05-params.md`. No live network activates this contract without
> an explicit fork-block decision by the owner.

## 1. Address & Coexistence With `0x88`
- **Address:** `0x000000000000000000000000000000000000009b` (injected at the PQ fork block).
- **`XDCValidator` (`0x0000…0088`):** Untouched bytecode and storage. Stake, candidates, voters,
  and withdrawals remain in `0x88`. Consensus reads candidates from `0x88` and PQ keys from
  `0x0000…009b` at each gap block.
- **No funds:** `PQRegistry` holds PQ key state and epoch commitments only, never staked XDC.

## 2. Fixed Storage Slot Map (Slots `0..=9`)
All mappings use standard Solidity storage derivation `keccak256(abi.encode(key, baseSlot))`.

| Slot | Name | Layout |
|---|---|---|
| `0` | `config` | Packed `uint64`: `epochLen` (bits 0..63, 0 -> 900), `gapLen` (64..127, 0 -> 450), `freezeBlock` (128..191, 0 -> never), `deadline1Block` (192..255, 0 -> none) |
| `1` | `ownerPqHash` | `mapping(address owner => bytes32)` (`keccak256(abi.encode(schemeId, pk))`, write-once via ECDSA before freeze) |
| `2` | `voterPqHash` | `mapping(address voter => bytes32)` (write-once via ECDSA before freeze) |
| `3` | `candidates` | `mapping(address candidate => CandidateRecord)` (6 consecutive slots from `base = keccak256(candidate || 3)`) |
| `4` | `nonces` | `mapping(address subject => uint64)` (monotonic replay nonce per owner/voter/candidate) |
| `5` | `vaults` | `mapping(address candidate => address)` (Stage-3 `PQOwnerVault` address for post-freeze newcomers) |
| `6` | `retiredKeys` | `mapping(bytes32 keyHash => bool)` (globally retired key hashes; once true, never re-registered) |
| `7` | `pqKeysRoot` | `mapping(uint64 epoch => bytes32)` (per-epoch active-key Merkle root committed at Stage-3 epoch switch) |
| `8` | `latestCommittedEpoch` | Packed `uint64` in bits 0..63; upper bits reserved zero |
| `9` | `exitBridgeNonces` | `mapping(address legacyOwner => uint64)` (Exit Path 2 consumed request counter) |

### 2.1 `CandidateRecord` Layout (Slot 3 Mapping Value)
Given `base = keccak256(abi.encode(candidate, uint256(3)))`:
- `base + 0`: active header — `uint16 schemeId` (bits 0..15), `uint64 activationEpoch` (bits 16..79), `bool retired` (bit 80).
- `base + 1`: `bytes32 activeKeyHash` (`keccak256(abi.encode(schemeId, activePk))`, zero if unset).
- `base + 2`: pending header — `uint16 schemeId` (bits 0..15), `uint64 activationEpoch` (bits 16..79).
- `base + 3`: `bytes32 pendingKeyHash` (zero if no pending rotation).
- `base + 4`: Solidity `bytes activePk` (standard short/long `bytes` slot; hard cap 24 KiB).
- `base + 5`: Solidity `bytes pendingPk` (standard short/long `bytes` slot; hard cap 24 KiB).

## 3. Gap-Block Consensus Read Rules
- At epoch `e`'s gap snapshot, the consensus reader queries `read_candidate_record(candidate, sload)`:
  1. If `retired` is true, the candidate has **no valid PQ key** for epoch `e`.
  2. Else if `pending` is present and `pending.activation_epoch <= e`, `pending` is the effective key.
  3. Else if `active` is present and `active.activation_epoch <= e`, `active` is the effective key.
  4. Otherwise the candidate is unregistered for epoch `e` (excluded from the masternode set after Deadline 1).
- Unknown `schemeId` (`0`) or malformed/oversize `bytes` (> 24 KiB) fails closed (`None`).

## 4. Constant-Time & Side-Channel Notes
- The consensus reader inspects public on-chain storage words only; no secret key material is
  touched. Off-chain signers for cold `owner_pq` (ML-DSA) and hot `candidate_pq` (XMSS) must use
  constant-time signing implementations and keep cold keys offline.
