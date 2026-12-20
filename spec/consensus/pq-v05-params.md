# XDPoS PQ Consensus v0.5 — Internal Devnet Parameter Spec (DRAFT)

> **Status:** Internal devnet defaults for xOneRS implementation of the XDPoS PQ Consensus v0.5
> white paper (16 Dec 2026). Every constant below is isolated to a single source of truth so it
> can be reconciled cleanly if the white paper authors publish normative constants later.
> **Activation rule:** Nothing in this spec activates on any live network (mainnet 50, Apothem 51,
> or QNet 5051) without an explicit fork-block decision by the owner.

---

## 1. `0x0101` `PQ_VERIFY` Precompile (U1)

### 1.1 Address & Activation
- **Address:** `0x0000000000000000000000000000000000000101` (devnet fixed-layout ML-DSA-44 moves to `0x0114`).
- **Gate:** `pq-devnet` feature (off by default) + explicit devnet genesis fork key (`pqVerifyBlock`). Refused on chains 50 and 51.

### 1.2 Input Encoding
- **Format:** Standard Solidity ABI tuple without a 4-byte selector:
  `abi.encode(uint256 schemeId, bytes pk, bytes msg, bytes sig)`
- **Why ABI over custom packed bytes:** `PQRegistry.sol` and `PQOwnerVault.sol` call `0x0101` via `STATICCALL`. Standard ABI encoding avoids hand-rolled length-prefix assembly, prevents field-shift bugs on variable-length keys/signatures, and lets the precompile validate canonical offsets and lengths in one pass.
- **Size cap:** Hard input cap of **24,576 bytes (24 KiB)** before `pqVerifyExtendedBlock`, raised to **65,536 bytes (64 KiB)** from `pqVerifyExtendedBlock` so all FIPS 205 SLH-DSA signatures (up to 49,856 bytes + ABI framing) fit cleanly.
- **Canonical ABI check:** `schemeId` must have upper 240 bits zero; dynamic offsets and lengths must stay within `input.len()` with zero-padded 32-byte tails.

### 1.3 `schemeId` Table
Reuses `xone_primitives::pq_scheme` 16-bit identifiers so precompile, transaction type `0x50`, and registry share one registry:

| `schemeId` | Scheme | Mode / Notes | Public Key | Signature | Base Accept Gas |
|---|---|---|---|---|---|
| `0x0002` | ML-DSA-65 (FIPS 204) | Pure, empty context; default cold `owner_pq` / `voter_pq` | 1,952 B | 3,309 B | 16,000 |
| `0x0003` | ML-DSA-87 (FIPS 204) | Pure, empty context | 2,592 B | 4,627 B | 30,000 |
| `0x0004` | SLH-DSA-SHA2-128s (FIPS 205) | Pure, empty context | 32 B | 7,856 B | 60,000 |
| `0x0006` | leanXMSS-2^16 | Hot `candidate_pq` devnet profile (leaf index bound in sig) | scheme-pinned | scheme-pinned | 25,000 (placeholder) |
| `0x0008` | ML-DSA-44 (FIPS 204) | Pure, empty context | 1,312 B | 2,420 B | 13,000 |
| `0x0009` | Falcon-512 (NIST R3) | Extended (`pqVerifyExtendedBlock`) | 897 B | 666 B | 16,000 (placeholder) |
| `0x000a` | Falcon-1024 (NIST R3) | Extended (`pqVerifyExtendedBlock`) | 1,793 B | 1,280 B | 64,000 (placeholder) |
| `0x000b` | SLH-DSA-SHA2-128f (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 32 B | 17,088 B | 190,000 (placeholder) |
| `0x000c` | SLH-DSA-SHA2-192s (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 48 B | 16,224 B | 135,000 (placeholder) |
| `0x000d` | SLH-DSA-SHA2-192f (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 48 B | 35,664 B | 395,000 (placeholder) |
| `0x000e` | SLH-DSA-SHA2-256s (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 64 B | 29,792 B | 275,000 (placeholder) |
| `0x000f` | SLH-DSA-SHA2-256f (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 64 B | 49,856 B | 555,000 (placeholder) |
| `0x0010` | SLH-DSA-SHAKE-128s (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 32 B | 7,856 B | 150,000 |
| `0x0011` | SLH-DSA-SHAKE-128f (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 32 B | 17,088 B | 190,000 (placeholder) |
| `0x0012` | SLH-DSA-SHAKE-192s (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 48 B | 16,224 B | 220,000 |
| `0x0013` | SLH-DSA-SHAKE-192f (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 48 B | 35,664 B | 395,000 (placeholder) |
| `0x0014` | SLH-DSA-SHAKE-256s (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 64 B | 29,792 B | 260,000 |
| `0x0015` | SLH-DSA-SHAKE-256f (FIPS 205) | Extended (`pqVerifyExtendedBlock`) | 64 B | 49,856 B | 600,000 |
| `0x0016` | leanXMSS-Keccak256-160 (h=32, w=4, T=160) | Extended (`pqVerifyExtendedBlock`); signable hot `candidate_pq` | 40 B | 2,264 B | 5,000 (measured 623, floored at reject gas) |

Any other `schemeId` (including `0x0000`, non-zero upper bits, or an unenabled scheme) rejects.

### 1.4 Return Encoding & Gas Schedule
- **Output:** Always 32 bytes — `0x00..0001` on valid signature, `0x00..0000` on invalid signature, malformed ABI, unknown `schemeId`, or input > 24,576 B. Never reverts; halts only on gas shortfall.
- **Reject gas:** Flat **5,000 gas** charged before full decode whenever input exceeds 24,576 B, ABI decode fails, or `schemeId` is unknown/disabled.
- **Accept/verify gas:** `base_gas(schemeId) + 6 * ceil(msg.len() / 32)` charged before cryptographic verification. If `gas_limit` is below the required charge, halt out-of-gas. leanXMSS base gas is a devnet placeholder until x86 producer-class benchmarking completes.

---

## 2. Standalone `PQRegistry` — Option A1 (U3)

### 2.1 Address & Compiler Pin
- **Address:** `0x000000000000000000000000000000000000009b` (free on all XDC networks; injected at the PQ fork block beside untouched `XDCValidator` at `0x0000…0088`).
- **Compiler pin:** `solc 0.8.28+commit.7893614a` with `--optimize --optimize-runs 200 --evm-version paris --bin-runtime --metadata-hash none` (matches this repository's pinned toolchain and avoids `PUSH0`/`MCOPY`). Reconcilable to `0.8.24` if upstream freezes `0.8.24` bytecode.

### 2.2 Fixed Storage Slot Map (Slots 0–9)

| Slot | Type / Layout | Purpose |
|---|---|---|
| `0` | Packed `uint64`: `epochLen` (0..63), `gapLen` (64..127), `freezeBlock` (128..191), `deadline1Block` (192..255) | Chain parameters (0 defaults: 900 / 450 / never / none) |
| `1` | `mapping(address owner => bytes32 ownerPqHash)` | Write-once via ECDSA before freeze; `keccak256(abi.encode(schemeId, pk))` |
| `2` | `mapping(address voter => bytes32 voterPqHash)` | Write-once via ECDSA before freeze |
| `3` | `mapping(address candidate => CandidateRecord)` | Active and pending `candidate_pq` keys (`schemeId`, `activationEpoch`, `retired`, key words) |
| `4` | `mapping(address subject => uint64 nonce)` | Monotonic per-subject replay nonce for owner, voter, and candidate PQ calls |
| `5` | `mapping(address candidate => address vault)` | Stage-3 `PQOwnerVault` address for post-freeze newcomers (`0` for legacy `0x88` owners) |
| `6` | `mapping(bytes32 keyHash => bool retired)` | Globally retired PQ key hashes; once `true`, never re-registered |
| `7` | `mapping(uint64 epoch => bytes32 pqKeysRoot)` | Per-epoch active-key Merkle root committed at Stage-3 epoch switch |
| `8` | Packed `uint64 latestCommittedEpoch` (0..63) + reserved zero bits (64..255) | Monotonic watermark for epoch-root commits |
| `9` | `mapping(address legacyOwner => uint64 exitBridgeNonce)` | Consumed Exit Path 2 request counter per legacy `0x88` owner |

---

## 3. `PQRegistry` Signature Domains & XMSS PoP Leaf (U4)

### 3.1 Framed Statement
Every PQ or ECDSA signature checked by `PQRegistry` signs the 32-byte digest:
```text
digest = keccak256(abi.encodePacked(
    uint8(bytes(tag).length),
    tag,
    uint64(block.chainid),
    address(this),
    abi.encode(subject, nonce, opPayload)
))
```
Binding `address(this)` prevents cross-deployment replay on devnets that share a chain ID; binding `nonce` (slot 4, incremented on every accepted call) prevents same-chain replay.

### 3.2 Domain Tags (All 7 Registry Functions)

| Function | Role of Signature | Domain Tag |
|---|---|---|
| `registerOwnerPQ` | New cold `owner_pq` PoP | `XDC-PQ-V05-REG-OWNER` |
| `registerVoterPQ` | New `voter_pq` PoP | `XDC-PQ-V05-REG-VOTER` |
| `registerCandidatePQ` | Candidate ECDSA co-sig | `XDC-PQ-V05-REG-CAND-ECDSA` |
| `registerCandidatePQ` | Candidate PQ PoP (leaf 0) | `XDC-PQ-V05-REG-CAND-POP` |
| `registerCandidatePQ` | Cold `owner_pq` consent | `XDC-PQ-V05-REG-CAND-OWNER` |
| `rotateOwnerPQ` | Current `owner_pq` auth / new PoP | `XDC-PQ-V05-ROT-OWNER` / `XDC-PQ-V05-POP-OWNER` |
| `rotateVoterPQ` | Current `voter_pq` auth / new PoP | `XDC-PQ-V05-ROT-VOTER` / `XDC-PQ-V05-POP-VOTER` |
| Candidate rotation / emergency switch | Current `candidate_pq` or cold `owner_pq` auth / new PoP | `XDC-PQ-V05-ROT-CAND` / `XDC-PQ-V05-POP-CAND` |
| `onboardPQNewcomer` | Newcomer cold `owner_pq` + candidate PoP | `XDC-PQ-V05-ONBOARD-NEWCOMER` |

### 3.3 Dedicated Non-Consensus XMSS PoP Leaf Index
- **PoP leaf:** Leaf index **`0`** is permanently reserved for registration and rotation proof-of-possession.
- **Consensus leaves:** Consensus messages start at leaf index `1`: `leaf = 1 + (round - activationRound) * 3 + msgType` (`msgType`: `0` seal/propose, `1` vote, `2` timeout).
- **Enforcement:** Clients never sign consensus messages with leaf `0`; `PQRegistry` rejects any XMSS PoP signature whose decoded leaf index is not `0`.

---

## 4. Per-Epoch Active-Key Merkle Root (`PQKeysRoot`) (U5)

- **Hash function:** **Keccak-256** (native EVM opcode for low-gas bridge verification and consistent with `eth_getProof`).
- **Domain-separated tree nodes** (prevents leaf/internal second-preimage ambiguity):
  - Leaf: `keccak256(abi.encodePacked(uint8(0x00), address(candidate), uint16(schemeId), keccak256(activePk)))`
  - Internal node: `keccak256(abi.encodePacked(uint8(0x01), left, right))`
  - Empty padding leaf: `EMPTY_LEAF = keccak256(abi.encodePacked(uint8(0x00), bytes32(0)))`
- **Order & fixed depth:** Active masternode candidates are sorted strictly ascending by `uint160(candidateAddress)` (deduplicated by candidate address) and padded with `EMPTY_LEAF` to **128 leaves (fixed depth 7)**, covering the 108-masternode cap with room for future set growth.
- **Commitment:** Written to `PQRegistry` slot `7` (`pqKeysRoot[epoch]`) at each Stage-3 epoch switch; a bridge verifies a QC's active key root with a single `eth_getProof` on `0x0000…009b`.

---

## 5. `PQOwnerVault` & Exit Path 2 (U6)

### 5.1 `PQOwnerVault` Deployment & Auth
- **Deployment:** `PQRegistry.onboardPQNewcomer` deploys a minimal, non-proxy `PQOwnerVault` via `CREATE2` with `salt = keccak256(abi.encode(ownerPqHash, candidate, deployNonce))`, pinning `REGISTRY = 0x0000…009b` as an immutable and reading the current `ownerPqHash` from `PQRegistry` (so `rotateOwnerPQ` automatically updates vault authority).
- **Vault operations:** `vaultResignPQ`, `vaultWithdrawAndSweepPQ`, `vaultSweepPQ`, `vaultVotePQ`, `vaultUnvotePQ`, `vaultUploadKYCPQ`, and payable `vaultProposePQ(uint16 ownerSchemeId, bytes ownerPk, address candidate, bytes ownerPqSig)`: requires `candidate` to equal the vault's immutable candidate and `msg.value >= 10,000,000 XDC`, verifies the current owner PQ key over domain tag `XDC-PQ-V05-VAULT-PROPOSE` with `opArgs = abi.encode(candidate, msg.value)` and `sweepTo = address(0)`, then forwards exactly `msg.value` to `0x88.propose(candidate)`; a failed `0x88.propose` reverts the whole call.
- **Statement & replay:** Domain tag `XDC-PQ-V05-VAULT-<OP>`, binding `(uint64(block.chainid), address(this), vaultNonce, opArgs, sweepTo)`, verified via `STATICCALL 0x0101`. Monotonic `vaultNonce` increments before any external call (checks-effects-interactions).

### 5.2 Exit Path 2 (Legacy Owner Exit Without Modifying `0x88`)
- `XDCValidator` (`0x88`) enforces `msg.sender == owner` and its bytecode/storage stay untouched at the fork.
- After the ECDSA freeze (Stage 3 / P2), a legacy owner who registered `owner_pq` before freeze but missed Deadline 2 for account-level migration calls `PQRegistry.requestExitPath2(legacyOwner, candidate, action, sweepTo, pqSig)` (anyone may relay the tx).
- `PQRegistry` verifies `pqSig` (domain tag `XDC-PQ-V05-EXIT-PATH2`, binding `chainId`, `address(this)`, `legacyOwner`, `candidate`, `action`, `sweepTo`, `exitBridgeNonce`) against slot `1`'s `ownerPqHash` via `0x0101`, increments slot `9` (`exitBridgeNonce`), and records a pending exit intent.
- The execution layer processes recorded exit intents via a deterministic post-tx system call executing `0x88.resign(candidate)` or `0x88.withdraw(blockNumber, index)` with `caller = legacyOwner`, sweeping the withdrawn balance directly to the signed `sweepTo` address. `0x88` bytecode and storage layout remain unmodified.

---

## 6. Constant-Time & Side-Channel Notes

- **On-chain paths (`0x0101`, `PQRegistry`, `PQOwnerVault`, `PQKeysRoot`):** All inputs (`schemeId`, public keys, messages, signatures, storage slots) are public on-chain data; no secret key material is ever handled on chain, so constant-time execution is not required inside the EVM or precompile verifier.
- **Off-chain signers:** Every signer producing ML-DSA (`owner_pq`, `voter_pq`) or XMSS (`candidate_pq`) signatures must use a constant-time signing implementation, keep cold `owner_pq` keys offline off the validator host, persist XMSS leaf state with `fsync` before broadcasting, and strictly isolate leaf `0` for PoP.
