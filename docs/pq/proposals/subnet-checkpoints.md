# Subnet checkpoints on the parent chain with PQ keys

Research proposal. It changes no code, no consensus rule and no wire byte, and it activates nothing. No fork row is set or implied. The statement "what this note does not establish" is section 8. Subnet scope in the mainnet migration is an owner decision (D-9 in `docs/plans/pq-xdc-mainnet-migration.md`), not chosen here.

Inputs: [../qc-format.md](../qc-format.md), [validators-qc-tc.md](validators-qc-tc.md), [../pq-tx-type.md](../pq-tx-type.md) sections 4 and 5, [../hybrid.md](../hybrid.md), [../bandwidth-model.md](../bandwidth-model.md).

## 1. Inventory: where subnet headers are verified

Source: XinFinOrg/XDC-CSC at commit `d44b0f1de5c634763be472bee22e26be9ee43310` (short pin `d44b0f1de5c6`). Read on 2026-12-07 from a clone checked out at that commit. Every line below was re-checked at the pin. The code is theirs and was **not verified by us** beyond reading these lines: we did not build it, run its tests or audit it. This note copies none of it.

Base URL: `https://github.com/XinFinOrg/XDC-CSC/blob/d44b0f1de5c634763be472bee22e26be9ee43310/`

| # | Site | What it does (as read) | Permalink |
| --- | --- | --- | --- |
| 1 | `contracts/libraries/HeaderReader.sol` lines 99-104, function `recoverSigner` | Splits a signature into `v`, `r`, `s`, calls the `ecrecover` precompile, and reverts on the zero address. The only `ecrecover` call used by the three checkpoint contracts through `HeaderReader`. | [HeaderReader.sol#L99-L104](https://github.com/XinFinOrg/XDC-CSC/blob/d44b0f1de5c634763be472bee22e26be9ee43310/contracts/libraries/HeaderReader.sol#L99-L104) |
| 2 | `contracts/libraries/ReverseHeaderReader.sol` lines 99-104, function `recoverSigner` | The same function in a second library. `ReverseFullCheckpoint` imports it under the name `HeaderReader`. | [ReverseHeaderReader.sol#L99-L104](https://github.com/XinFinOrg/XDC-CSC/blob/d44b0f1de5c634763be472bee22e26be9ee43310/contracts/libraries/ReverseHeaderReader.sol#L99-L104) |
| 3 | `contracts/FullCheckpoint.sol` line 191 | Calls `recoverSigner` for each signature in `receiveHeader`, checks the signer is in the validator lookup, checks uniqueness, then compares the unique count with the threshold. | [FullCheckpoint.sol#L191](https://github.com/XinFinOrg/XDC-CSC/blob/d44b0f1de5c634763be472bee22e26be9ee43310/contracts/FullCheckpoint.sol#L191) |
| 4 | `contracts/LiteCheckpoint.sol` line 288 | The same loop inside `checkSig`. | [LiteCheckpoint.sol#L288](https://github.com/XinFinOrg/XDC-CSC/blob/d44b0f1de5c634763be472bee22e26be9ee43310/contracts/LiteCheckpoint.sol#L288) |
| 5 | `contracts/ReverseFullCheckpoint.sol` line 165 | The same loop, through the reverse library. | [ReverseFullCheckpoint.sol#L165](https://github.com/XinFinOrg/XDC-CSC/blob/d44b0f1de5c634763be472bee22e26be9ee43310/contracts/ReverseFullCheckpoint.sol#L165) |

Contracts that verify subnet headers at the pin: `FullCheckpoint`, `LiteCheckpoint` and `ReverseFullCheckpoint`. A grep of `contracts/` for `ecrecover` and `recoverSigner` at the pin finds no other site. `contracts/proxy/ProxyGateway.sol`, `contracts/interfaces/ICheckpoint.sol` and `contracts/test/ProxyTest.sol` contain no signature check. A contract outside this repository that calls these contracts, or a fork of them, is not covered by this inventory.

Facts read at the pin that the design uses:

- The three contracts keep a validator address set per epoch and a threshold of `set length * certThreshold`, with `certThreshold = 667`. The unique-signer count times 1000 is compared with that threshold. This is the same 0.667 rule as the XDPoS 2.0 QC ([validators-qc-tc.md](validators-qc-tc.md) assumption 2).
- The next epoch's validator set is read from the subnet header and stored when an epoch-switch header is accepted.
- `receiveHeader` is `public`. A grep of the contracts for `msg.sender` and owner modifiers finds none, so at the pin the QC check is the only gate in this function. Treat this as read, not tested.

Relayer. XinFinOrg/XDC-Relayer at commit `a20e9b81933b21c94604b5b8ef3646a486353b47` (head on 2026-12-07, not verified by us). Its README calls it a communication bridge between the parent chain and its subnet that makes sure the subnet is audited on the parent chain. In `src/service/mainnet/index.ts` it builds a parent-chain account from a configured private key (`privateKeyToAccount`, lines 51 and 335) and signs transactions with it. The relayer is the sender of the checkpoint transactions; it is not a verifier.

## 2. Verifying a PQ subnet QC through `PQ_VERIFY`

`PQ_VERIFY(pq_alg, public_key, message, context, signature) -> bool` is the proposed precompile of [../pq-tx-type.md](../pq-tx-type.md) section 5. It is not present on any network. Its address and gas are set by the PQ fork activation plan from the cost lab.

The subnet runs the same XDPoS 2.0 engine, so the QC format, the explicit domain tags and the hybrid rules of [../qc-format.md](../qc-format.md) apply to a subnet QC unchanged. The one change is that the preimage names the subnet:

`preimage = u8(len(tag)) || tag || u64be(subnet_chain_id) || subnet_genesis_hash || payload`

- `subnet_chain_id` and `subnet_genesis_hash` are those of the **subnet**, not of the parent chain. A QC of one subnet then verifies for no other subnet and not on the parent chain, even with the same validator keys and the same round.
- `tag` and `payload` are those of the vote domain in qc-format.md section 1; `payload` is the vote payload built from the header being checkpointed. For a hybrid vote the PQ part signs `hybrid_message(domain, ids, preimage)` and the secp256k1 part signs `keccak256(preimage)`, as in qc-format.md.
- The contract needs `subnet_chain_id` and `subnet_genesis_hash` as constants fixed at initialisation of that subnet's checkpoint instance. The contract builds the preimage itself from the header; the relayer supplies no preimage.

Checkpoint step, for header `H` of epoch `e` with signatures `S`:

1. Read `keys = subnet_keys[e]` (section 4). Revert if no list was installed for `e` or the list is empty: an empty list gives a quorum of zero and must never accept a header. Then compute `quorum(len(keys))` (section 5).
2. Each entry in `S` comes with a signer index, sent as separate checkpoint calldata next to the QC, because the QC of qc-format.md carries raw signatures without indices and a PQ-only signature cannot recover a signer. Reject an index outside the list and a repeated index, and read that signer's registered key.
3. Build the preimage and, for a hybrid stage, `hybrid_message`; call `PQ_VERIFY` with an empty `context` (decision A of [../hybrid.md](../hybrid.md)). Hybrid stage: also check the secp256k1 half with `ecrecover` against the registered address. Both halves must pass (AND).
4. Count only entries that pass. If the count is below the quorum, revert. Otherwise record the header hash.

Stages, matching the state diagram of the plan:

| Stage | Subnet rule | Checkpoint contract rule |
| --- | --- | --- |
| Classical | ECDSA votes | Today's contracts: `ecrecover` and an address set. |
| Hybrid (subnet row `H`) | Votes carry both halves | Both halves required; the key list holds the secp256k1 address and the PQ key per signer. A valid ECDSA half with a wrong PQ half is not counted ([../qc-format.md](../qc-format.md) section 3). |
| PQ-only (subnet row `P`) | ML-DSA only | `PQ_VERIFY` only; the `ecrecover` path is removed from the new contract version. |

The subnet's `H` and `P` are the subnet's own rows. They are not the parent chain's rows, and this note gives no height for either.

A deployed contract cannot read PQ keys from a subnet header unless the header carries them. Whether the subnet header carries the key list, a hash of it, or nothing (relayer supplies keys against a hash) is open (section 4 and section 8).

## 3. Mermaid flows

```mermaid
flowchart LR
  S[Subnet header + QC] --> R[Relayer]
  R --> C[Checkpoint contract]
  C --> E{ecrecover today}
  C --> P{PQ_VERIFY precompile later}
```

```mermaid
flowchart TD
  A[Header] --> B[Key list for epoch]
  B --> C[Verify each signature]
  C --> D{quorum?}
  D -->|yes| E[Record]
  D -->|no| F[Revert]
```

```mermaid
stateDiagram-v2
  [*] --> Classical
  Classical --> Hybrid: subnet H
  Hybrid --> PQOnly: subnet P
  PQOnly --> [*]
```

## 4. Per-epoch subnet key list

The parent chain registry of [validators-qc-tc.md](validators-qc-tc.md) section 3.1 holds parent-chain validators. Subnet validators are another set, so the checkpoint contract keeps its own list per subnet epoch, as it keeps its address set per epoch today (section 1).

Proposed shape (not implemented):

- `subnet_keys[epoch]` holds, per signer, the secp256k1 address (hybrid stage), the `pq_alg` id and the public key, or a commitment to the list. The contract reads these two ways, and the choice is open (either way the count of signers comes from an authenticated list, never from calldata):
  - **Stored keys.** The contract stores every key (1,952 B per ML-DSA-65 key, FIPS 204 Table 2). Storage cost is not computed here. Calldata per checkpoint has no key bytes.
  - **Committed keys.** The contract stores a commitment per epoch together with the authenticated list length. A hash of the whole list cannot check only the signers' keys. Either the relayer sends the whole list (108 keys is 210,816 B, more than the key column of section 5), or the commitment is indexed (for example a Merkle root) and each submitted key comes with a membership proof that binds it to its index. The proof bytes and the hashing gas are not counted in section 5; the key column there is the bytes of the keys alone.
- **Update at each subnet epoch.** Today the epoch-switch header carries the next validator set and the contract stores it when that header passes the quorum check. The same event updates the PQ list: the epoch-switch header, accepted under the **current** epoch's quorum, installs the next epoch's list. The new list is valid from the next epoch boundary only (the rule of validators-qc-tc.md section 3.1). A header that installs a list never installs one for the same epoch.
- **Source of PQ keys.** A subnet header at the pin lists addresses. Where the PQ keys of the next epoch come from (a subnet registry whose root is in the header, the header itself, or a registration made on the parent chain) is open. Registration needs a proof of possession by the PQ key and the ECDSA key, as on the parent chain.
- **Revocation and rotation** follow validators-qc-tc.md section 3.1: at the next epoch boundary only, with the current key authorising the change.
- **First list.** The first PQ list of a subnet is trusted from the ECDSA-era checkpoint that installs it. This is the same first-registration limit as validators-qc-tc.md section 3.1 and it is not removed here.

## 5. Gas arithmetic

All figures are arithmetic from FIPS 204 Table 2 sizes (public key 1,952 B, signature 3,309 B for ML-DSA-65) and the hybrid vote of 3,374 B (65 B secp256k1 half plus 3,309 B). Byte gas is **16 gas per byte, all bytes non-zero**: an all-non-zero planning estimate and an upper bound on the calldata charge, as in [../pq-tx-type.md](../pq-tx-type.md) section 4. It counts payload bytes only, so the other costs below are missing from it, and zero bytes would make the calldata charge lower. Also **not** counted: the signer indices, any membership proofs, ABI offsets and lengths, the header bytes, storage reads and writes, the `keccak256` of the preimage, memory and the recorded hash. Nothing here is measured.

`G_verify` is the gas of one `PQ_VERIFY` call. It is a symbol: set by the cost lab or fork plan, not chosen. `G_ecrecover` is the price of the existing `ecrecover` precompile, not restated here.

**Quorum.** The repo's rule is a count of at least `ceil(masternodes * 0.667)` ([../qc-format.md](../qc-format.md) section 3). For a signer set of 4, 25, 73 and 108 that is 3, 17, 49 and 73.

### 5.1 By number of signatures submitted

Rows are the count of signatures in one checkpoint (4, 25, 73 and 108). 73 is the quorum minimum for a set of 108; 108 is a full set.

| Signatures | ML-DSA-65 sig bytes | Sig byte gas | Key bytes (committed keys) | Key byte gas | Sig + key byte gas | Hybrid votes bytes | Hybrid votes byte gas | Verify gas (PQ-only) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 4 | 13,236 | 211,776 | 7,808 | 124,928 | 336,704 | 13,496 | 215,936 | 4 * `G_verify` |
| 25 | 82,725 | 1,323,600 | 48,800 | 780,800 | 2,104,400 | 84,350 | 1,349,600 | 25 * `G_verify` |
| 73 | 241,557 | 3,864,912 | 142,496 | 2,279,936 | 6,144,848 | 246,302 | 3,940,832 | 73 * `G_verify` |
| 108 | 357,372 | 5,717,952 | 210,816 | 3,373,056 | 9,091,008 | 364,392 | 5,830,272 | 108 * `G_verify` |

Hybrid stage verify gas: `n * G_verify + n * G_ecrecover`. With stored keys the key columns are zero and the storage read cost is not computed. Hybrid votes plus committed keys at 4, 25, 73 and 108 signatures are 340,864, 2,130,400, 6,220,768 and 9,203,328 gas of byte gas.

### 5.2 At the quorum minimum for a set of N

| Set size N | Quorum count q | PQ-only sig byte gas (q * 3,309 * 16) | Key byte gas, committed (q * 1,952 * 16) | Hybrid votes byte gas (q * 3,374 * 16) | Verify gas |
| ---: | ---: | ---: | ---: | ---: | --- |
| 4 | 3 | 158,832 | 93,696 | 161,952 | 3 * `G_verify` |
| 25 | 17 | 900,048 | 530,944 | 917,728 | 17 * `G_verify` |
| 73 | 49 | 2,594,256 | 1,530,368 | 2,645,216 | 49 * `G_verify` |
| 108 | 73 | 3,864,912 | 2,279,936 | 3,940,832 | 73 * `G_verify` |

The 73-signature row is the figure for one checkpoint for a set of 108, the largest set this repo's documents assume. Total checkpoint gas is the actual calldata gas, plus `q * G_verify`, plus the costs listed above as not counted. The byte-gas columns bound only the calldata part from above. This note states no total, because `G_verify` is not chosen.

Comparison, arithmetic: today a 65-byte ECDSA signature per vote is 1,040 byte gas at 16 gas per byte, so 73 votes are 75,920 byte gas (4,745 B), before `G_ecrecover`.

## 6. Relayer key path

The relayer is an ordinary parent-chain account that sends transactions (section 1). It follows the parent-chain account rules, with no subnet-specific path:

- It registers a PQ key through type `0x50` mode 0 and is a registry account afterwards ([../pq-tx-type.md](../pq-tx-type.md) section 3, and section 5.2 of `docs/plans/pq-xdc-mainnet-migration.md`). Its address does not change.
- Hybrid stage first: its transactions need both halves after it registers. Mode 2 (PQ-only) and mode 3 (rotation) follow the parent chain's later rows.
- If a smart account is used, the frame account and EIP-7702 delegate path of the plan section 5.2 applies, with the same limit that EIP-7702 alone is not a PQ path.
- It holds no authority over a checkpoint at the pin: the QC check is the gate (section 1). A relayer that cannot send is an availability loss for checkpoints, not a verification change. This reading is of the code at the pin and is not tested.

Exposure under the plan's later phases (v2 sections 6 and 7):

- **Sunset (`S`)**: legacy transactions from exposed-key accounts are refused. A relayer that has not registered stops being able to post checkpoints at `S`. The relayer operator must register before `S`.
- **Freeze at `E`** (emergency, devnet-only rule flag today): the same refusal, at short notice. The playbook's escape is a `0x50` registration with a dormant commitment made before the cutoff ([dormant-backup.md](dormant-backup.md)). A relayer without one is stuck.
- The subnet validator keys are a separate set (section 4). The parent-chain freeze does not touch them, since they sign QCs and not parent-chain transactions. They are exposed to the same classical break and move with the subnet's own rows.

## 7. Order relative to the parent-chain fork rows

No height is named and no fork row is added or implied.

1. `PQ_VERIFY` must exist on the parent chain first. It is part of the parent-chain fork that adds the precompile ([../pq-tx-type.md](../pq-tx-type.md) section 5 and section 7). Before that, no checkpoint contract can call it.
2. The checkpoint contract upgrade comes after. It is a contract deployment or upgrade on the parent chain, not a parent-chain fork, **if** `PQ_VERIFY` already exists there. A proxy at the pin (`contracts/proxy/ProxyGateway.sol`) is listed in the inventory but its upgrade rules were not read for this note.
3. A subnet's own `H` (hybrid votes) can follow only when the checkpoint contract that accepts them is live. The subnet must not move to hybrid votes before then, or its checkpoints stop being accepted.
4. The relayer registers its key before the parent chain's `S` (section 6).

## 8. What this note does not establish

- That any checkpoint contract in this note exists, was built, or was tested. Nothing was run; no test, lab measurement or gas figure is new.
- `G_verify`, the `PQ_VERIFY` address, and total checkpoint gas. Storage, memory, hashing and ABI costs are not counted.
- That a subnet header can carry a PQ key list, or how the subnet's PQ keys are registered (section 4).
- That the contracts at the pin are correct or complete. Their code and the relayer are the XDC project's, read but not verified or audited by us.
- That the proxy or any deployed instance can be upgraded, or by whom.
- That anything here is secure (including against quantum attacks) or fast enough. No parameter set, activation date or fork row is chosen. Whether subnets are in the mainnet migration or after it is an owner decision, not chosen.
- Any deployment outside XinFinOrg/XDC-CSC.
