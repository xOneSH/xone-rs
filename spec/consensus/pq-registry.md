# PQ role-key registry: address, storage layout and validity rule (DRAFT)

**DRAFT. Fork rows: none assigned; not active on any network.** The registry exists only as a devnet genesis predeploy. No named network has it, no precompile row executes its address, and the consensus read is behind a default-off feature (`pq-devnet`) and a chain spec flag (`pq_devnet`) that no named network sets. This page makes no performance or security claim.

## Design-doc source

- [`docs/pq/proposals/validators-qc-tc.md`](../../docs/pq/proposals/validators-qc-tc.md) section 3.1 (role keys, registry, storage layout, change authority), section 3.3 (the hybrid rule), section 7 (decisions of 7 Dec 2026 for the lab and devnet phase) and vectors V-B1, V-B8 to V-B13.
- [`docs/pq/algorithm-ids.md`](../../docs/pq/algorithm-ids.md): which ids exist and the unknown-id rule.
- [`docs/pq/hybrid.md`](../../docs/pq/hybrid.md): sizes of the public keys.

## Source line at the geth-XDC pin

There is no geth-XDC source line for this page. geth-XDC has no PQ rule and no PQ registry. The reference at XinFinOrg/XDPoSChain `03a7b9fcc2f1` recovers vote signers with `ecrecover` (consensus/XDPoS/utils/utils.go:55-63 and consensus/XDPoS/engine_v2/engine.go:1000), so a validator is identified by its secp256k1 address alone. The existing masternode registry is the contract at `0x88` ([v2-masternodes-and-leader](v2-masternodes-and-leader.md)); this registry does not extend it (decision of 7 Dec 2026, an owner may override).

## 1. Address

```
0x0000000000000000000000000000000000005051
```

- **Devnet genesis predeploy only.** The code and storage are placed by a devnet genesis. The address is provisional.
- No precompile row executes it on any network (`crates/xone-evm/tests/pq_address_reservations.rs`).
- It is not the address `0x0000000000000000000000000000000000005050`, which is the separate account registry of the PQ transaction type ([pq-tx](../execution/pq-tx.md)). A test pins that they differ.
- A client MUST NOT read or write this address as a registry on a chain whose spec does not enable the PQ devnet.

## 2. Roles

One key per `(validator, role)`. A leak of one role key then does not give another role.

| Role | Value | Signs |
| ---: | --- | --- |
| 0 | seal | V1 and V2 proposer seal (design; only `SealV2` has a PQ domain today) |
| 1 | vote | V2 vote |
| 2 | timeout | V2 timeout |
| 3 | sign-tx | masternode sign transactions to `0x89` |

A role value above 3 is **undefined**: no key is registered or read for it.

## 3. Record layout and slot derivation

Each `(validator, role)` has two records, `k` = 0 and `k` = 1, so a rotation can write the next key while the current one stays valid up to the epoch boundary.

```
validator_word = 12 zero bytes || validator_address         (32 bytes)
role_word      = u256(role)
k_word         = u256(k)
base(k)        = keccak256( keccak256(validator_word || role_word) || k_word )
```

| Slot | Content |
| --- | --- |
| `base` | `(alg_id << 128) + (valid_from_epoch << 64) + valid_to_epoch`, as one 256-bit word (the fields do not overlap, so `+` is a bitwise OR). A zero word means no record. |
| `base + 1 + i` | word `i` of the public key; the last word is zero-padded on the right. `base + 1 + i` is a 256-bit wrapping add. |

- `alg_id`: 16 bits. `valid_from_epoch`, `valid_to_epoch`: 64 bits each. `valid_to_epoch` is exclusive; `0` is open-ended.
- The public key has the exact FIPS size of `alg_id` (`pq_sizes`). For ML-DSA-65 that is 1,952 bytes: 61 words, so a record is 62 slots (arithmetic).
- Reading a record: read the head word; if it is zero there is no record; else read `ceil(public_key_size / 32)` words and truncate to the size.

## 4. Validity rule

A record is valid in epoch `e` when `valid_from_epoch <= e` and (`valid_to_epoch == 0` or `e < valid_to_epoch`).

State of `(validator, role)` in epoch `e`, from the two records:

| Condition | State | Effect on a vote, timeout or seal of that role |
| --- | --- | --- |
| at least one record is valid | `Active(record)`. If both are valid, the one with the later `valid_from_epoch` wins; on equal `valid_from_epoch` record `k = 1` wins (the devnet reader takes the last of the tied records in slot order). | the signer MUST sign hybrid (3,374 B for ML-DSA-65); the PQ part is checked against this key |
| none valid, and a record has `valid_to_epoch != 0 && valid_to_epoch <= e` | `Revoked` | no signature of this role counts |
| no record, or only records with `valid_from_epoch > e` | `Unregistered` | the validator signs classical as today ([pq-votes-qc-tc](pq-votes-qc-tc.md)) |

**Revoked is not "no key".** `Unregistered` means the validator has never had an effective PQ key for the role; it still counts with a classical signature. `Revoked` means a key ended; no signature of that role counts, classical or hybrid, until a later registration makes a record valid again. The design rule says a revoked role stays revoked: it never returns to first registration (validators-qc-tc.md section 3.1). The reader above returns `Active` again if a new valid record is written; whether the registry contract accepts such a write is part of the undefined ABI (section 7).

A new key becomes valid at an epoch boundary only, so every node sees the same set for a round.

## 5. Fail closed on an unknown `alg_id`

If the head word is non-zero and `alg_id` is not a reserved signature id with a known size, the reader MUST return the record as present with an **empty public key** (it reads no key words). The record exists, so the validator is not `Unregistered`; the empty key makes every PQ verification of that signer fail. The result is that the signer's votes do not count, never that it falls back to classical.

## 6. Consensus read

The key map of an epoch MUST be built from the **post-state of the gap block** that fixes the epoch's masternode list, at the epoch number, for the role of the message: `Active` gives the key, `Revoked` gives an empty key, `Unregistered` gives no entry. A restart with a stale datadir MUST NOT bring back an older key (V-B9). Without `pq_devnet` the function returns nothing and reads no storage (test `the_registry_is_never_read_on_a_named_network`).

The epoch number is the **block-number index** `switch_block / epoch` of the epoch-switch block (`xone_primitives::pq_registry::epoch_index`), whose gap block is `switch_block - switch_block % epoch - gap`. It is not the XDPoS v2 round epoch: v2 switches epochs by round, the EVM sees only `block.number`, and two v2 switch blocks in the same `epoch`-block window read the same gap snapshot, so they MUST get the same key set. A change sent in block `n` is stamped with `(n + gap - 1) / epoch + 1`, the first index whose gap block is at or after `n` (test `change_target_matches_the_switch_block_index`).

Implementation: `xone_primitives::pq_registry::{record_slot, writes, read, epoch_index}` and `xone_consensus::v2::hybrid::registry_keys`. Read-only RPC: `eth_getPqRoleKey(validator, role, epoch, block?)` (xone-rpc feature `pq-devnet`, forwarded by xone-node `pq-devnet`, not enabled by `bin/xone`; refused unless the chain spec sets `pq_devnet`).

## 7. Registration, rotation and revocation

**Devnet contract (slice 2).** `crates/xone-primitives/contracts/PqRoleRegistry.sol` (register, rotate, revoke; proofs through STATICCALL 0x0113) is compiled with solc 0.8.28 (`--optimize --optimize-runs 200 --evm-version paris --bin-runtime --metadata-hash none`). The runtime is `crates/xone-primitives/contracts/PqRoleRegistry.bin-runtime`, embedded as `xone_primitives::pq_registry::PQ_ROLE_REGISTRY_RUNTIME_HEX`; the sha256 of the source and of the runtime are pinned by the test `runtime_and_source_are_pinned`. The generator (`xone network init --upgrades private-latest --pq`, `crates/xone-node/src/netgen.rs`) installs it at the address above, with the XDPoS epoch and gap in slots 0 and 1 and every signer's keys prefilled. The sender's ECDSA key is the validator; a first registration needs the new-key proof, a rotation also the current key's signature, a revocation the current key's signature; one change per validator, role and target epoch; a revoked role stays revoked. Tests: V-B10 to V-B13 in `crates/xone-evm/tests/pq_devnet_registry.rs` (feature `pq-devnet`). Its `revoke` is the key-specific revocation of one role key: the current key signs, the key stops counting at the target epoch, and the candidate and its other roles are unchanged (options A1 and E1 of validators-qc-tc.md section 3.1.1). `xone pq revoke` sends it (pq-devnet build); calldata `xone_primitives::pq_registry::revoke_calldata`. Tests R-1, R-3, R-5 to R-8 and R-10 in the same file. Revocation of a lost key by the owner (A2, A3) and a round effect (E2) are not in it (owner decision). The owner-authority rules below (`0x88` candidate owner, challenge window, overwrite until `H`) are **not** in the devnet contract; they stay design rules:

- First registration of a masternode role key is authorised by the `0x88` candidate owner (`getCandidateOwner`, [`docs/pq/inventory.md`](../../docs/pq/inventory.md) T19), together with a proof of possession by the new PQ key. The candidate (ECDSA) key alone is refused. The verifier of the proof (the design names a verify precompile at `0x0113`, a lab address) has no assigned address on any named network; it is **undefined** here. A design rule for the lab and devnet phase that the owner may override.
- After a first registration of a role, every change (rotation, revocation, algorithm change) needs a signature by the current registered key of that role. While the validator is `hybrid`, the ECDSA key also signs. A rotation also needs a proof of possession by the new key; a revocation does not.
- The signed change binds the validator, the role, the hash of the current key, the new key (if any), the chain id and the target epoch. For the devnet contract the layout is `u8(len(tag)) || tag || u64be(chain_id) || abi.encode(registry, validator, role, op, target_epoch, keccak256(current_key) or 0, keccak256(new_key) or 0)` with tags `xone/pq-role-pop` (new-key proof) and `xone/pq-role-change` (current-key signature), op 0 register, 1 rotate, 2 revoke; the registry address stands in for the genesis hash. Beyond the devnet contract the layout is **undefined**.
- At most one pending change per validator, role and epoch.
- A revocation takes effect at the first epoch boundary whose gap snapshot includes it: the next one, or the one after when it is sent after the gap block. On the devnet a stolen role key is revoked by itself with `revoke`; the candidate stays. A lost key cannot sign: its exit is still the existing `0x88` `resign`, which removes the whole validator, until the owner picks an owner-signed path.
- Owner overwrite: the owner may overwrite a first-registration record until `H`, as [`docs/pq/apothem-activation.md`](../../docs/pq/apothem-activation.md) defines `H`. After `H`, the current-PQ-key change-authority rule above applies and an owner overwrite is refused.
- Overwrite scope (design): before `H` an owner overwrite is an explicit exception to the current-key rule. It replaces a first-registration record whether that record is pending or already counting, it replaces a pending entry of the same epoch instead of counting as a second change, and it restarts the challenge window. An overwrite affects only epochs whose gap snapshot ([section 6](#6-consensus-read)) includes the write; a snapshot taken earlier keeps the earlier record.
- Challenge window: a first-registration record stays pending for a challenge window of at least one epoch, and counts only from the first epoch boundary after the window ends. The exact length is **undefined** here beyond "at least one epoch".
- Self-owned candidate: when the owner address equals the candidate address, owner authority adds nothing over the candidate key. The plan is a dormant commitment (a first registration of the PQ key) stored as early as `R` allows. The residual risk is stated, not solved: an attacker who holds that one key before the dormant commitment is stored can make the first registration.
- The design follows the shape of EIP-8483 (PQ material registration, Draft, created 2 Nov 2026), where the owner of the funds registers and later requests overwrite earlier ones before the migration fork. That is their text, <https://eips.ethereum.org/EIPS/eip-8483>, read 7 Dec 2026, not verified by us.

### 7.1 Chain id, mode byte and recent block hash in registration and readiness (X10, DRAFT)

**Proposed default, pending owner (Anil); not frozen. Not active; no fork row; no code change while the PQ code hold stands.** The devnet contract above is unchanged. This subsection is the proposal for the layout beyond it, which stays marked proposed.

- **Registration and rotation (proof of possession and change signature).** The signed bytes bind the chain id (the devnet layout above already does) and add the mode byte of [pq-votes-qc-tc](pq-votes-qc-tc.md) section 7b.1, with the same symbolic values and no assigned number. Proposed order: `u8(len(tag)) || tag || u64be(chain_id) || u8(mode) || ...` followed by the fields of the bullet above. A registration signed for one chain id, or under another mode, MUST NOT verify on any other.
- **Readiness.** A readiness transaction is the signal counted by the activation trigger of the final proposal (rule B8). Its signed bytes bind the chain id, the mode byte, and a recent block hash: the hash of a block of the chain, no older than the window of rule B8 in the final proposal section 1.2 (proposed there as the last 450 blocks, pending owner; not repeated as a rule here). The block that anchors the age check (the block that includes the transaction, or the gap block of the tally) is **undefined** here and MUST be one block that both clients use; it is open for the owner. A readiness message with a hash that is not a block of the current chain, or one older than the window, does not count.
- The role of the recent block hash is to stop a readiness signal that was valid earlier, or on another network, from being replayed as a new one. It does not stop a signer from sending a fresh one.
- For every value above the layout is **proposed**; no source freezes it, and no code implements it.

Replay vectors, inputs and verdicts only (no bytes computed, no test exists). `A` and `B` are two different networks among 50, 51, the N2 test network (symbolic chain id) and 5052:

| Id | Input | Expected verdict | Governing rule |
| --- | --- | --- | --- |
| X10-R1 | readiness signed on network `A`, offered on network `B` | does not count | chain id bound |
| X10-R2 | readiness with a block hash older than the window (stale) | does not count | recent block hash bound |
| X10-R3 | readiness with a block hash that is not on the chain (other fork or other network) | does not count | recent block hash bound |
| X10-R4 | readiness with the wrong mode byte | does not count | mode byte bound |
| X10-R5 | registration signed for network `A`, offered on `B` | refused | chain id bound |
| X10-R6 | registration under the wrong mode byte | refused | mode byte bound |
| X10-R7 | readiness with a fresh block hash, correct chain id and mode, from a valid sender | counts | all three bound |

## 8. MUST rules

1. A client MUST read the registry only where the chain spec enables the PQ devnet.
2. A client MUST derive slots exactly as in section 3, with two records per `(validator, role)`.
3. A client MUST apply the validity rule of section 4, including the later-`valid_from_epoch` rule and the record-1 tie-break on equal starts.
4. A client MUST treat an unknown `alg_id` as in section 5 and MUST NOT fall back to classical.
5. A client MUST read from the post-state of the gap block of the epoch (section 6).
6. A client MUST NOT accept a registry write interface other than the devnet contract of section 7, and only on a chain whose spec enables the PQ devnet.
7. When a write interface other than the devnet contract of section 7 exists (any non-devnet fork row), a first registration of a role key MUST be authorised by the `0x88` candidate owner with a proof of possession by the new key, and MUST be refused when signed by the candidate key alone. An owner overwrite MUST be refused from `H`. A pending first record MUST NOT count before the first epoch boundary after its challenge window. The devnet contract is exempt from this rule: there the candidate key registers with the new-key proof (section 7).

## 9. Failure cases and results

| Case | Result |
| --- | --- |
| Chain spec has no `pq_devnet` | no read; the PQ path returns `PqDevnetOff` ([pq-votes-qc-tc](pq-votes-qc-tc.md)) |
| Head word is zero | no record |
| Both records absent | `Unregistered`: classical signature counts |
| Record ended (`valid_to_epoch != 0 && <= e`), none valid | `Revoked`: nothing of that role counts |
| Record starts in a later epoch | `Unregistered` until `valid_from_epoch` |
| Two valid records (rotation overlap) | later `valid_from_epoch` wins; on equal starts record 1 wins |
| Unknown `alg_id` in a non-zero head word | present with an empty key: every PQ check of that signer fails |
| Role above 3 | undefined: no slot is read |
| First registration signed by the candidate (ECDSA) key alone, or without the new-key proof | refused |
| Owner overwrites a first-registration record before `H` | accepted; the window restarts (design) |
| Owner overwrites a record at or after `H` | refused; the current-PQ-key change rule applies |
| First-registration record inside its challenge window | pending: does not count |
| Rotation without the current key's signature (V-B10) | refused (`BadProof`) |
| Rotation with the current key's signature and a new-key proof (V-B11) | accepted; the new key counts from the target epoch, not before |
| Register or rotate on a revoked role (V-B12) | refused (`AlreadyRegistered`, `NoCurrentKey`) |
| Second change of a validator and role for one target epoch (V-B13) | refused (`OneChangePerEpoch`) |
| Revocation signed by another key, or for another target epoch, op or chain id (R-5) | refused (`BadProof`) |
| Revocation sent by another ECDSA sender (R-6) | refused (`NoCurrentKey`): a sender changes only its own records |
| Revocation with the current key's signature, no new-key proof (R-1, R-3, R-7) | accepted; the key counts before the target epoch and never from it; the other roles and validators are unchanged |
| Revocation sent after the gap block (R-10) | takes effect one epoch later |
| Revocation of a revoked role | refused (`NoCurrentKey`); the role stays revoked |
| Registry change by any means other than a devnet genesis or the devnet contract | not defined |

## Vector files

There is **no JSON vector file** for the registry. The vectors are Rust tests and a lab model; no file under `labs/pq/testdata` holds registry slots.

| File | Cases covered |
| --- | --- |
| `crates/xone-primitives/src/pq_registry.rs` (unit tests; outside `labs/pq`) | `layout_round_trips_and_slots_are_distinct` (62 slots for ML-DSA-65; other role, record, validator read nothing; the two registry addresses differ); `windows_rotation_and_revocation` (not before `valid_from_epoch`, revoked from `valid_to_epoch`, hand-over at the boundary). |
| `crates/xone-consensus/src/v2/hybrid.rs` (unit tests; outside `labs/pq`) | V-B1 registration counts from the next epoch boundary; V-B8 rotation at the epoch switch gives every node the same set; V-B9 a restart never restores the older key; S13 a QC with a revoked vote key's vote is refused from its epoch; the registry is never read on a named network. |
| `crates/xone-evm/tests/pq_address_reservations.rs` | no PQ candidate address executes on any named network at genesis, at each fork height and in the far future. |
| `crates/xone-evm/tests/pq_devnet_registry.rs` (feature `pq-devnet`) | the pinned runtime at 0x…5051 with 0x0113: registration with a proof counts from the next boundary, a bad proof, bad role or a row without 0x0113 is refused; V-B10, V-B11, V-B12, V-B13; key-specific revocation R-1, R-3, R-5 to R-8, R-10. |
| `labs/pq/src/qc.rs` | takes the key set as input (a `HybridKey` per masternode); it does not model the registry. |

Design vectors, **not in the devnet contract** (no test, no file):

| Vector | Expect |
| --- | --- |
| V-B14 owner registers a first key with a new-key proof | pending for the challenge window, then effective from the first epoch boundary after it |
| V-B15 candidate key alone registers a first key | refused |
| V-B16 owner overwrites a first record before `H` (pending, counting, or in the same epoch as the first write) | accepted; replaces the record, window restarts |
| V-B17 owner overwrites a record after `H` | refused |

Not covered: V-B14 to V-B17 (owner authority, challenge window, overwrite until `H`) are not in the devnet contract; revocation of a lost key by the owner (A2, A3) and a round effect (E2) wait for the owner; the S13 run and the two-client restart run wait for a devnet host.
