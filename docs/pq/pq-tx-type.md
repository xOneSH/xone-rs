# PQ transaction type and exposed-key migration

Not active on any network, including QNet (chain 5051, devnet): the QNet genesis sets `pqBlock` 1801 and `pqConsensusBlock` 2700 but no `pqTxBlock`, so the PQ transaction type is not enabled there. Nothing in this document is active on XDC, Apothem or Ethereum. A devnet-only, default-off slice (codec, digest, modes 0 and 1, registry in plain storage of a reserved address) exists behind `xone-executor`'s `pq-devnet` feature and the rules flag `pq_tx`, which only a devnet `pqTxBlock` genesis row sets (no built-in network or shipped genesis has one); see [decisions/3851.md](../plans/decisions/3851.md). The transaction decoder refuses the reserved type byte exactly as it refuses any unassigned type (`crates/xone-executor/tests/tx.rs::the_reserved_pq_type_is_refused_as_unknown`), and every envelope that exists today (types `0x00` to `0x04`) decodes byte for byte as before. Activation is the fork of the PQ fork activation plan ([apothem-activation.md](apothem-activation.md)).

This follows the direction in [proposals/accounts-wallets.md](proposals/accounts-wallets.md): a key registry with per-account modes `classical → hybrid → pq-only`, one way only in mode, with the registered key and algorithm rotatable by mode 3 (section 3.1), and AND (never OR) in `hybrid`.

## 1. Type byte

`xone_primitives::pq_tx::PQ_TX_TYPE = 0x50`, provisional.

- It is not `0x00..=0x04` (legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702), and not `0x05`, which is the EIP-7702 authorization signing magic.
- It is below `0x7f`, as EIP-2718 requires.
- The final number is set by the activation fork together with the other clients. A test pins that the byte avoids every assigned value.

## 2. Envelope

`0x50 || rlp([chain_id, nonce, max_priority_fee, max_fee, gas, to, value, data, access_list, mode, pq_alg, pq_public_key, auth])`

| Field | Rule |
| --- | --- |
| `chain_id` … `access_list` | As EIP-1559 (type 2), same meaning and the same checks. |
| `mode` | `0` = register (migration, section 3), `1` = hybrid, `2` = pq-only, `3` = rotate (section 3.1). Any other value is invalid. |
| `pq_alg` | A reserved signature id from [algorithm-ids.md](algorithm-ids.md): `0x0002` ML-DSA-65, `0x0003` ML-DSA-87, `0x0004` SLH-DSA-SHA2-128s, `0x0008` ML-DSA-44, `0x0009` Falcon-512, `0x000a` Falcon-1024 or `0x000b` to `0x0015` (the other eleven SLH-DSA sets) (the account rows of `xone_primitives::pq_scheme::SCHEMES`, see [scheme-registry.md](scheme-registry.md)). ML-KEM-768 (`0x0005`) is never a transaction id. |
| `pq_public_key` | The full public key at its exact FIPS size when `mode = 0`. When `mode = 3`, the full new key at the exact FIPS size of `pq_alg` (the new algorithm). The empty string for modes 1 and 2: the key comes from the registry, never from the transaction. |
| `auth` | One rule: each mode is a fixed, ordered list of parts, and the length of each part comes from a known id. No part carries a version, an id or a length on the wire. The parts, in order, and the source of each id are listed under the table. The PQ signatures are over `M'`, the labelled full preimage followed by the 20-byte sender (`hybrid_message`, empty `ctx`; see the separability rule in [hybrid.md](hybrid.md#interface)), and the secp256k1 signature is over `keccak256(M_c)`, `M'` without the sender, not the transaction digest (decision A in [hybrid.md](hybrid.md#digest-category-decision-record)). Section 2 gives the bytes. |

`auth` parts, in order (the secp256k1 part is 65 B, `r‖s‖v`; a PQ part is `pq_sizes(id).signature` B):

| Mode | Parts | Source of each id |
| --- | --- | --- |
| 0 and 1 | secp256k1, then the PQ signature (a `HybridSignature`, [hybrid.md](hybrid.md)) | PQ id: the `pq_alg` field (mode 0) or the registry entry (mode 1) |
| 2 | the PQ signature | the registry entry |
| 3 | the signature of the current registered key, then the signature of the new key, then (a `hybrid` account only) the secp256k1 signature | current key: the registry entry; new key: the `pq_alg` field |

For example, a mode 3 rotation of a `hybrid` account from ML-DSA-65 to ML-DSA-87 carries 3,309 + 4,627 + 65 = 8,001 B (arithmetic), parsed into those three parts.

**Signing digest:** `keccak256(0x50 || rlp([chain_id … pq_public_key]))`, so everything except `auth`. The signed bytes are built from the preimage `0x50 || rlp([chain_id … pq_public_key])`:

- `M_c = hybrid_message(TxTyped, 0x0001, pq_alg, preimage)` = `"xone-hybrid-v1" || 0x0001 (u16 BE) || pq_alg (u16 BE) || 0x0d || "xone/tx-typed" || preimage`. The secp256k1 part signs `keccak256(M_c)`, not the signing digest, low-S, `v ∈ {0,1}`, as type 2. The sender is the address it recovers, so `M_c` cannot contain it.
- `M' = M_c || sender`, the 20-byte sender appended, which is `hybrid_message(TxTyped, 0x0001, pq_alg, preimage || sender)`. Every PQ signature signs `M'` with an empty FIPS 204 context: the one PQ part of modes 0 and 1, and both PQ parts (current key and new key) of mode 3. For these modes the sender is the address recovered from the secp256k1 part. Mode 2 has no secp256k1 part; how it names its sender is left with the mode (address rule below), and it is refused in the first activation.
- Why the sender is bound: without it, the PQ signature in a pending mode 0 can be copied under another account's secp256k1 signature at the same nonce. That copy registers the key to the other account, and the one-key-one-address rule then refuses the owner's own registration. With the sender in `M'`, the copy verifies against nobody. The sender goes after the preimage, so `M'` starts with the same bytes as `M_c`.
- Domain tag: `Domain::TxTyped` (`"xone/tx-typed"`), which exists today. The preimage starts with `0x50`, so neither message is the message of another typed transaction. The tag goes into the signed bytes, never into the context. A tag of its own for the activation fork would be a new `Domain` variant, and so a change to every remote signer. This document does not add one. The devnet code (`PqTx::hybrid_preimage`, `PqTx::pq_message`) follows these bytes.

**Sender:**
- `mode 0`, `1`, and `3` of a `hybrid` account: the address recovered from the secp256k1 part. The account keeps its address and balance.
- `mode 2`, and `mode 3` of a `pq-only` account: the registered address of the current key. A `pq-only` account never has its ECDSA path again.

**Address rule (delegated decision of 7 Dec 2026; the owner may override it).** Option 1a, registry mapping: an account never changes address. The mode 2 sender is the address under which the verified key is registered, so "the registered address of the current key" above is a registry lookup, not a derivation from the key. How a mode 2 transaction selects its registry entry (the envelope carries no sender address, and the registry maps addresses to keys) is left open for the deferred mode, for example a signed registry selector; mode 2 is refused in the first activation. Not adopted: a derived address `keccak256(alg_id || pk)[12:]` (it adds an account class and a domain-tagged derivation for a mode that the first activation refuses), and a key-independent address in the style of NEAR universal accounts or CREATE2 (relevant only to accounts that never had an ECDSA key). Both stay recorded as rejected alternatives.

### 2.1 Transaction identity

Proposed, not implemented, and not active anywhere. This subsection says what names a type `0x50` transaction. It is a rule for the activation fork.

- **Payload id** = `keccak256(sender || signing_digest)`, where `signing_digest` = `keccak256(0x50 || rlp([chain_id … pq_public_key]))` (section 2) and `sender` is the 20-byte verified sender address (for the registry modes, the address under which the key is registered). Where a case has no sender address, `sender` is replaced by `keccak256(registered pq_public_key)`. The digest covers every field except `auth`, and the sender is the same for every valid `auth` of one account, so the id holds no signature byte. Two envelopes with the same verified sender that differ only in `auth` have the same payload id. Two accounts that sign the same fields have different payload ids, because the unsigned fields do not carry the sender and the digest alone would be shared (hostile review, V12-02).
- **Full hash** = `keccak256` of the whole envelope, `auth` included. This is the EIP-2718 transaction hash. Two envelopes that differ only in `auth` have different full hashes.
- **RPC and receipt field (proposed, not implemented, for the activation fork).** Transaction objects and receipts return the payload id in a new field, `payloadId`. Transaction objects keep `hash` and receipts keep `transactionHash`; both stay the full hash. No node returns `payloadId` today.
- **ECDSA half.** Low-S and `v ∈ {0,1}` stay mandatory for the secp256k1 part (section 2 and [hybrid.md](hybrid.md#malleability)). This removes the high-S twin only.
- **No strong unforgeability is assumed.** The protocol does not assume strong unforgeability of ML-DSA or SLH-DSA, and no analysis of the hybrid as a whole exists. Hedged signing gives many valid signatures for one message, and a relay that re-signs gives a new full hash for the same payload. So the full hash is not a stable name for a transfer, and the payload id is.
- **Mempool and execution.** Nonce rules decide which envelope for a payload is included. Only one transaction with a given sender and nonce can be included, so a re-signed envelope for an included payload is refused as a stale nonce. This subsection adds no new pool or execution rule.

| Object | Identity today | Identity after the activation fork (proposed) | Consumer |
| --- | --- | --- | --- |
| Types `0x00` to `0x04` | The transaction hash. | Unchanged. | Every existing consumer. |
| Type `0x50`, signing | Not defined. | The signing digest (the payload id adds the sender). | Signer, hardware wallet. |
| Type `0x50`, inclusion | Not defined. | The full hash, as `hash`. | Block body, transaction trie. |
| Type `0x50`, tracking | Not defined. | The payload id (sender-bound), as `payloadId`. | Wallet, indexer, exchange. |

**Exchanges and custodians.** Credit a deposit once for each payload id, not for each full hash. If two full hashes for one payload id and one sender appear, treat them as one transfer. The payload id binds the sender, so two accounts that send the same unsigned fields have two ids. Key a deposit table on `(chain_id, payload id)`, which already includes the verified sender, and keep the full hash only as a lookup. Before crediting, check that the transfer recipient is the assigned deposit address. This is the usual malleability failure: a backend that keys on the hash can credit twice or lose track of the transfer. The public deposit-address guidance for the PQ transition is not yet in the published docs, so this paragraph has no link to it.

## 3. Migration of an exposed-key account (`mode 0`)

Every account that has sent a transaction has an exposed secp256k1 public key ([threat-model.md](threat-model.md) section 5). Moving it to a PQ key is one transaction from the account, signed while ECDSA is still trustworthy:

1. The account sends `mode = 0` with `pq_alg`, the full `pq_public_key`, and a hybrid `auth`. The PQ part proves possession of the new key, and the secp256k1 part proves the current owner agrees.
2. Validity: both parts verify, the account is `classical`, and the key is not already registered to another address.
3. Effect at execution: the registry records `(address → pq_alg, pq_public_key)` and the account becomes `hybrid`. From the next block, every transaction from it must be type `0x50` with `mode = 1` (both signatures). The registration block itself keeps the classical path: a type `0x00`–`0x04` transaction from the account later in the same block stays valid (decision of 10 Dec 2026 by the owner, keeping the behaviour pinned by `registry_reads_see_earlier_transactions_of_the_block`; the alternative, refusing it from the next transaction, was not taken). A type `0x00`–`0x04` transaction from it is invalid at admission and at execution: the pool refuses it, and drops the ones it holds once the registration is in the chain. One exception in the first activation: a block-signing transaction to `0x89` from a candidate of the `0x88` validator contract stays classical, because the signer has no PQ path. From any other registered account such a transaction is invalid: it costs no gas and bumps the nonce, so a forged secp256k1 key could otherwise burn the account's nonces for free.
4. A later `mode = 2` transaction is valid only from a `hybrid` account. It moves the account to `pq-only`, and there is no way back to `classical` or `hybrid`. Mode 2 is designed but refused in the first activation, which is hybrid only (decision of 7 Dec 2026, [accounts-wallets.md](proposals/accounts-wallets.md)); no id is approved for it. The key and algorithm can change by `mode = 3` (section 3.1).

### 3.1 Rotation of a registered key or algorithm (`mode 3`)

Proposed, not implemented, and not active anywhere. It adds one transition that keeps the account mode: `hybrid` stays `hybrid` and `pq-only` stays `pq-only`. The address does not change. Algorand allows repeated rekeying of an account and retirement of a scheme in its registry (https://dev.algorand.co/concepts/accounts/rekeying/, https://dev.algorand.co/concepts/accounts/post-quantum/; Algorand statements are theirs, not verified by us).

1. Who signs: a `hybrid` account signs with the current registered key AND the secp256k1 key; a `pq-only` account signs with the current registered key alone. The new key also signs, as proof of possession.
2. What the digest binds: everything except `auth` (section 2): the new key and its algorithm (`pq_alg`, `pq_public_key`), the nonce and the chain id. The old key is not a field of the envelope, so it is not in the digest. It is bound only by the current-key signature, checked against the key the registry holds for the sender, and by the nonce.
3. Validity: the account is `hybrid` or `pq-only`; all signatures verify; the new algorithm id is in the enabled set (section 3.2); and the new key is not registered to another address (the unique-key rule of section 3 step 2 holds).
4. Effect at execution: the registry replaces `(address → pq_alg, pq_public_key)`. The old key stops being valid from the next block. A transaction signed by the old key after that is invalid at admission and at execution.
5. A stale nonce is refused as for any transaction.

Vectors for this transition and its retirement boundary are in V-A11 to V-A15b of [proposals/accounts-wallets.md](proposals/accounts-wallets.md).

### 3.2 Retirement of an algorithm id

- A fork row carries a per-id enable set. An id is in the set or not; a disabled id is refused at admission and at execution.
- Process (adopted as a delegated decision of 2026-12-07; the owner may override it). Retiring an id follows the same process as activating one ([algorithm-ids.md](algorithm-ids.md)): the maintainer prepares it under [standards.md](standards.md) section 11.2, nothing applies without the owner's written yes, and the public-network fork is approved by the body that approves activation. No client may retire an id on its own, and there is no separate faster retirement authority. Rejected: a separate retirement authority (security council or emergency key), and a client-local disable. Naming the approving body stays with the owner ([proposals/governance-activation.md](proposals/governance-activation.md) section 6 item 1).
- Freeze rule (same decision). At the retirement height, accounts still registered under the retired id are frozen: balances are kept, and no transaction signed with that id is valid, including a mode 3 rotation authorised by it. Owners rotate with mode 3 before the height, while the id is still in the enabled set; the time between announcing the fork and the height is the rotation window, and no acceptance rule is added after the fork. Unfreezing needs a later governed fork with a recovery path ([dormant-backup.md](proposals/dormant-backup.md), [emergency-recovery.md](proposals/emergency-recovery.md); the recovery key design is separate and open). Not adopted: a forced-rotation window after the fork (it would accept, after the network has declared the id unsafe, a signature that may be forged), and a recovery key as the escape (it adds a mechanism that is designed elsewhere).
- Status of the enable set. This section specifies it. The per-id field in the fork row and the decoder check, with the boundary test (V-A15), land with the implementation of this transaction type, which is blocked on a devnet fork row. The check must read the current signing id from the registry, not only the replacement id in the envelope, at both admission and execution; otherwise a rotation authorised by a retired id would pass (V-A15b). Nothing in this section changes behaviour today: the decoder still refuses `0x50` as an unknown type.
- A `pq-only` account whose algorithm is broken has **no safe path**: it has no ECDSA fallback, and a rotation signed by the broken key can be forged. This document does not hide that. A `hybrid` account can still rotate while its secp256k1 key is trustworthy and its PQ id has not been retired (a mode 3 rotation also needs the current PQ signature, so it ends at the retirement height); once both are forgeable it has none either.
- Native PQ multisig is out of scope. Threshold control stays in contracts.
- A costed, unadopted alternative to that bullet is in [proposals/custody-multikey.md](proposals/custody-multikey.md) (proposed, owner decision, not implemented). The bullet stands until the owner decides.
- Guardians and time-locked recovery stay an open question ([proposals/accounts-wallets.md](proposals/accounts-wallets.md) section 5).

An owner who wants a backup without moving the account can write a dormant commitment instead ([proposals/dormant-backup.md](proposals/dormant-backup.md)); it changes no signing rule. A `classical` account that does nothing keeps working as today. Forcing a move is a policy decision (P0 to P3 in the accounts proposal) that this document does not take.

## 4. Size and gas arithmetic

Arithmetic, not a measurement. It is pinned by `crates/xone-primitives/src/pq_tx.rs` tests (`auth_bytes_and_gas_per_scheme`), with sizes from FIPS 204 and FIPS 205 Table 2 and Falcon round 3. "Auth bytes" replace today's `y r s` (about 67 B). The gas is an upper bound at 16 gas per byte (EIP-2028, all bytes non-zero). The verification gas is separate: it needs the CPU numbers of the cost lab ([lab-results-2026-11-11.md](lab-results-2026-11-11.md)) and is not chosen here.

| Scheme | Auth bytes, registered key | Auth bytes, first use (`mode 0`) | Byte gas, registered | Byte gas, first use |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-65 | 3,374 | 5,329 | 53,984 | 85,264 |
| ML-DSA-87 | 4,692 | 7,287 | 75,072 | 116,592 |
| SLH-DSA-SHA2-128s | 7,921 | 7,954 | 126,736 | 127,264 |
| ML-DSA-44 | 2,485 | 3,800 | 39,760 | 60,800 |
| Falcon-512 | 731 | 1,631 | 11,696 | 26,096 |
| Falcon-1024 | 1,345 | 3,141 | 21,520 | 50,256 |
| SLH-DSA-SHA2-128f | 17,153 | 17,186 | 274,448 | 274,976 |
| SLH-DSA-SHA2-192s | 16,289 | 16,338 | 260,624 | 261,408 |
| SLH-DSA-SHA2-192f | 35,729 | 35,778 | 571,664 | 572,448 |
| SLH-DSA-SHA2-256s | 29,857 | 29,923 | 477,712 | 478,768 |
| SLH-DSA-SHA2-256f | 49,921 | 49,987 | 798,736 | 799,792 |
| SLH-DSA-SHAKE-128s | 7,921 | 7,954 | 126,736 | 127,264 |
| SLH-DSA-SHAKE-128f | 17,153 | 17,186 | 274,448 | 274,976 |
| SLH-DSA-SHAKE-192s | 16,289 | 16,338 | 260,624 | 261,408 |
| SLH-DSA-SHAKE-192f | 35,729 | 35,778 | 571,664 | 572,448 |
| SLH-DSA-SHAKE-256s | 29,857 | 29,923 | 477,712 | 478,768 |
| SLH-DSA-SHAKE-256f | 49,921 | 49,987 | 798,736 | 799,792 |

The first-use column uses a length-dependent RLP prefix (`pubkey_rlp_prefix` in `pq_tx.rs`): 1 byte for a 32-byte or 48-byte key, 2 bytes for a 64-byte key, 3 bytes for the ML-DSA and Falcon keys. The previous 7,967 / 127,472 figures for SLH-DSA counted a 3-byte prefix and were 2 bytes / 32 gas too high.

**Verify gas and pool size of the qualified SLH-DSA sets** (devnet). Five sets have ACVP vectors, a type `0x50` test on revm and evm2, and a pool size test. The verify gas is `base + 6 * ceil(len(M') / 32)` from `pq_scheme::SCHEMES`:

| Id | Set | Verify base gas | Source |
| --- | --- | ---: | --- |
| `0x0004` | SLH-DSA-SHA2-128s | 60,000 | the `0x0115` precompile figure (QNet); about 105,000 measured on a host without SHA-NI |
| `0x0010` | SLH-DSA-SHAKE-128s | 159,000 | measured |
| `0x0012` | SLH-DSA-SHAKE-192s | 227,000 | measured |
| `0x0014` | SLH-DSA-SHAKE-256s | 331,000 | measured |
| `0x0015` | SLH-DSA-SHAKE-256f | 649,000 | measured |

"Measured" is the rule of [precompile-lab.md](precompile-lab.md) section 9. The pool limit `TX_MAX_SIZE` (128 KiB) holds a first-use transaction of the largest set, SLH-DSA-SHAKE-256f (49,987 auth and key bytes), with room for about 79 KiB of calldata. The limit does not change (`crates/xone-builder/tests/pq_tx_pool.rs`).

`leanXMSS-Keccak256-2L16` (`0x0006`) is **not a candidate account scheme**. A second signature at the same leaf, including replace-by-fee, breaks the key, so `auth_bytes(0x0006, _)` is `None`. For the record only, a hybrid signature is 2,469 B (byte gas 39,504); first use would be 2,502 B (40,032) if it were ever carried as a transaction, which it is not. See [hybrid.md](hybrid.md) for the QC and round sizes.

**Registry storage price.** The registry is priced as a contract storage word on the same block, from the network's own `SSTORE` and `SLOAD` schedule (`registry_price` in `crates/xone-executor/src/pq_devnet.rs`, read from revm's gas table for the block's rules), and split into the two EIP-8037 dimensions like any other state write:

| Registry word | Before Amsterdam (Berlin to Osaka) | From Amsterdam (EIP-8037, EIP-8038) |
| --- | ---: | ---: |
| Written from zero (set) | 22,100 regular | 12,100 regular + 97,920 state |
| Written, already non-zero (reset) | 5,000 regular | 12,100 regular |
| Read and not written (mode 1) | 2,100 regular | 2,100 regular |

- Before Amsterdam a set is the 20,000 `SSTORE` set plus the 2,100 cold access, so an ML-DSA-65 registration (63 new words: the entry, 61 key words and the owner word) pays 1,392,300, as before.
- From Amsterdam a set is the EIP-8038 10,000 storage write plus the 2,100 cold access (12,100 regular) and the EIP-8037 state gas of a new slot, 64 bytes at 1,530 per byte (97,920). A registration pays 63 x 12,100 = 762,300 regular and 63 x 97,920 = 6,168,960 state gas: 6,931,260 for the registry, about 5x the flat 1,392,300 it paid before this change. That is the price a contract `SSTORE` 0 to 1 pays on QNet (chain 5051, Amsterdam from block 1,750): 12,100 + 97,920 = 110,020 per word, the 125,026 of the control transaction less its 15,006 of base and opcodes.
- How it is charged. The regular part is intrinsic regular gas of the transaction (`XdcChain::pq_gas`) and is added to the EIP-7623 floor, as the signature bytes and the verify are. The state part is intrinsic state gas (`XdcChain::pq_state_gas`, revm's `initial_state_gas`): it is drawn from the state reservoir first and from regular gas when the reservoir is empty, counts in the receipt's gas used, and counts in the block's state dimension (the block's gas used is the larger of its regular and state dimensions). It is not added to the calldata floor, which binds regular gas only; adding it would count the state gas twice in the block's regular dimension.
- The transaction's gas limit must cover both parts. On an ML-DSA-65 registration with a funded recipient this is 884,906 regular and 6,168,960 state, 7,053,866 in the receipt; one gas less makes the block invalid, as a gas limit below the intrinsic gas does for any transaction.
- Not charged: the one-time creation of the `0x5050` account (nonce 1 at the first registration). The final registry is a system contract or an account field set by the activation fork (section 7), which leaves no such write.
- Pinned as literals by `registry_price_follows_the_network_storage_schedule` and `pq_gas_splits_registry_writes_into_regular_and_state_gas` (`pq_devnet.rs`), by `from_amsterdam_*` and `a_pq_block_is_the_same_on_revm_and_evm2` in `crates/xone-executor/tests/pq_tx_exec.rs` (revm and the evm2 backend give the same block), and by `crates/xone-executor/tests/pq_node_vectors.rs`, where the second implementation's registration, signed with a 2,000,000 gas limit at the flat price, is now refused under QNet rules for that reason.

This lifts the pricing blocker on an Amsterdam `pqTxBlock` row: the registry no longer undercharges state on such a network. The verify gas stays the devnet precompile price until the cost lab (above).

Today a type 2 transfer is 21,000 gas and about 110 B. A hybrid ML-DSA-65 transfer is about 3,420 B, so 31x the bytes. At 2,000 transactions per block, the auth bytes are about 6.8 MB per block, against the 8,388,608-byte EIP-7934 limit on Ethereum networks. See [bandwidth-model.md](bandwidth-model.md) for the block and bandwidth model.

## 5. Scheme choice, precompiles, EIP-7702, sponsors and typed data

**Default scheme: ML-DSA-65.** It is the IR 8547 Table 3 category-3 default, has the smallest auth bytes of the three (section 4), and verifies faster than ECDSA recovery in the lab. ML-DSA-87 needs a written reason (category 5). ECCG ACM v3.0 section 5.2 Note 57 recommends "the highest possible standardised parameter size, either ML-DSA-87 or ML-DSA-65" (not verified by us; read 2026-12-06), so ML-DSA-65 is inside that recommendation; the Dutch PQC Migration Handbook (Table 4.2) lists ML-DSA-87 as "Recommended" and ML-DSA-65 as "Acceptable". The comparison for every role, including SLH-DSA, is the rationale table in [standards.md](standards.md) section 3. SLH-DSA-SHA2-128s is allowed only for cold accounts that accept its 7.9 kB and slow signing, also with a written reason. Stateful schemes, including `leanXMSS-Keccak256-2L16`, are not account schemes. The registry stores `pq_alg`, so a later set needs no new type.

**Precompiles.**
- `0x01` (`ecrecover`) and in-contract `ecrecover` stay as they are, for history and for `classical` accounts.
- The fork adds one verifier precompile, `PQ_VERIFY(pq_alg, public_key, message, context, signature) → bool` (proposed). `message` is the full signing preimage, as in `verify_hybrid` (decision A); for the PQ part of a hybrid signature that is `M' = hybrid_message(..)` with an empty `context`, which the EIP-8355 lab precompile also verifies. It takes the full public key only; there is no address alternative, and the first activation derives no PQ address (decision of 7 Dec 2026). A contract reads the full key of a registered account from the registry view. Its address and gas are set by the PQ fork activation plan from the cost lab. It is not present before the fork.
- A contract that authorises by `ecrecover` alone keeps a classical path for a `hybrid` account. Wallets and dapps must check the registry mode (a view on the registry) and require `PQ_VERIFY` for registered accounts. The activation release notes name this.

**EIP-7702.** After an account is `hybrid` or `pq-only`, an EIP-7702 authorization tuple signed only with secp256k1 for that account is **invalid**. Otherwise a classical signature could delegate the account's code and bypass the PQ rule. A PQ authorization form (the same tuple with a hybrid `auth`) is deferred to a later fork and is not part of the first activation: in the first activation every authorization for a registered account is rejected, so registered accounts cannot be delegated.

**Decisions of 7 Dec 2026 (delegated; the owner may override them).**
- **Authority binding (2a).** When the PQ authorization form is defined, it carries the authority address explicitly, and its signed message binds the authority address, the delegate target, the chain id and the nonce. It follows the repo convention: the domain tag inside `M'` (`Domain::Eip7702Auth` exists today) and an empty FIPS 204 context. Safety does not rest on the one-key-one-address registry rule alone. The form itself stays deferred.
- **Transition while delegated (3c).** A mode 0 registration (and, once they exist, mode 2 and mode 3) is invalid at admission and at execution while the sender's code is a `0xef0100` delegation designator. No registry or code write happens. The owner first clears the delegation with a classical authorization while the account is still `classical`, under rules that enable EIP-7702. Because a registered account cannot acquire a delegation (a secp256k1-only authorization is invalid and the PQ form is deferred), rotation and hybrid to pq-only meet no live delegation in the first activation. Refusing is one precondition with no implicit code deletion, and a later fork can relax a refusal but cannot restore deleted code. Delegation surviving the transition (3a) would carry delegated code, possibly with its own `ecrecover` path, across an authority change; clearing it implicitly (3b) deletes code users may rely on. Vectors: V-A16 and V-A17 in [accounts-wallets.md](proposals/accounts-wallets.md) section 9. Under XDC rules type `0x04` is refused, so the vectors use synthetic state and the guard never fires today.

**Fee payers and sponsors.** Today there is no protocol-level fee payer on XDC or in the Ethereum types `0x00`–`0x04`. Sponsor patterns are contracts (ERC-4337, relayers, 7702 delegates). They must verify the user's authority by registry mode as for `ecrecover` above. A protocol fee payer field is out of scope.

**Typed data (`eth_sign`, `personal_sign`, EIP-712).** These stay classical by default. For a registered account, a signer returns a hybrid signature over the same EIP-712 digest with the domain tag of typed data, and `eth_sign` for such an account must refuse a classical-only signature unless the caller asks for a legacy one explicitly. A dapp that verifies off chain must use the registry mode, as on chain. The [key usage rule](key-tooling.md#key-usage) records the shared registry key and the ECCG deviation.

### 5.1 Three account paths: native type, frames, EIP-7702 smart account

Three ways can move an account to a PQ signature. This table says which one applies under XDC rules and which under Ethereum rules, as of this commit, and what each leaves open. None of them is active for a PQ scheme on XDC mainnet, Apothem or any Ethereum network.

| Path | XDC rules | Ethereum rules | What it leaves open |
| --- | --- | --- | --- |
| Native type `0x50` (this document) | The designed path. Proposed, not implemented: the decoder refuses `0x50` as an unknown type. Needs a governed fork. | Does not apply: `0x50` is not an Ethereum type, and no EIP is proposed for it. | Final type byte and registry location; verify gas and the `PQ_VERIFY` address (section 7); mode 2 refused in the first activation; no safe path for a `pq-only` account whose algorithm breaks (section 3.2). |
| EIP-8141 frame account (type `0x06`) | Does not apply: the pool refuses type `0x06` unless Ethereum rules and the Bogota fork are on, and no XDC fork row exists. | Implemented to the Bogota devnet shape; a lab leanSPHINCS account runs in state tests ([frame-account.md](frame-account.md)). | The pinned verifier does not fit the public pool's 100,000 `VERIFY` gas cap; no second client ran the frames; the lab account has no rotation or recovery; no ML-DSA frame account and no gas comparison with the other paths yet. |
| EIP-7702 delegation to a smart account that verifies a PQ signature (type `0x04`) | Does not apply: the pool refuses type `0x04` under XDC rules, and an XDC genesis with a Prague row is refused. | Type `0x04` is active from Prague. Delegation to a plain contract runs today. No PQ verifier delegate exists in this repository: the ML-DSA verify precompile is devnet only and not merged. | **The old secp256k1 key keeps full authority** after the delegation (below). A reference account (ERC-1271 and ERC-4337 validation over the devnet precompile), its state tests, gas and pool tests wait on the devnet precompile. How the path meets a `0x50` registration is the EIP-7702 rule of section 5, not tested yet. |

**Residual authority under EIP-7702, current behaviour.** `crates/xone-executor/tests/set_code_residual_key.rs` pins what this client does today under Ethereum rules (mainnet spec at Prague). After an EOA delegates to a plain contract through a type-4 transaction, its original secp256k1 key still:

- sends type 0 and type 2 transactions (EIP-3607 exempts the `0xef0100` delegation designator; a sender with any other code is refused, which the test checks as a control);
- signs a new authorization that moves the delegation to another contract;
- signs an authorization to the zero address that clears the delegation.

So a 7702 smart account that verifies a PQ signature does not by itself take authority away from the old key: whoever can forge that key can still move funds and re-delegate. This records behaviour; it is not a decision. EIP-7851 (Draft) proposes "an ECDSA-disabled delegation prefix 0xef0101", written by a self-only instruction `SETSELFDELEGATE` (https://eips.ethereum.org/EIPS/eip-7851, read 2026-12-07; their text, not verified by us). This client does not implement it, and whether to adopt it or another way to retire the key is for the owner.

## 6. What does not change

- Decoding, signing hashes, sender recovery and gas of types `0x00`–`0x04`.
- The precompile `0x01` (`ecrecover`), byte for byte.
- The pool, which refuses type `0x50` as an unknown type.

## 7. Left for the activation fork

- The final type byte and the registry location: a system contract or an account field.
- The verification gas per scheme, from the cost lab on the assigned hardware, and the `PQ_VERIFY` address.
- Wallet and signer readiness (Gate Q-6), vectors in two clients (Q-4), and a multi-client devnet (Q-5).
