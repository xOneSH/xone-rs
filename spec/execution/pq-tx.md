# PQ transaction type `0x50`: envelope, modes, signing bytes and validity (DRAFT)

**DRAFT. Fork rows: none assigned; not active on any network.** The decoder of every build refuses the type byte as an unknown type (`crates/xone-executor/tests/tx.rs::the_reserved_pq_type_is_refused_as_unknown`). A default-off devnet slice (codec, signing bytes, modes 0 and 1, an account registry in plain storage) exists behind the `pq-devnet` feature of `xone-executor` and the rules flag `pq_tx`, which no chain spec row sets. This page makes no performance or security claim. Gas and size numbers are arithmetic.

## Design-doc source

- [`docs/pq/pq-tx-type.md`](../../docs/pq/pq-tx-type.md): the whole page, in particular sections 1 to 4.
- [`docs/pq/hybrid.md`](../../docs/pq/hybrid.md): hybrid signature encoding, separability decision (what each half signs), low-S rule.
- [`docs/pq/algorithm-ids.md`](../../docs/pq/algorithm-ids.md): ids `0x0002` to `0x0004`.
- [`docs/pq/proposals/accounts-wallets.md`](../../docs/pq/proposals/accounts-wallets.md): the account modes and vectors V-A11 to V-A17 that the design document cites.

## Source line at the geth-XDC pin

There is no geth-XDC source line for this page. geth-XDC has no PQ rule and no transaction type `0x50`. The reference at XinFinOrg/XDPoSChain `03a7b9fcc2f1` recovers vote signers with `ecrecover` (consensus/XDPoS/utils/utils.go:55-63 and consensus/XDPoS/engine_v2/engine.go:1000); transaction senders are recovered from secp256k1 signatures only. The other client must add the type, its signing bytes and its validity rules before any shared network. The rules for the vote and certificate side are in [pq-votes-qc-tc](../consensus/pq-votes-qc-tc.md); the validator role registry is in [pq-registry](../consensus/pq-registry.md).

## 1. Type byte

`PQ_TX_TYPE = 0x50`. **Provisional.** The activation fork sets the final number together with the other clients.

- It is not `0x00..=0x04` (legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702) and not `0x05` (the EIP-7702 authorization magic).
- It is below `0x7f`, as EIP-2718 requires.
- Every envelope of types `0x00` to `0x04` decodes byte for byte as before.

## 2. Envelope

```
0x50 || rlp([chain_id, nonce, max_priority_fee, max_fee, gas, to, value, data, access_list,
             mode, pq_alg, pq_public_key, auth])
```

| Field | Rule |
| --- | --- |
| `chain_id` ... `access_list` | As EIP-1559 (type 2): same meaning and checks. `to` is a 20-byte address or empty (create). |
| `mode` | `0` register, `1` hybrid, `2` pq-only, `3` rotate. Any other value is invalid. |
| `pq_alg` | `0x0002`, `0x0003` or `0x0004`. `0x0005` (ML-KEM-768) and `0x0006` (stateful) are never transaction ids. |
| `pq_public_key` | `mode 0`: the full public key, exact FIPS size of `pq_alg`. `mode 3`: the full new key at the exact size of the new `pq_alg`. Modes 1 and 2: the empty string; the key comes from the registry, never from the transaction. |
| `auth` | One RLP byte string holding the parts concatenated in the listed order, not an RLP list; a fixed ordered list of parts; the length of each part comes from a known id. No part carries a version, an id or a length on the wire. |

`auth` parts (secp256k1 part: 65 B `r||s||v`; PQ part: `pq_sizes(id).signature` B):

| Mode | Parts, in order | Source of each id |
| --- | --- | --- |
| 0 and 1 | secp256k1, then the PQ signature (a hybrid signature, [pq-votes-qc-tc](../consensus/pq-votes-qc-tc.md) section 4) | PQ id: the `pq_alg` field (mode 0) or the registry entry (mode 1) |
| 2 | the PQ signature | the registry entry |
| 3 | signature of the current registered key, then signature of the new key, then (a `hybrid` account only) the secp256k1 signature | current: the registry entry; new: the `pq_alg` field |

Example (arithmetic): a mode 3 rotation of a `hybrid` account from ML-DSA-65 to ML-DSA-87 carries 3,309 + 4,627 + 65 = 8,001 B.

### Mode status

The devnet slice is a set of helper functions (`pq_devnet::decode`, `validate`, `refuses_classical`) and tests. They are **not called by block execution**, the pool or the RPC. The execution effects in section 6 are the design; only the helper behaviour is implemented. `validate` returns the registry writes; nothing applies them to state.

| Mode | Design | Devnet slice helpers (`pq-devnet`, `pq_tx`) |
| --- | --- | --- |
| 0 register | defined | decoded; `validate` returns the registry writes |
| 1 hybrid | defined | decoded; `validate` checks the registered key and returns no writes |
| 2 pq-only | designed; refused in the first activation, which is hybrid only; the way a mode 2 transaction selects its registry entry is **open** | refused (`Mode(2)`) |
| 3 rotate | proposed, not implemented | refused (`Mode(3)`) |

## 3. Signing bytes

```
preimage = 0x50 || rlp([chain_id ... pq_public_key])          everything except auth
M'       = "xone-hybrid-v1" || u16be(0x0001) || u16be(pq_alg) || u8(len(tag)) || tag || preimage
```

- The PQ part signs `M'` as pure ML-DSA (or the scheme of `pq_alg`) with an **empty** FIPS 204 context.
- The secp256k1 part signs `keccak256(M')`, low-S, `v` in `{0,1}`. It does **not** sign `keccak256(preimage)`; that value (`signing_hash` in the devnet code) is not what either half signs. This follows the separability decision and decision A of [hybrid.md](../../docs/pq/hybrid.md); pq-tx-type.md section 2 states the same in its `auth` row and in its "Signing digest" paragraph.
- **Domain tag.** The design says the fork adds a new `Domain` variant for this transaction, "not present today". Its tag bytes are **undefined**. The devnet slice signs with the existing tag `xone/tx-typed` (`Domain::TxTyped`, the tag of EIP-2930, EIP-1559, EIP-4844 and EIP-7702 envelopes) as a placeholder; it MUST NOT be read as the assigned domain of the final type.
- Unlike a vote ([pq-votes-qc-tc](../consensus/pq-votes-qc-tc.md) section 3), the transaction preimage has no genesis hash; it carries `chain_id` as a field only.

## 4. Sender

- Mode 0, mode 1 and (when defined) mode 3 of a `hybrid` account: the address recovered from the secp256k1 part. The account keeps its address and balance.
- Mode 2, and mode 3 of a `pq-only` account: the registered address of the current key, by registry lookup. An account never changes address (option 1a, delegated decision of 7 Dec 2026, an owner may override). A derived address is not adopted.

## 5. Account registry (devnet slice, provisional)

The final location (a system contract or an account field) is set by the activation fork. The devnet slice keeps the account registry in plain storage of

```
0x0000000000000000000000000000000000005050
```

This is **not** the role-key registry of [pq-registry](../consensus/pq-registry.md) (`...5051`). No precompile row executes either address.

For `account` (as a 32-byte word) and `H(a, b) = keccak256(a || b)` with `b` as a 32-byte word:

| Slot | Content |
| --- | --- |
| `H(account, 0)` | `(pq_alg << 8) + mode`; the devnet slice writes mode `1` (hybrid). Zero means no entry. |
| `H(account, 1) + i` | word `i` of the public key, last word zero-padded on the right |
| `H(keccak256(public_key), 2)` | the address the key is registered to (the unique-key rule) |

## 6. Validity and effects

Decode (in this order in the devnet code): type byte is `0x50`; RLP decodes exactly, with no trailing bytes; `mode` is 0 or 1 in the slice; `pq_alg` is `0x0002`, `0x0003` or `0x0004`; `pq_public_key` length is the FIPS size for mode 0 and zero for mode 1; `auth` length is `65 + pq_sizes(pq_alg).signature`. Then the chain id equals the chain's, the secp256k1 part is low-S and recovers a sender.

Execution (mode 0, migration of an exposed-key account):

1. The account is `classical` (no registry entry) and the key is not registered to another address.
2. Both parts verify (AND rule). The PQ part proves possession of the new key; the secp256k1 part proves the current owner agrees.
3. The registry records `(address -> pq_alg, pq_public_key)` and the account becomes `hybrid`. From the next block, every transaction from it MUST be type `0x50` with mode 1. A transaction of type `0x00` to `0x04` from it is invalid at admission and at execution.

Mode 1: the account is `hybrid`, `pq_alg` equals the registered id, both parts verify against the registered key.

Mode 3 (proposed): signed by the current key (and secp256k1 for a `hybrid` account) and by the new key; the new id is in the enabled set; the new key is not registered to another address; the old key stops being valid from the next block.

## 7. MUST rules

1. A node MUST refuse type `0x50` as an unknown type unless a fork row enables it. Today none does.
2. `auth` MUST be parsed as the fixed parts of section 2; any other length is invalid.
3. Both parts of a `hybrid` signature MUST verify. A hybrid transaction is never accepted on its secp256k1 part alone.
4. The secp256k1 part MUST be low-S with `v` in `{0,1}` before recovery.
5. After an account is `hybrid`, a type `0x00` to `0x04` transaction from it MUST be invalid at admission and at execution.
6. After an account is `hybrid` or `pq-only`, an EIP-7702 authorization signed only with secp256k1 for that account MUST be invalid. In the first activation every authorization for a registered account is rejected.
7. A mode 0 registration (and, once defined, modes 2 and 3) MUST be invalid while the sender's code is an EIP-7702 delegation designator (`0xef0100`). No registry or code write happens.
8. A disabled (retired) algorithm id MUST be refused at admission and at execution. The check MUST read the current signing id from the registry, not only the replacement id in the envelope. A fork row carrying the enable set is **not defined**; no id is retired.
9. A PQ transaction MUST NOT use a stateful scheme (`0x0006`).
10. The verify precompile `PQ_VERIFY(pq_alg, public_key, message, context, signature)` is proposed; its address and gas are **undefined**.
11. The order of pool checks for a registered sender (type, size, nonce and balance before the PQ verify) is in [pq-votes-qc-tc](../consensus/pq-votes-qc-tc.md) section 7a.4.
12. A masternode is not refused for mode 0. A mode 1 transaction to `0x89` from a candidate of the `0x88` contract takes the sign route from `TIPSigning` (decision of 10 Dec 2026): both parts verify against the registered key, then it has the effect of a classical sign transaction (no EVM, no gas used, no fee, value not moved, the nonce up by one, one log `{address: 0x89}`) and a type `0x50` receipt. The reward count reads it as a classical sign transaction. The pool asks for a gas limit that covers the intrinsic gas with the PQ part, and prices it like a classical sign transaction. A mode 0 to `0x89`, or a `0x50` to `0x89` from an account that is not a `0x88` candidate, is invalid. The classical sign transaction of a registered candidate stays valid.

## 8. Failure cases and results

Names are those of `xone_primitives::pq_tx::PqTxError` and the executor's `TxError`.

| Case | Result |
| --- | --- |
| Type byte not `0x50` | `Type` |
| Type `0x50` where `pq_tx` is not set (every named network) | `TxError::Type(0x50)`: refused as an unknown type, nothing decoded |
| RLP error, trailing bytes, missing or extra element | `Rlp` |
| `mode` other than 0 or 1 (modes 2 and 3 in the slice) | `Mode(n)` |
| `pq_alg` not `0x0002`, `0x0003` or `0x0004` | `Algorithm(id)` |
| Public key length wrong for the mode | `KeyLength` |
| `auth` length not `65 + pq_sizes(pq_alg).signature` | `AuthLength` |
| `chain_id` differs from the chain | `TxError::ChainId` |
| secp256k1 part not low-S, bad `v`, or no recovery | `Signature` |
| Mode 0 from an account that already has an entry | `Transition("account is already registered")` |
| Mode 0 with a key registered to another address | `KeyTaken` |
| Mode 1 from an account with no entry | `Transition("account is not hybrid")` |
| Mode 1 with `pq_alg` not the registered one | `Transition("pq_alg is not the registered one")` |
| Either signature part does not verify | `Verify(CryptoError::Mismatch)` |
| Algorithm not active for the rule | `Verify(CryptoError::Reserved(id))` |
| Type `0x00` to `0x04` from a `hybrid` account, with `pq_tx` set | invalid (`refuses_classical`) |
| Type `0x50` to `0x89` (sign route) from an account that is not a `0x88` candidate, or to an XDCx receiver | invalid (`refuses_pq_route`) |
| Mode 0 to `0x89` on the sign route | invalid (`sign_in_block`: "only mode 1 takes the sign route") |
| Mode 2 or mode 3 | refused in the first activation; mode 3 not implemented |

## 9. Size and gas arithmetic

Arithmetic, not a measurement. Byte gas is an upper bound at 16 gas per byte (EIP-2028, all bytes non-zero). Pinned by `crates/xone-primitives/src/pq_tx.rs` test `auth_bytes_and_gas_per_scheme`. Verification gas is not chosen.

| Scheme | Auth bytes, registered key | Auth bytes, first use (mode 0) | Byte gas, registered | Byte gas, first use |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-65 | 3,374 | 5,329 | 53,984 | 85,264 |
| ML-DSA-87 | 4,692 | 7,287 | 75,072 | 116,592 |
| SLH-DSA-SHA2-128s | 7,921 | 7,954 | 126,736 | 127,264 |

The first-use column includes the RLP prefix of the key: 1 byte for a 32-byte key, 3 bytes for the ML-DSA keys.

## 10. Open points

1. Final type byte, registry location and the verification gas per scheme are left for the activation fork.
2. The domain tag of the transaction is undefined (section 3).
3. Mode 2 entry selection and mode 3 are not specified in enough detail to implement.
4. A `pq-only` account whose algorithm breaks has no safe path (design document section 3.2).

## Vector files

There is **no JSON vector export** for the transaction. Existing test files, with the cases they cover:

| File | Cases covered |
| --- | --- |
| `labs/pq/tests/pq_account.rs` | a lab PQ contract account in plain EVM (hand-assembled bytecode) under XDC mainnet rules, ECDSA through ECRECOVER and ML-DSA-65 through the lab precompile `0x0113`. It covers the rotation and recovery flows of that contract account (the header of the test names the flows). It does **not** encode, decode or sign a type `0x50` transaction. |
| `labs/pq/tests/hybrid_separability.rs` | halves of a hybrid signature in each verifier context; the secp256k1 half checked with `Secp256k1Verifier` in every domain, including the typed-tx domain. Not a `0x50` vector. |
| `labs/pq/tests/hybrid_1271.rs` | hybrid signatures for the EIP-191 and EIP-712 domains. Not a `0x50` vector. |
| `labs/pq/tests/digest_options.rs`, `labs/pq/testdata/acvp-fips204/` | scheme vectors for the message `M'`; not transaction bytes. |
| `labs/pq/tests/limits.rs` | arithmetic of bytes per block for hybrid ML-DSA-65 rows. |

Outside `labs/pq`: `crates/xone-primitives/src/pq_tx.rs` (type byte avoids every assigned value; `auth_bytes_and_gas_per_scheme`; `pubkey_rlp_prefix_follows_the_yellow_paper`), `crates/xone-executor/src/pq_devnet.rs` (devnet decode and validate), `crates/xone-executor/tests/tx.rs::the_reserved_pq_type_is_refused_as_unknown`, `crates/xone-primitives/tests/pq_hybrid.rs` (`a_mode_3_rotation_auth_parses_into_its_three_parts`, strict encoding), `crates/xone-evm/tests/pq_address_reservations.rs`, and `crates/xone-executor/tests/set_code_residual_key.rs` (EIP-7702 residual authority of the old key).

Not covered by any vector: a signed `0x50` transaction as a byte string with its expected hash and sender, mode 2, mode 3 as a transaction, the retirement boundary (V-A15, V-A15b), the delegation guard (V-A16, V-A17) on a real chain, a second client.
