# PQ transaction type and exposed-key migration

Groundwork only. Nothing in this document is active on XDC, Apothem or Ethereum. The transaction decoder refuses the reserved type byte exactly as it refuses any unassigned type (`crates/xone-executor/tests/tx.rs::the_reserved_pq_type_is_refused_as_unknown`), and every envelope that exists today (types `0x00` to `0x04`) decodes byte for byte as before. Activation is the fork of the PQ fork activation plan ([apothem-activation.md](apothem-activation.md)).

This follows the direction in [proposals/accounts-wallets.md](proposals/accounts-wallets.md): a key registry with per-account modes `classical → hybrid → pq-only`, one way only, and AND (never OR) in `hybrid`.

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
| `mode` | `0` = register (migration, section 3), `1` = hybrid, `2` = pq-only. Any other value is invalid. |
| `pq_alg` | A reserved signature id from [algorithm-ids.md](algorithm-ids.md): `0x0002` ML-DSA-65, `0x0003` ML-DSA-87 or `0x0004` SLH-DSA-SHA2-128s. ML-KEM-768 (`0x0005`) is never a transaction id. |
| `pq_public_key` | The full public key at its exact FIPS size when `mode = 0`. The empty string otherwise: the key comes from the registry, never from the transaction. |
| `auth` | `mode 0` and `1`: a `HybridSignature` ([hybrid.md](hybrid.md)), secp256k1 AND PQ over the same digest. `mode 2`: the PQ signature alone, at its exact FIPS size. |

**Signing digest:** `keccak256(0x50 || rlp([chain_id … pq_public_key]))`, so everything except `auth`. The PQ part binds a new domain tag (a `Domain` variant added by the fork, not present today) as its FIPS 204 context. The secp256k1 part signs the same digest, low-S, `v ∈ {0,1}`, as type 2.

**Sender:**
- `mode 0` and `1`: the address recovered from the secp256k1 part. The account keeps its address and balance.
- `mode 2`: the registered address of the key. A `pq-only` account never has its ECDSA path again.

## 3. Migration of an exposed-key account (`mode 0`)

Every account that has sent a transaction has an exposed secp256k1 public key ([threat-model.md](threat-model.md) section 5). Moving it to a PQ key is one transaction from the account, signed while ECDSA is still trustworthy:

1. The account sends `mode = 0` with `pq_alg`, the full `pq_public_key`, and a hybrid `auth`. The PQ part proves possession of the new key, and the secp256k1 part proves the current owner agrees.
2. Validity: both parts verify, the account is `classical`, and the key is not already registered to another address.
3. Effect at execution: the registry records `(address → pq_alg, pq_public_key)` and the account becomes `hybrid`. From the next block, every transaction from it must be type `0x50` with `mode = 1` (both signatures). A type `0x00`–`0x04` transaction from it is invalid at admission and at execution.
4. A later `mode = 2` transaction is valid only from a `hybrid` account. It moves the account to `pq-only`, and there is no way back.

A `classical` account that does nothing keeps working as today. Forcing a move is a policy decision (P0 to P3 in the accounts proposal) that this document does not take.

## 4. Size and gas arithmetic

Arithmetic, not a measurement. It is pinned by `crates/xone-primitives/src/pq_tx.rs` tests (`auth_bytes_and_gas_per_scheme`), with sizes from FIPS 204 and FIPS 205 Table 2. "Auth bytes" replace today's `y r s` (about 67 B). The gas is an upper bound at 16 gas per byte (EIP-2028, all bytes non-zero). The verification gas is separate: it needs the CPU numbers of the cost lab ([lab-results-2026-11-11.md](lab-results-2026-11-11.md)) and is not chosen here.

| Scheme | Auth bytes, registered key | Auth bytes, first use (`mode 0`) | Byte gas, registered | Byte gas, first use |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-65 | 3,385 | 5,340 | 54,160 | 85,440 |
| ML-DSA-87 | 4,703 | 7,298 | 75,248 | 116,768 |
| SLH-DSA-SHA2-128s | 7,932 | 7,967 | 126,912 | 127,472 |

Today a type 2 transfer is 21,000 gas and about 110 B. A hybrid ML-DSA-65 transfer is about 3,430 B, so 31x the bytes. At 2,000 transactions per block, the auth bytes are about 6.8 MB per block, against the 8,388,608-byte EIP-7934 limit on Ethereum networks. See [bandwidth-model.md](bandwidth-model.md) for the block and bandwidth model.

## 5. Scheme choice, precompiles, EIP-7702, sponsors and typed data

**Default scheme: ML-DSA-65.** It is the IR 8547 Table 3 category-3 default, has the smallest auth bytes of the three (section 4), and verifies faster than ECDSA recovery in the lab. ML-DSA-87 needs a written reason (category 5). SLH-DSA-SHA2-128s is allowed only for cold accounts that accept its 7.9 kB and slow signing, also with a written reason. The registry stores `pq_alg`, so a later set needs no new type.

**Precompiles.**
- `0x01` (`ecrecover`) and in-contract `ecrecover` stay as they are, for history and for `classical` accounts.
- The fork adds one verifier precompile, `PQ_VERIFY(pq_alg, public_key_or_address, digest, context, signature) → bool`. Its address and gas are set by the PQ fork activation plan from the cost lab. It is not present before the fork.
- A contract that authorises by `ecrecover` alone keeps a classical path for a `hybrid` account. Wallets and dapps must check the registry mode (a view on the registry) and require `PQ_VERIFY` for registered accounts. The activation release notes name this.

**EIP-7702.** After an account is `hybrid` or `pq-only`, an EIP-7702 authorization tuple signed only with secp256k1 for that account is **invalid**. Otherwise a classical signature could delegate the account's code and bypass the PQ rule. A PQ authorization form (the same tuple with a hybrid `auth`) is part of the fork, and until then registered accounts cannot be delegated.

**Fee payers and sponsors.** Today there is no protocol-level fee payer on XDC or in the Ethereum types `0x00`–`0x04`. Sponsor patterns are contracts (ERC-4337, relayers, 7702 delegates). They must verify the user's authority by registry mode as for `ecrecover` above. A protocol fee payer field is out of scope.

**Typed data (`eth_sign`, `personal_sign`, EIP-712).** These stay classical by default. For a registered account, a signer returns a hybrid signature over the same EIP-712 digest with the domain tag of typed data, and `eth_sign` for such an account must refuse a classical-only signature unless the caller asks for a legacy one explicitly. A dapp that verifies off chain must use the registry mode, as on chain.

## 6. What does not change

- Decoding, signing hashes, sender recovery and gas of types `0x00`–`0x04`.
- The precompile `0x01` (`ecrecover`), byte for byte.
- The pool, which refuses type `0x50` as an unknown type.

## 7. Left for the activation fork

- The final type byte and the registry location: a system contract or an account field.
- The verification gas per scheme, from the cost lab on the assigned hardware, and the `PQ_VERIFY` address.
- Wallet and signer readiness (Gate Q-6), vectors in two clients (Q-4), and a multi-client devnet (Q-5).
