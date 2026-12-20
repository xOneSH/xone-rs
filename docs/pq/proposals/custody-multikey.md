# Custody multi-key mode for type `0x50` (k-of-n)

**Status: proposed, owner decision, not implemented, not active anywhere.** No code, algorithm id, mode value, envelope field or fork row exists for anything in this document. The type `0x50` decoder still refuses the type as unknown ([pq-tx-type.md](../pq-tx-type.md)). The existing stance in section 3.2 of that document, "Native PQ multisig is out of scope. Threshold control stays in contracts", is unchanged by this proposal; this document is the costed alternative the owner can weigh against it. It makes no security, performance or quantum-resistance claim. Every number is arithmetic, with the counted bytes stated.

The proposal does **not** depend on threshold ML-DSA. Each signer produces an ordinary FIPS 204 signature with its own key; nothing here needs a signing protocol between the signers. Research on threshold ML-DSA is tracked separately and is not an input ([../../plans/pq/threshold-mldsa-research.md](../../plans/pq/threshold-mldsa-research.md)).

## 1. Problem

A custodian holds funds under a policy such as 2-of-3 or 3-of-5, with the keys in separate HSMs. The account model of [pq-tx-type.md](../pq-tx-type.md) registers one key per account. Today a custodian would have to put the threshold logic in a contract (section 4, option B) or accept one key as a single point of control.

## 2. Mode A: native k-of-n PQ (proposed)

A registered key set replaces the single registered key. Mode values and field encodings below are placeholders; none is assigned.

**Registered state, per account:** an ordered list of `n` entries `(pq_alg_i, pq_public_key_i)`, and a threshold `k` with `1 <= k <= n`. Each entry has its own algorithm id from [algorithm-ids.md](../algorithm-ids.md), so a set may mix ML-DSA-65 and ML-DSA-87. The unique-key rule of pq-tx-type.md section 3 step 2 applies to every key in the list, and the keys within one list must be pairwise distinct, checked at registration and at rotation (otherwise one key held in two positions could meet the threshold alone). A hard upper bound on `n` is open (the selector below is a bitmap of `n` bits).

**Signer-subset selector:** a field of the envelope, before `auth`, holding a bitmap over the list: bit `i` set means key `i` signs. Because it sits before `auth`, it is inside the signing digest (`keccak256(0x50 || rlp([... fields except auth]))`, pq-tx-type.md section 2), so a relayer cannot swap the signer set after signing. Validity: the number of set bits is exactly `k` (not "at least", which would only add bytes), and no bit is set at or beyond `n`.

**Auth parts, fixed and ordered, per the section 2 rule of pq-tx-type.md:** one signature per selected key, in ascending key index. The length of each part is `pq_sizes(pq_alg_i).signature` for the selected key `i`, taken from the registry entry; no part carries an id, a version or a length on the wire. The bitmap plus the registry therefore determine the layout exactly, and a wrong total length is invalid.

**What each key signs:** `M'` built as in hybrid.md with a new `Domain` variant (not present today) and that key's own `pq_alg_i`, empty FIPS 204 context. Whether `M'` also commits to the registered list (for example a hash of the list and `k`) is open.

**Sender:** the address under which the set is registered (the option 1a registry mapping of pq-tx-type.md section 2). How the transaction selects its registry entry is open, as for mode 2 there. This is a reason the owner may choose to defer Mode A together with mode 2.

**Registration (first use):** a registration transaction carries the full key list with each algorithm id, `k`, the selector, and `k` signatures; the sender is authorised as in `mode 0` (a hybrid `auth` with the account's secp256k1 key while ECDSA is still trustworthy, then the account becomes `hybrid`-with-a-set). Proof of possession is open: the arithmetic below assumes only `k` signatures at registration; if all `n` keys must prove possession, the signature bytes grow to `n` signatures. Mode names, and whether this is one mode or two, are not chosen.

**Rotation:** replaces the whole registered set and `k` in one transaction, authorised by `k` signatures of the current set (and the secp256k1 signature for a `hybrid` account), as `mode 3` in pq-tx-type.md section 3.1. Whether a single entry can be replaced, whether the new set must prove possession, and how the retirement rule of section 3.2 treats a set with one retired id (frozen, or only that key unusable) are open.

## 3. Mode B: transition mode (secp256k1 AND k-of-n ML-DSA)

For a custodian whose current key is an MPC/TSS key: on chain it is one secp256k1 key and one signature, so the chain needs no knowledge of the MPC. The account carries both: one secp256k1 signature AND `k` signatures from HSM-held ML-DSA keys of the registered set. AND semantics, never OR, as in hybrid.md: a transaction missing either part is invalid.

- Parts, in order: the 65-byte secp256k1 signature, then the `k` PQ signatures in ascending key index. Sender: the address recovered from the secp256k1 part, as `mode 1`. The selector and the registered set are as in section 2.
- Open: the preimage the secp256k1 part signs. In hybrid it signs `keccak256(M')` of one PQ id; here the selected keys may have different ids, so the single message that binds the whole selected set is not chosen.
- Not covered: how the MPC/TSS scheme itself is built, audited or operated. It is outside the chain.

## 4. Arithmetic cost table

**Arithmetic, not a measurement.** Sources: FIPS 204 Table 2 (ML-DSA-65 signature 3,309 B, public key 1,952 B; ML-DSA-87 signature 4,627 B, public key 2,592 B) and the method of [pq-tx-type.md](../pq-tx-type.md) section 4: byte gas = bytes x 16, the EIP-2028 upper bound with every byte non-zero.

**Counted bytes:** the auth bytes (`k` PQ signatures; plus 65 B for the secp256k1 signature in Mode B, and in Mode A at first use, where registration is authorised by it), and, for first use, the `n` public keys at their exact FIPS size plus one 3-byte RLP prefix over the concatenated key string (a string of 256 to 65,535 B has a 3-byte prefix; every case here is in that range). This is the same counting as section 4 of pq-tx-type.md, whose single-key figures are 3,374 B (registered, hybrid ML-DSA-65) and 5,329 B (first use). **Not counted:** the other envelope fields, the RLP prefix of `auth`, the selector bitmap, `k`, `n` and the per-key algorithm ids (their encodings are not chosen), and any verification gas.

**Verification gas is open.** It needs the CPU numbers of the cost lab on assigned hardware and a `PQ_VERIFY` design, per section 7 of pq-tx-type.md. Nothing below prices verification, and verification would be repeated for each signature.

| Mode | Keys | Signature bytes (counted) | Byte gas | Custody fit |
| --- | --- | ---: | ---: | --- |
| A native, ML-DSA-65, registered | 2-of-3 | 6,618 | 105,888 | one HSM key per signer; no MPC needed on chain |
| A native, ML-DSA-65, first use | 2-of-3 | 12,542 | 200,672 | as above; registers 3 keys |
| A native, ML-DSA-65, registered | 3-of-5 | 9,927 | 158,832 | as above |
| A native, ML-DSA-65, first use | 3-of-5 | 19,755 | 316,080 | as above; registers 5 keys |
| B transition, ML-DSA-65, registered | 2-of-3 | 6,683 | 106,928 | keeps the existing MPC/TSS key, adds HSM keys |
| B transition, ML-DSA-65, first use | 2-of-3 | 12,542 | 200,672 | as above |
| B transition, ML-DSA-65, registered | 3-of-5 | 9,992 | 159,872 | as above |
| B transition, ML-DSA-65, first use | 3-of-5 | 19,755 | 316,080 | as above |
| A native, ML-DSA-87, registered | 2-of-3 | 9,254 | 148,064 | one HSM key per signer; no MPC needed on chain |
| A native, ML-DSA-87, first use | 2-of-3 | 17,098 | 273,568 | as above; registers 3 keys |
| A native, ML-DSA-87, registered | 3-of-5 | 13,881 | 222,096 | as above |
| A native, ML-DSA-87, first use | 3-of-5 | 26,909 | 430,544 | as above; registers 5 keys |
| B transition, ML-DSA-87, registered | 2-of-3 | 9,319 | 149,104 | keeps the existing MPC/TSS key, adds HSM keys |
| B transition, ML-DSA-87, first use | 2-of-3 | 17,098 | 273,568 | as above |
| B transition, ML-DSA-87, registered | 3-of-5 | 13,946 | 223,136 | as above |
| B transition, ML-DSA-87, first use | 3-of-5 | 26,909 | 430,544 | as above |

Worked line: ML-DSA-65 native 3-of-5 first use is 3 x 3,309 = 9,927 B of signatures, plus 65 B secp256k1, plus 5 x 1,952 + 3 = 9,763 B of keys, = 19,755 B; x 16 = 316,080 gas. For scale, the single-key hybrid ML-DSA-65 figure in pq-tx-type.md section 4 is 3,374 B registered and 5,329 B first use. Whether the HSM models a custodian uses support the algorithm at all is a separate question ([../../plans/pq/hsm-survey.md](../../plans/pq/hsm-survey.md), a dated survey of the vendors' own pages).

## 5. Options (the choice is the owner's, none is chosen)

| Option | What it is | State | Cost and dependency |
| --- | --- | --- | --- |
| A. Native mode (sections 2 and 3) | k-of-n in the type `0x50` envelope and registry | proposed only; contradicts the current out-of-scope bullet if adopted | needs a governed fork, a registry change, verify gas, two-client vectors; bytes in section 4 |
| B. Current stance | threshold control in a contract; the account is one key, or a contract wallet | the stance of pq-tx-type.md section 3.2 | needs a way for a contract to verify PQ signatures (a precompile, not present); no envelope change |
| C. Frame-account Safe 2-of-3 | a Safe-shaped contract account on EIP-8141 frames with a PQ owner, from [frame-account.md](../frame-account.md) | lab prototype of the shape only; its co-signatures are not checked before inclusion; the Safe is not the audited Safe | depends on EIP-8141, itself a fork; result figures are in that document and are lab, not performance claims |

## 6. Left

- The owner decision between A, B and C, or none.
- Custodian review of the use case and the HSM fit. Outreach to custodians needs the owner's approval; none has happened.
- Code, only after the PQ code hold, and only after the open points above (bound on `n`, selector encoding, registry selection, proof of possession at registration, the secp256k1 preimage in Mode B, rotation granularity, retirement of one id in a set) are decided.
- Verification gas (pq-tx-type.md section 7).
