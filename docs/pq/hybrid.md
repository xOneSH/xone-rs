# Hybrid signatures: interface and size impact

Active on QNet (chain 5051, devnet) from block 2700, for ML-DSA-65 only: hybrid votes, timeouts and seals use this signature encoding from `pqConsensusBlock` 2700 (`crates/xone-consensus/src/v2/hybrid.rs`). Not active on any other network. Not active on any network, including QNet: ML-DSA-87, SLH-DSA-SHA2-128s and `leanXMSS-Keccak256-2L16` as signature ids, and `verify_hybrid` behind the `never_active` rule below. No consensus, wire or storage byte changes on XDC, Apothem or Ethereum.

## Interface

`xone_primitives::verify_hybrid` (in `crates/xone-primitives/src/crypto_hybrid.rs`) checks a `HybridSignature` (a classical secp256k1 signature over `keccak256(M')` and a pure ML-DSA signature over `M'`, where `M'` frames the preimage `msg`; decision A below) against a `HybridKey` (today's 20-byte address and the registered PQ public key).

- **Not active.** The caller passes the activation rule. The only rule in the crate is `never_active`, so every reserved id is refused with `CryptoError::Reserved` until the hard fork of the PQ fork activation plan defines one. `AlgorithmId::from_id` still refuses every reserved id.
- **AND rule.** Both parts must verify, so a hybrid signature is never weaker than ECDSA alone.
- **Domain binding and separability.** Both parts sign `M' = "xone-hybrid-v1" || classical id (u16 BE) || pq id (u16 BE) || len(tag) (u8) || tag || msg` (`hybrid_message`): the PQ part as pure ML-DSA with an empty FIPS 204 `ctx`, the secp256k1 part over `keccak256(M')`. The label, the algorithm pair and the `Domain` tag are in the signed bytes. A part cut out of a hybrid signature is a signature over `M'`: every modelled verifier that checks the bare `msg` (PQ, under any `ctx`) or `keccak256(msg)` (secp256k1: the seal helper, revm ECRECOVER, `Secp256k1Verifier` in all 16 domains) refuses it (lab tests `stripped_pq_half_in_each_verifier_context` and `stripped_classical_half_in_each_verifier_context`, [lab-results-2026-12-07-hybrid-separability.md](lab-results-2026-12-07-hybrid-separability.md)). The empty `ctx` is the one EIP-8355 `VERIFY_MLDSA*` uses, so the lab precompile accepts `pk || sig || M'`. The classical part is still one 32-byte Keccak-256 digest (decision A below), now of `M'` instead of `msg`. This does not protect an `ecrecover`-only contract from someone who can forge secp256k1: that attacker signs any digest directly (`pq-tx-type.md` registry-mode warning). A type `0x50` transaction also binds the sender in the PQ part. Its PQ part signs `M'` with the 20-byte sender appended (`hybrid_message` over `preimage || sender`), and the secp256k1 part still signs `keccak256(M')` without it, since the sender is the address it recovers ([pq-tx-type.md](pq-tx-type.md) section 2). `pq_tx::verify` appends the sender before the PQ check. `verify_hybrid` and the consensus messages do not change.
- **No implementation.** No PQ code ships: a `PqVerifier` is supplied by the caller (a lab build now, a reviewed crate later).
- **Signature ids only.** ML-KEM-768 (`0x0005`) is key establishment and is never accepted as a signature id.

Encoding: a fixed-length concatenation with the classical part first, and no framing byte.

| Field | Bytes |
| --- | --- |
| classical `r s v` | 65 |
| PQ signature | `pq_sizes(pq_alg).signature` |

The PQ id is not on the wire. The caller knows it from context: the `pq_alg` field of the transaction, the registry entry, or the fork row. The signature of a hybrid ML-DSA-65 key is 65 + 3,309 = 3,374 B. This is the same shape as the composite ML-DSA signatures of RFC 10073 section 4.3 and of modes 2 and 3 in [pq-tx-type.md](pq-tx-type.md) section 2.

`HybridSignature::decode(pq_alg, bytes)` is strict. It refuses an id that is not a reserved signature id, any total length other than `65 + pq_sizes(pq_alg).signature`, and so trailing bytes. `encode` refuses a classical part that is not 65 B and a PQ part that is not the FIPS size of the id.

`HybridSignature::decode(0x0006, ..)` accepting a 2,404-byte PQ part with a 2,404-byte PQ part, and `AlgorithmId::from_id(6)` returning `CryptoError::Reserved` instead of `UnknownAlgorithm`, are intended: `0x0006` is a reserved signature id with a pinned size. `verify_hybrid` still refuses it, because the id is not active.

## Malleability

A signature is malleable when someone without the key can turn a valid signature into a second, different valid signature for the same message. EIP-7932 (Draft), "Algorithm specification", asks that an algorithm specification address this (not verified by us). This section covers the reserved signature ids `2`, `3`, `4` and `6`. It is groundwork: none of these ids is active.

**ECDSA part (all ids).** `ecrecover` gives the same address for `(r, s, v)` and for `(r, N - s, v ^ 1)` (`crates/xone-primitives/src/seal.rs`, test `high_s_signature_recovers_the_same_address`). `verify_hybrid` therefore refuses a secp256k1 part unless `s` is in `1..=N/2` and `v` is 0 or 1 (`is_low_s`, `CryptoError::NotLowS`), before it calls the classical verifier. This is the rule of [pq-tx-type.md](pq-tx-type.md) section 2 ("low-S, `v ∈ {0,1}`, as type 2") and of EIP-2. `Secp256k1Verifier` itself is unchanged and still accepts both forms. Test: `crates/xone-primitives/tests/pq_hybrid.rs::a_high_s_or_bad_v_secp256k1_part_is_refused_for_every_domain_and_id` (a property over all 16 domains and ids 2, 3, 4 and 6).

| Id | Scheme | PQ part | Hybrid as a whole |
| --- | --- | --- | --- |
| `2` | ML-DSA-65 | FIPS 204 section 3.1: ML-DSA alone is designed for strong unforgeability (SUF-CMA). Not verified by us. | Not analysed. |
| `3` | ML-DSA-87 | As id `2`. Not verified by us. | Not analysed. |
| `4` | SLH-DSA-SHA2-128s | FIPS 205 section 9.2: in the hedged (randomized) variant the key holder can make many valid signatures for one message. Not verified by us. Whether a third party can do so is not analysed. | Not analysed. |
| `6` | `leanXMSS-Keccak256-2L16` | Not analysed. Id `6` is not an account scheme ([pq-tx-type.md](pq-tx-type.md)). | Not analysed. |

"Not analysed" for the hybrid as a whole: the AND rule fixes the ECDSA twin above, but no proof covers the combination. RFC 10073 section 9.2.2 analyses a different composite (its own X.509 encoding) and says an ECDSA signature can be modified into another valid one for the same message; it is not an analysis of this encoding (not verified by us).

**Duplicate keys: vote and QC paths only.** Even with low-S, a signer can make more than one valid signature for one message (for example a fresh ECDSA nonce, or the hedged SLH-DSA variant), so a count or a pool slot must not be keyed on the signature bytes. What the code shows today, for these paths only:

- PQ lab QC (`labs/pq/src/qc.rs`, `verdict`): a vote counts once per masternode index of the set, whatever its bytes (test: "a duplicate vote counts once"). This is the only non-test caller of `verify_hybrid`. QC counting stays per masternode ([qc-format.md](qc-format.md) rule 2).
- Classical QC and TC (`crates/xone-consensus/src/v2/cert.rs`, `unique_signers_with` and `Recovered::new`): byte-identical signatures are skipped before recovery, then signers are counted by recovered address, so two distinct signatures of one key count once.
- Vote and timeout pools (`crates/xone-consensus/src/v2/pool.rs`, `Pool::add` and `Pool::add_by`, called from `v2/bft/vote.rs` and `v2/bft/timeout.rs`): one entry per recovered signer and round (a timeout per signer, round and gap), whatever the bytes.

Other paths that deduplicate signed messages (for example transaction pools keyed on a hash that covers the signature) are not checked here, and this section makes no claim about them.

The identity rule for type `0x50` transactions (payload id, full hash and the exchange note) is in [pq-tx-type.md](pq-tx-type.md#21-transaction-identity), and the vote and timeout equivocation rule on payloads is in [pq-votes-qc-tc.md](../../spec/consensus/pq-votes-qc-tc.md#71-equivocation-on-payloads).

The fuzz target `fuzz/fuzz_targets/pq_hybrid_decode.rs` checks length and canonical form only (decode then encode gives the same bytes at the exact length), not low-S or any other malleability rule.

## Size impact

These figures are pinned by `crates/xone-primitives/tests/pq_hybrid.rs::size_impact_of_a_hybrid_signature`. The PQ sizes are from FIPS 204 Table 2, FIPS 205 Table 2, and the leanXMSS `SIG_SIZE` assert at leanVM `351f7ae4`. The hybrid overhead over the PQ signature alone is 65 bytes: the classical signature. Arithmetic is at the pinned revision; it is not a decision to carry leanXMSS in a transaction (`auth_bytes(0x0006, _)` is `None`).

| | ECDSA today | Hybrid + ML-DSA-65 | Hybrid + ML-DSA-87 | Hybrid + SLH-DSA-SHA2-128s | Hybrid + `leanXMSS-Keccak256-2L16` |
| --- | --- | --- | --- | --- | --- |
| One signature | 65 B | 3,374 B (51.9x) | 4,692 B (72.2x) | 7,921 B (121.9x) | 2,469 B (38.0x) |
| PQ public key registered per signer | none (recovered) | 1,952 B | 2,592 B | 32 B | 32 B |
| 108-voter round (one vote each) | 7,020 B | 364,392 B | 506,736 B | 855,468 B | 266,652 B |
| 21-signature parent QC per header | 1,365 B | 70,854 B | 98,532 B | 166,341 B | 51,849 B |

At one header per 2 s, a 21-signature hybrid ML-DSA-65 QC adds about 3.06 GB a day of header growth. ECDSA today adds 59 MB. See the non-hybrid tables in [bandwidth-model.md](bandwidth-model.md), whose model this follows. Aggregation and a QC carried outside the header are the open design questions of the PQ hybrid handshake issue and the PQ masternode signatures issue. CPU per verify is in [lab-results-2026-11-11.md](lab-results-2026-11-11.md).

## Digest category decision record

**Decided 7 Dec 2026: A.** The PQ part signs the full preimage with pure ML-DSA (FIPS 204 Algorithms 2 and 3). The classical secp256k1 part keeps signing one Keccak-256 digest, of `M'` (separability rule above). The `Domain` tag was the FIPS 204 `ctx` at the time of this decision; the separability rule above moved it into `M'` and the `ctx` is empty. Ids, sizes and wire bytes of ids `2` and `3` do not change, and no id becomes active (`never_active`). `PqVerifier::verify` takes `msg: &[u8]` (the preimage) instead of a digest; `verify_hybrid` passes `keccak256(hybrid_message(..))` to the classical verifier and `hybrid_message(domain, classical id, pq id, msg)` with an empty `ctx` to the PQ verifier. No PQ library moves into a shipping crate.

**EIP-8355 note.** The precompile verifies pure ML-DSA with an empty `ctx`. A signature made with the domain tag as `ctx` does not verify there (lab test `stripped_pq_half_in_each_verifier_context`). Superseded by the separability rule in the Interface section: the tag is in `M'` and the `ctx` is empty, so the precompile can verify the PQ part over `M'`.

**Rollback:** revert the commit that changed `PqVerifier::verify` to `msg: &[u8]` and this section, which restores option C (the 32-byte digest, labels as category 2 for collisions).

**Rollback (classical framing):** revert the commit that moved the secp256k1 part to `keccak256(M')` (`verify_hybrid` and `labs/pq/src/qc.rs` `vote`), which puts the classical part back over `keccak256(msg)`.

The text below is the record of the options as they stood before the decision.

**The problem.** The PQ part signs `digest: &B256`, a 32-byte Keccak-256 output (`PqVerifier::verify`). FIPS 204 (2024-08-13) section 5.4 asks that a digest signed in place of the content come from an approved hash or XOF with at least lambda bits of classical strength against collisions and second preimages, and its footnote 6 says that needs a digest of at least 2*lambda bits. Lambda is 128, 192, 256 for ML-DSA-44, -65, -87 (Table 1), so the digest should be 256, 384, 512 bits. A 256-bit digest meets that only for ML-DSA-44. For ids `2` and `3` the collision level of the whole signature is category 2 (NIST IR 8547 Table 1: collision search on SHA-256 is category 2; we assume Keccak-256 is the same, which is not verified here). Keccak-256 with the original padding is also not a FIPS 202 function. The scheme categories in the table of [algorithm-ids.md](algorithm-ids.md) stay as the scheme's own.

**Sizes** (FIPS 204 Table 2; arithmetic, all bytes of calldata at 16 gas per byte as an upper bound, as in [pq-tx-type.md](pq-tx-type.md)):

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| Public key | 1,312 B | 1,952 B | 2,592 B |
| Signature | 2,420 B | 3,309 B | 4,627 B |
| Digest FIPS 204 5.4 wants | 256 bit | 384 bit | 512 bit |
| Signature as calldata (arithmetic) | 38,720 gas | 52,944 gas | 74,032 gas |

Signature and key sizes are the same in every option. Only the message input, the verify gas and the category differ.

**EIP-8355 verify gas** (`ethereum/eips` draft, `54e1f09368`, 2026-09-01; formula as in [precompile-lab.md](precompile-lab.md): ML-DSA-44 `6500 + 6 * ceil(len(msg) / 32)`, -65 `9000 + ...`, -87 `13500 + ...`; arithmetic). The precompile verifies pure ML-DSA with an empty context, so the `Domain` tag that `verify_hybrid` passes as `ctx` would have to move into the message in every option that uses it.

| Option | Message to the verifier | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | Category of the whole signature | EIP-8355 fit |
| --- | --- | --- | --- | --- | --- | --- |
| A. Pure ML-DSA over the preimage | the preimage, `L` bytes (tx RLP with type byte, or vote RLP) | `6500 + 6*ceil(L/32)` | `9000 + 6*ceil(L/32)` | `13500 + 6*ceil(L/32)` | the scheme's own (2 / 3 / 5), no digest in the way | Fits as written. The message is any length. The caller pays calldata for `L` bytes and the verifier hashes them. |
| B. HashML-DSA (FIPS 204 Algorithms 4 and 5) with SHA-512 or SHAKE256 at 64 bytes | 64-byte pre-hash plus the OID | not offered | 9,012 as a 64-byte message (9000 + 6*2) | 13,512 as a 64-byte message | the scheme's own (a 512-bit digest meets 2*lambda for all three) | Does not fit as written. Pure and pre-hash ML-DSA differ in the first byte of the signed string (0 against 1, FIPS 204 Algorithms 2 and 4, read from the text, not tested here), so a HashML-DSA signature would not verify at the pure-ML-DSA addresses. It needs its own precompile row or a spec change. The gas column is what the same formula would give for a 64-byte message, not a proposal. |
| C. Keep the 32-byte digest and relabel | the 32-byte digest | 6,506 (6500 + 6) | 9,006 (9000 + 6) | 13,506 (13500 + 6) | 2 for ids `2` and `3`; ML-DSA-44 matches its own category 1 and 2 needs no change to the digest | Fits as written. A 32-byte message is, in the EIP's words, a digest and "an unnamed third construction whose security argument the caller must supply". Choosing C means writing that argument down. |

Hybrid wire size with ids `2` and `3` is unchanged by A, B and C (the 76-byte overhead and the table above hold). Under A the signed bytes grow with `L`, but the signature does not. Option C with ML-DSA-44 would shrink the hybrid signature to 2,420 + 76 = 2,496 B; that is a different id, and ML-DSA-44 has no reserved id today, so that is the owner's call (arithmetic, not a proposal).

**Decided:** option A. Keccak-256 stays the digest of the classical part. The `labs/pq` QC lab and the hybrid separability lab now sign the preimage with the PQ part. The PQ vote and QC wire work can build on option A.

**Lab check:** [lab-results-2026-12-07-digest-options.md](lab-results-2026-12-07-digest-options.md) builds A, B (SHA-512 and SHAKE256-64) and C in `labs/pq` and lists which outside vectors each one verifies against (ACVP pure, pre-hash and external-mu samples, `fips204`, the EIP-8355 lab precompile). It also tests the first-byte difference above: a HashML-DSA signature does not verify as pure ML-DSA. Lab only.

**Sources, read 2026-12-06:** FIPS 204 section 5.4, footnote 6, Table 1, Table 2; NIST IR 8547 Table 1; EIP-8355 `54e1f09368`; draft-ietf-lamps-pq-composite-sigs-19 (2026-11-07), which uses SHA-512 as the pre-hash for its ML-DSA-65 and -87 composites (cited as stated in the issue, not re-read here).
