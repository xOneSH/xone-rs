# PQ votes, timeouts, QC and TC: byte layouts, domains and strict decode (DRAFT)

**DRAFT. Fork rows: none assigned; not active on any network.** No chain spec row names a PQ rule, the shipping rule `never_active` refuses every PQ algorithm id, and the code that implements this page is a lab model plus a default-off devnet feature (`pq-devnet`, chain spec flag `pq_devnet`, which no named network sets). Nothing here is a claim about performance or security. Every number is arithmetic on FIPS sizes unless it says "lab".

This page is a client-neutral extraction of design documents. It carries the rules a second client needs; the design reasons stay in the sources.

## Design-doc source

- [`docs/pq/qc-format.md`](../../docs/pq/qc-format.md): signed bytes, vote and QC bytes, validity.
- [`docs/pq/hybrid.md`](../../docs/pq/hybrid.md): hybrid signature encoding, low-S rule, the separability decision (what each half signs) and the digest decision record (decision A).
- [`docs/pq/algorithm-ids.md`](../../docs/pq/algorithm-ids.md): algorithm ids and domain tags.
- [`docs/pq/proposals/validators-qc-tc.md`](../../docs/pq/proposals/validators-qc-tc.md): hybrid rule, registry, vectors V-B1 to V-B13.

Where a source disagrees with a later source, this page follows the later one and says so (section 9).

## Source line at the geth-XDC pin

There is no geth-XDC source line for this page. geth-XDC has no PQ rule. The reference at XinFinOrg/XDPoSChain `03a7b9fcc2f1` recovers vote signers with `ecrecover` (consensus/XDPoS/utils/utils.go:55-63 and consensus/XDPoS/engine_v2/engine.go:1000). The classical rules that this page extends are in [v2-certificates](v2-certificates.md), [v2-bft-vote-path](v2-bft-vote-path.md) and [v2-timeouts-and-syncinfo](v2-timeouts-and-syncinfo.md). A PQ rule is a change of block validity, so it needs a second client to implement it before any shared network ([governance-activation](../../docs/pq/proposals/governance-activation.md)).

## Terms

MUST, MUST NOT and MAY are used as in RFC 2119. `||` is byte concatenation. `u8`, `u16be`, `u64be` are fixed-width big-endian integers. `masternodes` is the validator list of the epoch.

## 1. Algorithm ids

| Id | Scheme | Use on this page |
| --- | --- | --- |
| `0x0001` | secp256k1 ECDSA over a Keccak-256 digest | classical half of every hybrid signature |
| `0x0002` | ML-DSA-65 (FIPS 204) | the only PQ id a vote, timeout or seal signature uses in the devnet slice |
| `0x0003`, `0x0004`, `0x0006` | ML-DSA-87, SLH-DSA-SHA2-128s, `leanXMSS-Keccak256-2L16` | reserved signature ids; the hybrid decoder knows their sizes; not used for votes |
| `0x0005` | ML-KEM-768 | key establishment; never a signature id |
| any other | unassigned | refused |

A verifier MUST take the algorithm from the registry entry of the signer and role, never from the message or from the byte length ([algorithm-ids](../../docs/pq/algorithm-ids.md) rules).

## 2. Signing domains

The domain is an ASCII tag of 1 to 255 bytes. Tags are non-empty and prefix-free (test in `xone-primitives`). The tags of the PQ-gate messages, from `Domain::tag()` at this commit:

| Message | `Domain` | Tag bytes (ASCII) | Status |
| --- | --- | --- | --- |
| V2 vote | `VoteV2` | `xone/vote-v2` | assigned in the lab and devnet slice; frozen by no fork row |
| V2 timeout | `TimeoutV2` | `xone/timeout-v2` | same |
| V2 proposer seal | `SealV2` | `xone/seal-v2` | same |
| V2 SyncInfo | `SyncInfoV2` | `xone/syncinfo-v2` | reserved. SyncInfo has no signature of its own at the pin; it carries a QC and a TC. No byte is signed under this tag. |
| PQ transaction (type `0x50`) | none | **undefined** | the final tag is not assigned; see [pq-tx](../execution/pq-tx.md) |
| Any other PQ message (checkpoint, release, key-registry change) | none | **undefined** | not assigned by any source |

Until a fork row freezes them, a tag string MAY change; a change is a change of every signature under it. No domain byte is assigned for a message that is not in the table.

Today's classical bytes do not change: before the PQ gate a vote signs `keccak256(rlp([[hash, round, number], gap_number]))`, a timeout signs `keccak256(rlp([round, gap_number]))`, and neither has a tag, a chain id or a genesis hash ([v2-certificates](v2-certificates.md)). The rules below apply from the PQ gate only, so a pre-gate ECDSA signature is never valid as a part of a hybrid signature.

## 3. Signed bytes

```
payload   = rlp(VoteForSign)    vote:    rlp([[block_hash, round, number], gap_number])
          | rlp(TimeoutForSign) timeout: rlp([round, gap_number])
          | seal_hash                     proposer seal: the 32-byte seal hash
preimage  = u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || payload
M'        = "xone-hybrid-v1" || u16be(classical_id) || u16be(pq_id) || u8(len(tag)) || tag || preimage
```

- `block_hash`: 32 bytes. `round`, `number`, `gap_number`: unsigned 64-bit integers in canonical RLP (no leading zeros).
- `chain_id`: 8 bytes. `genesis_hash`: 32 bytes. The length byte and the fixed widths give one parse per message ([qc-format](../../docs/pq/qc-format.md) section 1; lab test `preimage_framing_separates_a_from_ab`).
- `classical_id` is `0x0001`; `pq_id` is `0x0002` for a vote. The tag appears twice in `M'`: once in the `M'` header and once inside `preimage`.
- Byte examples pinned by the lab test `payloads_are_rlp`: `rlp([7, 450])` is `c4 07 82 01 c2`; the vote payload of a block hash of 32 bytes `03`, round 8, number 100, gap 0 is 38 bytes starting `e5 e3 a0`.

What each half signs (hybrid.md, separability rule and decision A, which are later than the table in qc-format.md):

| Half | Signs |
| --- | --- |
| PQ (ML-DSA-65) | `M'` as the message of pure ML-DSA (FIPS 204 Algorithms 2 and 3), with an **empty** FIPS 204 context |
| classical (secp256k1) | `keccak256(M')`, one 32-byte digest, recoverable, low-S (section 5) |

The classical half does **not** sign `keccak256(preimage)`: [qc-format](../../docs/pq/qc-format.md) section 1 still shows that older digest in its table (section 9, item 1). A half cut out of a hybrid signature is a signature over `M'`; a verifier that checks the bare payload, or `keccak256(payload)`, refuses it ([hybrid.md](../../docs/pq/hybrid.md) Interface; lab record `hybrid_separability`).

### 3.1 Signed bytes of a V2 block, from the header alone (DRAFT)

DRAFT, like the rest of this page. It describes what the devnet slice code signs and adds no rule. It is the recipe an outside verifier needs to check the seal and the QC of one V2 block from the block header and the registry storage alone. The lab tool `labs/pq/qnet-verify` follows it, with its own decoder and its own ML-DSA-65 and secp256k1 libraries.

| Signature | Header field | Domain | `payload` of section 3 | Registry role and epoch of the key |
| --- | --- | --- | --- | --- |
| Proposer seal | `validator` (65 B or 3,374 B) | `SealV2` | `seal_hash` (below) | `Seal` (0), the block's own epoch |
| QC votes | each item of `signatures` in `extraData` (below) | `VoteV2` | `rlp([[hash, round, number], gap_number])` of the QC | `Vote` (1), the epoch of the parent block, which the QC certifies |

```
seal_hash = keccak256(rlp([parent_hash, uncle_hash, coinbase, state_root, tx_root, receipt_root,
                           bloom, difficulty, number, gas_limit, gas_used, time, extra_data,
                           mix_digest, nonce, validators, penalties, base_fee?]))
extraData = 0x02 || rlp([round, [[hash, round, number], [signature, ...], gap_number]])
```

- `seal_hash` is the V2 header list without the `validator` field. `base_fee` is there only when the header has it; the block access list hash is added only from the chain's `balSealBlock` ([header-verification-v2](header-verification-v2.md)). `validators` and `penalties` are byte strings of 20 bytes per address. The block hash is the same list with `validator` between `validators` and `penalties`.
- `extraData` is the version byte `0x02` followed by exactly one RLP list, under the decode rules of section 6 (no trailing bytes, canonical integers, each signature a byte string). The QC certifies the parent: `hash` is the parent hash and `number` is the block number minus one.
- Each signature follows section 4. A 3,374-byte signature is `r || s || v || ML-DSA-65`: the ECDSA half recovers the signer over `keccak256(M')` (section 5 rules first), and the ML-DSA-65 half verifies over `M'` with an empty context against the signer's registered key for the role. A 65-byte signature is today's classical form over `seal_hash` or `keccak256(payload)`; it is valid only from a signer with no key for the role.
- The key of a signer is read from the registry storage ([pq-registry](pq-registry.md) sections 3, 4 and 6) at the post-state of the gap block `s - s % epoch - gap`, with registry epoch `s / epoch`. Here `s` is the epoch-switch block of the epoch named in the table: the first block whose round is at least `round - round % epoch`. For a block that is itself an epoch-switch block, the vote keys come from the previous epoch. The QC's `gap_number` is the gap block of the parent's epoch.
- The masternodes of an epoch are the `validators` field of its switch block. The seal signer is the `coinbase` and a masternode. The QC needs the distinct-signer threshold of [v2-certificates](v2-certificates.md).

These checks use only public data: the header and `eth_getStorageAt` reads of the registry address. They need no private key.

## 4. Hybrid signature encoding

```
HybridSignature = r(32) || s(32) || v(1) || pq_signature(pq_sizes(pq_id).signature)
```

Classical part first, no framing byte, no id on the wire. The PQ id comes from the registry entry of the signer.

| `pq_id` | PQ signature | Hybrid signature (arithmetic) |
| --- | ---: | ---: |
| `0x0002` ML-DSA-65 | 3,309 B | 3,374 B |
| `0x0003` ML-DSA-87 | 4,627 B | 4,692 B |
| `0x0004` SLH-DSA-SHA2-128s | 7,856 B | 7,921 B |
| `0x0006` leanXMSS-Keccak256-2L16 | 2,404 B | 2,469 B |

Strict decode: the PQ id MUST be a reserved signature id; the total length MUST be exactly `65 + pq_sizes(pq_id).signature`; trailing bytes make it invalid. The encoder refuses a classical part that is not 65 B and a PQ part that is not the FIPS size.

A vote of the devnet slice carries a signature of one of two lengths and no other:

| Signer in the epoch's registry | Signature MUST be |
| --- | --- |
| no PQ key for the role (`Unregistered`) | 65 B, over **today's** digest (no tag, chain id or genesis hash) |
| a PQ key for the role (`Active`) | 3,374 B hybrid |
| `Revoked` | none counts: the key map holds an empty key |

## 5. Low-S and v

For the classical part: `s` MUST be in `1..=N/2` (N the secp256k1 group order) and `v` MUST be `0` or `1`. This is checked before any recovery or PQ verification. A high-S twin `(r, N - s, v ^ 1)` recovers the same address, so it would be a second vote of one key ([hybrid.md](../../docs/pq/hybrid.md) Malleability; EIP-2).

## 6. Vote, timeout, QC and TC layouts

Layouts are the classical RLP shapes ([v2-certificates](v2-certificates.md)); only the signature items change from 65 B to the lengths of section 4. Items are RLP byte strings.

| Object | RLP |
| --- | --- |
| BlockInfo | `[hash(32), round, number]` |
| Vote | `[proposed_block_info, signature, gap_number]` |
| Timeout | `[round, signature, gap_number]` |
| QuorumCert | `[proposed_block_info, [signature, ...], gap_number]` |
| TimeoutCert | `[round, [signature, ...], gap_number]` |
| SyncInfo | `[highest_quorum_cert, highest_timeout_cert]` |

A certificate is exactly one RLP value. Trailing bytes, a missing or extra element, a non-canonical integer and a signature that is a list are invalid.

## 7. MUST rules

1. A node MUST NOT build, accept or count a hybrid signature unless a fork row of the chain activates the PQ gate. Today no row does, and `never_active` refuses it.
2. The total signature bytes of a QC or TC MUST be at most the byte cap. This MUST be checked first, before any signature is parsed or verified (V-B7). The devnet slice sets the cap to `108 * 3,374 = 364,392` bytes (arithmetic). The value for an activation is **not decided** (qc-format.md section 5).
3. A node MUST also keep the existing peer-message cap of 150 signatures (`TooManySignatures`); the count cap does not replace the byte cap.
4. Each signature MUST recover an address by the classical rules of [v2-certificates](v2-certificates.md) (recovery, low-S, member of the epoch's masternodes). For a signer with a registered key, the PQ part MUST then verify against that signer's registered key for the role, over `M'` of the message's domain.
5. A signer counts at most once per message, whatever the bytes. Two valid signatures of one key count once.
6. The count threshold is that of the classical rule for the round ([v2-certificates](v2-certificates.md)); a hybrid QC is not weaker than the ECDSA part.
7. A vote MUST NOT be accepted as a timeout, a seal or a transaction: the tag is in `M'`, so a vote signature does not verify under another domain (V-B6).
8. A **hybrid** timeout signed for chain A MUST NOT verify on chain B, nor on the same chain id with another genesis hash (V-B5). This does not hold for the 65-byte fallback of an unregistered signer (section 4): it signs today's digest, which has no chain id or genesis hash, so the fallback is as replayable across networks as a classical timeout is today.
9. The key map for an epoch MUST be read from the post-state of the gap block that fixes the epoch's masternode list, so every node reads the same set ([pq-registry](pq-registry.md)).
10. A signature from a validator whose role is `Revoked` MUST NOT count. The recorded rule for the later `pq-only` mode (ECDSA-only votes invalid after a cut-over epoch) is not in the first activation, which is hybrid only; it is **not specified** here.

### 7.1 Equivocation on payloads

Proposed rule for the PQ gate. It is not implemented, and no penalty follows from it.

This rule covers hybrid signatures (section 4). The 65-byte classical fallback of an unregistered signer signs today's digest, which has no `M'` and no chain id (rule 8 of section 7), so it cannot show the same-chain condition. This section does not define equivocation evidence for the fallback.

1. **Definition.** PQ equivocation is two different signed payloads from the same signer, for the same role (vote or timeout), the same round and the same chain. "Different payload" means a different `M'` or a different `preimage` (section 3), for example two block hashes in one round.
2. **Same payload, different signature, is not equivocation.** Two valid signatures over the same payload are not equivocation and are not evidence. A fresh ECDSA nonce or hedged PQ signing gives them, and an honest validator can produce them after a restart (section 5; [hybrid.md](../../docs/pq/hybrid.md) Malleability).
3. **The payload identity includes the signer.** Two validators that sign the same `M'` are not equivocating and share no evidence: evidence is keyed on the signer and then compared on `M'`, the same sender-bound identity as the payload id in [pq-tx-type.md](../../docs/pq/pq-tx-type.md#21-transaction-identity) (hostile review, V12-02).
4. **Evidence MUST compare payloads, never signature bytes.** A verifier MUST check both signatures under the signer's key for the role, then check that both carry the same role, round and chain, then compare the two `M'` values. It MUST NOT treat a difference in signature bytes as a difference in payload.
5. **No strong unforgeability is assumed.** This rule does not depend on strong unforgeability of ML-DSA or SLH-DSA.
6. **No penalty.** No penalty is applied for equivocation. Evidence stays counted and kept as an input to review, as in [apothem-activation.md](../../docs/pq/apothem-activation.md).

## 7a. Cheap checks before PQ verify, verify-once, per-peer budget, pool rule and flood scenario (DRAFT)

Written for the lab model and the devnet slice only. No code implements the rules marked "not implemented" below; no fork row carries them. The numbers are cited from the PQ practical-costs study (table T2) and the two-track performance study (section 2), both internal planning notes, or labelled arithmetic. They are lab figures from a shared build host, not a performance claim.

Why the order matters (cited): a hybrid ML-DSA-65 verify is about 126 us (lab) to 168 us on the host of T2, and an ECDSA recover is 31.5 us (lab, two-track section 2). The crypto budget per block is 150 ms (target, two-track section 1). Arithmetic: 150 ms / 126 us is about 1,190 hybrid verifies, so a peer that makes a node run a verify for each bogus message spends the budget of one block with about 1,190 messages. These figures are the reason for the order; they are not a measured attack result.

### 7a.1 Order of checks

For a vote, a timeout, the signatures of a QC or a TC, and the proposer seal, a node MUST run the checks below in this order and MUST drop the message at the first failure. Only a message that passes every check before step 7 reaches the hybrid verify. Steps 1 to 6 read bytes or the registry and run no PQ operation.

| Step | Check | Result on failure | Notes |
| --- | --- | --- | --- |
| 1 | Byte cap of the certificate (section 7, rule 2) and signature length: only the two allowed wire lengths, 65 B or 3,374 B (hybrid ML-DSA-65) | `SignatureBytes` / `SignatureUnrecoverable` | For a single vote, timeout or seal the cap is the length rule. The count cap of 150 stays (`TooManySignatures`). |
| 2 | Signer identity | `SignatureUnrecoverable`, `SignatureHighS`, `SignerNotMasternode` | See the note on layouts below. |
| 3 | Registry entry of the signer for the role, read from the epoch's key map (section 7, rule 9) | none (`PqSignature(signer)` for a length that does not fit the entry) | The registry-specific length (section 4 table) is enforced here, after step 2: a 65-byte signature from a signer with an entry is refused; one from a signer with no entry takes the legacy digest path of section 4 and is not sent to the hybrid verify. |
| 4 | Algorithm id from that registry entry, never from the message or from the byte length | `PqSignature(signer)` (unknown id reads as an empty key and fails closed) | Section 1. |
| 5 | Role is not `Revoked` | `PqSignature(signer)` | A revoked role maps to an empty key. |
| 6 | Round window | not defined; see 7a.6 | The message round is inside a window around the node's current round. The window applies to live-message admission only. Synchronisation (`on_sync_info`) and historical block validation need a separate policy, because a node that is far behind must still verify the newer certificates it needs; that policy is **not decided**, as is the window size. |
| 7 | Hybrid verify: the classical half over `keccak256(M')` and the PQ half over `M'` | `PqSignature(signer)` | The only step that costs PQ work. A failure here is the disconnect case of 7a.3. |

Note on layouts. The wire layouts of section 6 carry no signer index: a signature is the only item that names the signer. For these layouts, step 2 is classical recovery of the address (low-S and `v` first, section 5) plus membership of that address in the epoch's `masternodes`. A signer-index check (index is below the length of the epoch's validator list, and the index names the signer the registry reads) applies only to a layout that has an index; this page does not add one and asks for no wire-format change.

Where `crates/xone-consensus/src/v2/hybrid.rs` follows this order at this commit:

- Step 1: `byte_cap` runs before anything else in `verify_qc` and `verify_tc`; `HybridScheme::recover` refuses a length that is neither 65 nor 3,374 before any verify. The 150 count cap is in `syncinfo.rs`, outside this file.
- Steps 2 to 5 for a hybrid signature: `recover` recovers the classical address over `keccak256(msg)` first, then looks the address up in the key map. A signer that is not in the key map gets `PqSignature` without a PQ verify. The key map is built only for the epoch's validators, so a recovered address outside the masternodes never reaches the PQ verify. A `Revoked` role holds an empty key and fails the same way.
- Step 7: `pq_devnet_verify` runs only after those checks.

Where it differs from the order above:

1. The algorithm id is the constant `ML_DSA_65` (`0x0002`) in `recover`, not the id of the registry entry. The registry read (`registry_keys`) keeps the public key and drops the entry's `alg_id`. A signer registered with another id gets the ML-DSA-65 verify against that key, which fails; it is not refused at step 4. Step 4 is therefore not implemented as written here.
2. There is no round-window check. `verify_qc`, `verify_tc` and `seal_signer` verify whatever round the certificate or message names. Step 6 is not implemented.
3. Membership of the recovered address in the masternodes is checked in `cert.rs` after `recover` returns, once per batch, so the order inside a batch is recovery, key-map lookup, verify, then membership. The key-map lookup stands in for membership before the verify (previous list), but the membership error comes later and a batch is not cut off until its end (`BATCH_PER_WORKER`).
4. A `Revoked` role and an unknown id both return `PqSignature`, not a separate result. Section 8 keeps that.
5. Single vote and timeout messages from a peer are outside this file; the file verifies certificates and the seal. Where those messages are checked in the vote path is not read by this page.

### 7a.2 Verify once

1. While an entry is retained, a node MUST NOT verify the same `(signer, message digest, signature bytes, resolved algorithm id and public key)` again. The resolved key is part of the key because the same signer, digest and bytes can meet different registry keys (for example a timeout under competing gap-block states); after eviction a node MAY verify again, so the at-most-once guarantee holds for retained entries only. A hit skips only the signature verify; certificate, threshold, membership and block validation still run. `message digest` is the digest of `M'` of the message's domain, so the same signer and signature bytes under a different domain, chain id or payload are a different triple.
2. A vote that passed the hybrid verify as a vote MUST NOT be verified again when the same signature bytes appear inside a QC for the same block info and gap number. The same holds for a timeout and a TC, and for a seal that was verified at header admission and appears again.
3. A success is recorded as "verified". A failure is never recorded as valid. Whether a failure is recorded, to drop a repeat from another peer without a second verify, is **not decided**; if it is, the entry is subject to the same retention limit.
4. The cache key MUST contain the full signature bytes, together with the payload hash (the message digest) and the signer. A key of payload and signer only is not allowed: a peer could send garbage signature bytes for a signer whose valid signature this node already verified, and the entry would let those bytes pass as verified. Two different signature byte strings of one signer for one digest are two triples, and the signer still counts once (section 7, rule 5). Source: V12-03 of the internal hostile review of the PQ plan (section 12; plan section 5.7).
5. The cache MUST NOT change the signature-validity result: a node with an empty cache and a node with a full one accept and refuse the same signatures. Whether a cache hit counts against the per-peer verify budget of 7a.3 is **not decided**.
6. QC assembly: a node MUST assemble a QC or a TC only from signature bytes that this node itself verified, that is, bytes of a retained triple of rule 1 or bytes it verified in the current call. A signature taken from the cache by `(payload hash, signer)` alone, or copied from a message it has not verified, MUST NOT be placed in a certificate. Reason (V12-03): a certificate with swapped bytes is refused by every node that verifies it, so the assembler would lose its own certificate. A node that evicted the entry before assembly verifies the bytes again or leaves the signer out; it does not assemble from an unverified copy.

What the code does at this commit: `cert::verify_qc_batched` removes byte-identical signatures inside one certificate before recovery (`Recovered::new`). It does not keep a cache across messages for the hybrid scheme: `cached` is false for `HybridScheme`, and the signer cache of `cert.rs` covers only the classical `Secp` scheme. A vote verified on arrival is verified again inside the QC. Neither the cache rule above (with the signature bytes in the key) nor the assembly rule 6 is implemented. The cache size and eviction are **not decided** (7a.6).

### 7a.3 Per-peer verify budget and disconnect

1. A node MUST drop, without a hybrid verify, every message that fails a check of steps 1 to 6 of 7a.1.
2. A node MUST disconnect a peer, and drop the message, when a signature from that peer fails the hybrid verify (step 7) after it passed steps 1 to 6. A node MUST NOT start a further verify for that peer after the first failure is known; verifies of that peer already in flight (for example in a parallel certificate batch) run to the end, so the bound is the number of in-flight verifies the node permits per peer, which is **not decided**. The failure is `PqSignature(signer)` or `CryptoError::Mismatch`. A node SHOULD NOT reconnect that peer inside a ban time; the ban time is **not decided**.
3. A node MUST keep a count of hybrid verifies started per peer in a window, and MUST NOT start a further verify for that peer when the count is at the budget; the messages are dropped until the window moves on. The window length is **not decided**.
4. A node SHOULD charge a message that fails a check of steps 1 to 6 to a separate, larger, cheap-check allowance per peer, and SHOULD disconnect a peer that exceeds it. Both values are **not decided**.
5. A node SHOULD NOT disconnect a peer for a signature it forwards that was valid when this node first saw it, but fails now because the node's registry or round moved (for example a role revoked at the epoch switch). Whether such a message counts against the budget is **not decided**.
6. **The numeric per-peer verify budget is not decided.** No figure is proposed here. For sizing only: arithmetic, the cost of a QC at 73 signatures is 9.2 ms and of one hybrid verify 126 us (two-track section 2); the 150 ms crypto budget per block (two-track section 1) is shared with every other check, so a per-peer budget has to be a small part of it.
7. With rule 2 and serialized verification for a peer, the expensive work of an attacker connection is at most one failed verify per connection; with parallel verification it is at most the permitted in-flight number. Arithmetic: at 126 us that is 126 us per failed verify. The cost then moves to connection setup and to the cheap checks, which is why rules 3 and 4 and the ban time of rule 2 stay open points.

Not implemented: the code has no per-peer count, no disconnect on a failed PQ signature and no ban time.

### 7a.4 Transaction pool rule for senders with a registered PQ key

For a transaction whose sender has a registered PQ key (an account that is `hybrid`, [pq-tx](../execution/pq-tx.md) section 5), the pool MUST run these checks in this order before the PQ verify, and MUST drop the transaction at the first failure:

1. Wire checks: the type byte is accepted (`0x50` only where `pq_tx` is set), the RLP decodes exactly, and the transaction is under the pool's size limit.
2. Sender: recover the sender from the secp256k1 part (low-S and `v` first), using the claimed envelope fields. This is classical recovery, as for today's types.
3. Account state, from the sender: a type `0x00` to `0x04` transaction from a `hybrid` account is invalid at admission ([pq-tx](../execution/pq-tx.md) section 7, rule 5); `auth` has the exact length of [pq-tx](../execution/pq-tx.md) section 2 for the registered algorithm; nonce: not below the account nonce and inside the pool's nonce window for that sender.
4. Balance: the sender's balance covers the maximum cost of the transaction as for a type 2 transaction.
5. Registry entry and algorithm id: the id is read from the registry, not only from the envelope ([pq-tx](../execution/pq-tx.md) section 7, rule 8), and is not retired.
6. Hybrid verify of both parts.

The sender is recovered before the account-dependent checks because they need the address; the PQ half is verified last. A transaction that fails step 6 SHOULD be dropped and its peer handled under 7a.3. The pool limits (size limit, nonce window) are those of the classical pool and are not set by this page. Not implemented: the PQ transaction slice is not called by the pool ([pq-tx](../execution/pq-tx.md) mode status).

### 7a.5 Devnet flood scenario (defined on paper, not run)

No harness implements this scenario and no run exists. It needs a devnet where `pq_devnet` is set; no named network sets it.

| Item | Definition |
| --- | --- |
| Network | a devnet of the validator count under test, all honest nodes on the check order of 7a.1, 7a.2 and 7a.3 (an implementation of them is a precondition) |
| Inputs | one attacker peer, connected to one honest validator; it sends invalid hybrid votes at a set rate. Five vote kinds, each as a separate run: (a) wrong length (fails step 1); (b) signer not a masternode (fails step 2); (c) valid classical part and a wrong PQ part, for a registered masternode, with a round inside the window (passes steps 1 to 6, fails step 7); (d) valid and already seen (verify-once hit); (e) cache swap (V12-03): the same signer and digest as a vote this node already verified as valid, but with different, garbage signature bytes of an allowed length, sent by the attacker peer after the valid vote and before the QC is assembled. The rate, the run length and the validator count are **not decided**. |
| Control | the same network and length with no attacker peer |
| Observe | per honest node: QC formation per round and the time from round start to QC; blocks per slot (2 s); count of hybrid verifies started for the attacker peer; for kind (e), certificates assembled by the validator that another node refuses; time to disconnect of the attacker (kind c); cheap-check drops per second (kinds a, b); CPU time in verify per block against the 150 ms crypto budget |
| Pass rule | for each kind, QCs still form within the slot: every round of the run that the control forms a QC in also forms a QC within the slot (2 s) with the attacker present. Zero hybrid verifies are started for kinds (a) and (b), and zero additional verifies for kind (d) after the first copy is verified, counted only while the entry of the first copy is retained (the run keeps it resident for the replay interval, or counts re-verifies after eviction separately). For kind (e): the bytes of the attacker are not served from the cache (the key differs, so they take the normal path and fail step 7 with the kind (c) handling), and every QC the honest validator assembles in the run contains only the bytes of the valid vote, so every other honest node accepts it; a single QC refused by another node for a signature failure is a failure of the run. In addition for kind (c), the attacker is disconnected after its first failed verify, and its started verifies stay at or below the per-peer budget (once that value is decided). A single round without a QC in the slot is a failure. |
| Not shown by a pass | resistance to a flood from many peers, from a peer that reconnects, or from a validator itself; the result of any other network size |

The scenario and the harness owner's review are an open point (section 9).

### 7a.6 Not decided

The per-peer verify budget, its window, the cheap-check allowance, the ban time, the round-window size, the verify-once cache size and eviction, and the flood rate and length. None is set by this page.

## 7b. Mode byte and downgrade/replay rule (X10) (DRAFT)

**Proposed default, pending owner (Anil); not frozen. Not active on any network; no fork row; no code changes it while the PQ code hold stands.** Every rule and value in this section is a proposal for the specification freeze. The layout, the symbolic mode values and the open question below may all change before then.

### 7b.1 Mode byte in `preimage` and `M'`

The proposal adds one byte, `mode`, to the signed bytes of section 3 for a vote, a timeout and a proposer seal. Its values are symbolic here; no number is assigned:

| Symbol | Meaning | Status |
| --- | --- | --- |
| `MODE_CLASSICAL_ONLY` | the message is signed by the classical key alone | proposed symbol; value not assigned |
| `MODE_HYBRID` | the message is signed by the hybrid scheme of section 4 (classical half and ML-DSA half) | proposed symbol; value not assigned |
| any other value | refused | proposed |

Proposed layout (a proposal, not the layout of section 3, which stays as it is until the freeze):

```
preimage  = u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || u64be(epoch) || u64be(round) || u8(mode) || payload
M'        = "xone-hybrid-v1" || u16be(classical_id) || u16be(pq_id) || u8(len(tag)) || tag || preimage
```

- `chain_id` and `genesis_hash` are bound already (section 3). The proposal binds `epoch` and `round` explicitly next to them. `epoch` is the epoch number the signer's key set was read for (the same number the registry read uses, [pq-registry](pq-registry.md) section 6). `round` is the round of the message; for a vote and a timeout it repeats the round inside `payload`, so the two MUST be equal and a verifier MUST refuse a message where they differ. For a seal, `round` is the round of the block the seal covers.
- `mode` sits inside `preimage`, so it is inside `M'` and under both halves: the ML-DSA half signs `M'` and the classical half signs `keccak256(M')` (section 3). A half cut out of a hybrid signature is therefore a signature under one mode only.
- Every PQ vote, timeout and seal signature binds the chain id, the epoch, the round and the mode byte. A signature of a message in this scheme that does not bind all four is invalid.
- Where `mode` is `MODE_CLASSICAL_ONLY` the classical bytes of today (no tag, no chain id) are a different object from this layout; whether a classical-only vote after the gate uses this layout with a 65-byte signature or stays on today's digest is part of the open question in 7b.3.
- **How a verifier knows the mode (proposed).** `mode` is not a new wire field: sections 4 and 6 keep their layouts. The verifier derives it from the signature length (65 bytes: `MODE_CLASSICAL_ONLY`; the hybrid length of section 4: `MODE_HYBRID`) together with the registry state of the signer for the epoch, and rebuilds `preimage` with that value. A signature whose length matches neither is refused by section 4. A wrong-mode vector (X10-V5 to X10-V7) is therefore a signature made over one mode and offered with a length that implies the other. Whether a wire field is better is open for the owner.
- The mode byte changes encodings, so it belongs in the specification freeze, before code is complete.

### 7b.2 Proposed rule after `H`

After `H`, a vote, timeout or seal signed with `MODE_CLASSICAL_ONLY` by a signer whose role has an `Active` PQ key is invalid by consensus. For a signer with no PQ key the verdict depends on the owner answer of 7b.3. It does not count toward a QC or a TC, and a certificate that contains it is refused, by the same whole-certificate rule as section 8. A message whose `mode` is `MODE_HYBRID` but whose signature has no ML-DSA half (65 bytes) is invalid under the length rule of section 4 and under the mode rule.

`H` is the activation trigger defined in the final proposal and in [`docs/pq/apothem-activation.md`](../../docs/pq/apothem-activation.md). Before `H` the section 4 rules for an `Unregistered` signer are unchanged.

### 7b.3 Open question for the owner

**Scope of the post-`H` rule.** Does it cover only signers whose role has an `Active` PQ key in the registry for the epoch, or every signer in the masternode set?

| Option | Effect (proposed reading, not decided) |
| --- | --- |
| Active signers only | a signer with no registered key (`Unregistered`) can still sign classical-only after `H`; this keeps the 65-byte fallback of section 4 alive and leaves the downgrade of 7b.4 open for any signer who has not registered |
| every signer | after `H` a signer with no PQ key cannot vote; the count must then come from signers that registered, which ties the rule to the readiness count of the final proposal |

No option is chosen here. Section 9 item 4 (the exception for an unregistered signer) is the same question.

### 7b.4 Downgrade at the activation boundary

Case: an attacker strips the ML-DSA half of a hybrid signature at the activation boundary and offers the 65-byte classical part as a vote, timeout or seal.

- Under the proposal the classical half signs `keccak256(M')` with `mode` inside `M'`. The stripped half is a signature over `M'` with `MODE_HYBRID`, so it cannot verify as a `MODE_CLASSICAL_ONLY` message: that would need a different preimage. A verifier that recovers the signer from the stripped half and the `MODE_CLASSICAL_ONLY` bytes recovers an address that is not a masternode.
- At or after `H` the stripped message is also refused by the rule of 7b.2 (and by the length rule of section 4 where the message claims `MODE_HYBRID`).
- For an `Active` signer the registry rule of section 4 refuses a 65-byte signature already. The scope question of 7b.3 decides what happens to a signer without a key.
- Which epoch applies at the boundary (the epoch of the gap snapshot that fixes the key set) is the rule of section 7 item 9; the `epoch` field makes a signature for the last epoch before `H` a different object from one for the first epoch after it.

### 7b.5 Cross-chain replay

Chains in scope: 50, 51, the N2 test network (symbolic chain id; no value is assigned here) and 5052. For any two of them, a signature made for one MUST NOT verify on another, whether or not the genesis hash differs. In the proposal `chain_id` and `genesis_hash` are both inside `preimage`, so both halves fail. The proposal also binds `epoch` and `round`: the same chain id and genesis hash with another epoch or round is a different object. The 65-byte fallback of an unregistered signer (section 4) is not covered by this binding; it signs today's digest and is as replayable as a classical vote is today (section 7 item 8). Whether the post-`H` rule removes that fallback is the question of 7b.3.

### 7b.6 G1 test-vector table (inputs, verdict and governing rule; no bytes computed)

Table of cases for the G1 vectors. It gives inputs and the expected verdict only. No signed bytes, digest or signature is computed or pinned here, no test exists, and the names of the results are those of section 8 where one exists. Symbols `A` and `B` stand for two different networks among 50, 51, the N2 test network and 5052.

| Id | Input | Expected verdict | Governing rule |
| --- | --- | --- | --- |
| X10-V1 | hybrid vote with the ML-DSA half stripped, `mode` = `MODE_HYBRID`, signer `Active`, before `H` | refused (`PqSignature(signer)`) | section 4 length rule; section 7 item 4 |
| X10-V2 | same stripped vote, at or after `H`, signer `Active` | refused | 7b.2 and 7b.4 |
| X10-V3 | classical-only vote (`MODE_CLASSICAL_ONLY`), at or after `H`, signer `Active` | refused: invalid by consensus (unconditional) | 7b.2 |
| X10-V4 | classical-only vote, at or after `H`, signer `Unregistered` | **undecided**: depends on the owner answer to 7b.3 | 7b.3 |
| X10-V5 | vote signed with `MODE_HYBRID` bytes but offered as `MODE_CLASSICAL_ONLY` (mode byte changed after signing) | refused: recovered signer is not a masternode, or the PQ half fails | 7b.1 |
| X10-V6 | vote with a `mode` value that is neither symbol | refused | 7b.1 |
| X10-V7 | timeout and seal with the same wrong-mode input as V5 | refused | 7b.1 |
| X10-V8 | hybrid timeout made for network `A`, offered on network `B`, for every ordered pair among 50, 51, N2, 5052 | refused: `SignerNotMasternode` or `PqSignature` | 7b.5; section 7 item 8 |
| X10-V9 | same chain id, other genesis hash | refused | 7b.5; section 7 item 8 |
| X10-V10 | vote with a wrong `epoch` (same chain, same round) | refused | 7b.1 |
| X10-V11 | vote with a wrong `round` in the preimage (payload round correct) | refused | 7b.1 |
| X10-V12 | vote whose preimage `round` differs from the round inside `payload` | refused | 7b.1 |
| X10-V13 | vote offered as a timeout or a seal | refused | section 7 item 7 |
| X10-V14 | valid hybrid vote, correct chain id, epoch, round and mode | accepted | sections 3, 4 and 7b.1 |

Readiness and registration replay vectors (stale block hash, other chain, wrong mode) are in [pq-registry](pq-registry.md) section 7.1.

## 8. Failure cases and results

Results use the names of the devnet implementation (`xone_consensus::v2::Error`, `xone_primitives::CryptoError`, `PqTxError` is on the transaction page). "Certificate refused" means the whole certificate is invalid; the first failing signature decides ([v2-certificates](v2-certificates.md)).

| Case | Result |
| --- | --- |
| Chain spec does not set `pq_devnet` (every named network) | `PqDevnetOff`, nothing verified, no registry read |
| Signature bytes of the certificate above the byte cap | `SignatureBytes { bytes, cap }`, before any verification |
| More than 150 signatures in a peer certificate | `TooManySignatures` |
| RLP trailing bytes, wrong element count, non-canonical integer | `Rlp`, certificate refused |
| Signature length neither 65 nor 3,374 | `SignatureUnrecoverable` |
| Classical part not low-S or `v` not 0 or 1 | `SignatureHighS` (certificate path); `CryptoError::NotLowS` in `verify_hybrid` |
| Classical part does not recover a key | `SignatureUnrecoverable` |
| Recovered signer not in the epoch's masternodes | `SignerNotMasternode`, certificate refused (it does not pad the count) |
| 65-byte signature from a signer with a registered key (V-B2) | `PqSignature(signer)` |
| Hybrid signature from a signer with no registered key | `PqSignature(signer)` |
| Valid classical part, wrong PQ part (V-B3) | `PqSignature(signer)`, certificate refused |
| Classical part of one node with the PQ part of another (AND rule) | `PqSignature(signer)` |
| Signer's role is `Revoked` (empty key) | `PqSignature(signer)` |
| Algorithm id of the registry entry unknown (reads as empty key) | `PqSignature(signer)`: fails closed |
| Hybrid timeout of chain A on chain B (V-B5); vote as timeout or seal (V-B6) | the recovered or verified signer does not match, so `SignerNotMasternode` or `PqSignature` |
| Distinct signers fewer than the threshold | `BelowThreshold` |
| `HybridSignature::decode` with a non-signature id | `CryptoError::HybridEncoding("not a reserved PQ signature id")` |
| `HybridSignature::decode` with the wrong total length | `CryptoError::HybridEncoding("hybrid signature length")` |
| Reserved id with the shipping rule | `CryptoError::Reserved(id)` |
| Unassigned id (for example 7 or `0xf000`) | `CryptoError::UnknownAlgorithm(id)` |
| Message fails a cheap check (7a.1 steps 1 to 6) | dropped, no PQ verify; the peer is charged against the cheap-check allowance (not implemented; allowance not decided) |
| Hybrid verify fails after steps 1 to 6 passed (7a.3) | `PqSignature(signer)` or `CryptoError::Mismatch`; message dropped and peer disconnected (not implemented in the code) |
| Peer at its per-peer verify budget (7a.3) | message dropped without verify; budget value not decided (not implemented) |
| Signature triple already verified (7a.2) | accepted from the cache without a second verify (not implemented for the hybrid scheme) |
| Message round outside the round window (7a.1 step 6) | dropped before verify; result name and window not defined (not implemented) |
| Pool: registered sender fails type, size, nonce or balance (7a.4) | dropped before PQ verify; the result names are those of the pool and of [pq-tx](../execution/pq-tx.md) section 8 |

## 9. Open points and differences between sources

1. [qc-format](../../docs/pq/qc-format.md) section 1 still says the secp256k1 half signs `keccak256(preimage)`. The later hybrid.md decision says `keccak256(M')`. This page follows hybrid.md, as does the code (`hybrid_message` in `crates/xone-primitives/src/crypto_hybrid.rs`, `message` in `crates/xone-consensus/src/v2/hybrid.rs`). qc-format.md and the table in section 1 of this source need a text fix.
2. [qc-format](../../docs/pq/qc-format.md) section 3 and the lab (`labs/pq/src/qc.rs`) say a vote with a wrong PQ part is "not counted". The devnet consensus code (`v2/hybrid.rs`) refuses the whole certificate. The two differ for a certificate with one bad vote and enough good ones. Which is the rule is for the spec review.
3. The byte cap value, the `pq-only` cut-over, the header format for old nodes and the SyncInfo byte cap are open ([qc-format](../../docs/pq/qc-format.md) section 5).
4. The hybrid phase for an unregistered signer signs today's digest, not `M'`. Whether that exception stays is open until the activation spec.
5. Signer sets are read from the registry of [pq-registry](pq-registry.md); its register, rotate and revoke ABI is not yet defined.
6. The numeric per-peer verify budget, its window, the cheap-check allowance and the ban time (7a.3) are not decided.
7. The round-window size (7a.1 step 6) and the verify-once cache size and eviction (7a.2) are not decided.
8. `v2/hybrid.rs` uses the fixed id `ML_DSA_65` instead of the registry entry's id and has no round-window check (7a.1); it has no cross-message verify-once cache and no per-peer count or disconnect (7a.2, 7a.3). Whether the code or this text changes is for the owner; the PQ code hold applies.
9. Harness implementation of the flood scenario (7a.5): no harness exists. Its owner, the rate, the length and the validator count are open.
10. The run of the flood scenario: not done; it waits on items 8 and 9 and on a devnet with `pq_devnet` set.
11. Where single vote and timeout messages from a peer are checked in the vote path is not covered by this page (7a.1).

## Vector files

There is **no JSON vector export** for votes, QC or TC yet. The vectors V-B1 to V-B13 are Rust tests. Their cases, as the tests actually cover them:

| File | Cases covered |
| --- | --- |
| `labs/pq/src/qc.rs` (inline tests, lab model) | `hybrid_qc_rules`: threshold of 4 is 3; full hybrid QC accepted; shipping rule counts nothing; V-B3 q-1 valid plus broken PQ part below threshold; V-B4 ECDSA part with another node's PQ part not counted; duplicate vote counts once; V-B7 byte cap refused before verification; one hybrid ML-DSA-65 vote is 3,374 B. `preimage_framing_separates_a_from_ab`. `payloads_are_rlp` (byte-pinned RLP). `domain_digests_are_separated` (three domains, chain id and genesis hash each change the digest). `vb5_cross_chain_timeout_replay`. `vb6_vote_replayed_as_timeout_or_tx`. `hybrid_tc_rules` (threshold, AND, byte cap, other round refused). `duplicate_signer_counts_once` (also with a second valid signature of different bytes; index outside the set ignored). `hybrid_seal_rules`. |
| `labs/pq/tests/hybrid_separability.rs` | each half of a hybrid signature offered alone to every modelled verifier context (PQ under any `ctx`, lab EIP-8355 precompile, `ecrecover` helper, revm ECRECOVER, `Secp256k1Verifier` in every domain); refused over the bare message, accepted only over `M'`. |
| `labs/pq/tests/hybrid_1271.rs` | real ML-DSA-65 plus secp256k1 hybrid signatures for the EIP-191 and EIP-712 domains: accepted; flipped PQ byte and another ECDSA key give `Mismatch`; a signature for one domain is refused under the other; message and signature hashes pinned. Not a vote, timeout or QC vector. |
| `labs/pq/tests/digest_options.rs` | option A (`M'` over pure ML-DSA) against NIST ACVP-Server ML-DSA samples (pure external, pre-hash, external-mu), `fips204 =0.5.0` and EIP-8355 test case 1; `vote_preimage_is_what_the_shipping_digest_hashes`. |
| `labs/pq/tests/limits.rs` | arithmetic of QC, TC and SyncInfo bytes against the pinned constants, quorum 73 of 108, hybrid ML-DSA-65 rows. No signature is verified. |
| `labs/pq/testdata/acvp-fips204/` (`mldsa.tsv`, `mldsa_digest.tsv`) | NIST ACVP ML-DSA key generation, signature generation and verification rows used by `labs/pq/tests/acvp_mldsa.rs` and `digest_options.rs`. Scheme vectors, not vote vectors. |
| `labs/pq/tests/reserved_id_vectors.rs` | every reserved signature id has ACVP rows in the lab data. |

Outside `labs/pq`, same rules in the shipping-tree crates: `crates/xone-consensus/src/v2/hybrid.rs` (V-B1, V-B2, V-B3, V-B5, V-B6, V-B7, V-B8, V-B9, seal, TC, "unreachable on every named network"), `crates/xone-primitives/tests/pq_hybrid.rs` (strict encoding, low-S property over all domains and ids 2, 3, 4 and 6, size table) and the fuzz target `pq_qc_decode`.

Required when 7a.2 is implemented, none exists today: a test that a cache hit needs payload hash, signer and signature bytes (same signer and digest with other bytes is a miss and fails verify, V12-03), and a test that an assembled QC holds only locally verified bytes when the cache already holds the same signer and digest. Not covered by any vector: V-B10 to V-B13 (registry change authority), a `pq-only` vote, SyncInfo byte cap, a second client.
