# Hybrid vote and QC byte format, and the lab QC verifier

Active on QNet (chain 5051, devnet) from block 2700, for ML-DSA-65 only: hybrid votes, timeouts, seals and QCs apply in each epoch whose switch block is at or after `pqConsensusBlock` 2700 (the epoch is 900 blocks, so the first one is block 2700). Not active on any other network. Not active on any network, including QNet: ML-DSA-87, SLH-DSA-SHA2-128s and `leanXMSS-Keccak256-2L16` in a vote. In a build without the `pq-devnet` feature the shipping rule `never_active` refuses every PQ id, so a hybrid vote counts for nothing there (lab test `hybrid_qc_rules`). The verifier below lives in the non-shipping lab (`labs/pq/src/qc.rs`) behind the PQ verifier interface issue `PqVerifier` interface. Rules come from [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md); activation is [apothem-activation.md](apothem-activation.md) section 4.

## 1. Signed bytes (explicit domains)

**Proposed fork preimage (not implemented; no signed byte changes until it is).** Every signed message is the byte string

`preimage = u8(len(tag)) ‖ tag ‖ u64be(chain_id) ‖ genesis_hash ‖ payload`

- `tag`: the `Domain` tag, 1 to 255 bytes. `u8(len(tag))` is one byte, as FIPS 204 Algorithm 2 line 10 frames its own context. Tags are also checked to be non-empty and prefix-free (test in `xone-primitives`).
- `chain_id`: 8 bytes, big-endian.
- `genesis_hash`: 32 bytes.
- `payload`: the rest, of any length.

The length byte and the fixed widths make one parse per message. Without them, tag `a` with chain id `0x6201` and tag `ab` with chain id `0x01` give the same bytes (lab test `preimage_framing_separates_a_from_ab`, `labs/pq/src/qc.rs`). The hybrid wrapper `hybrid_message` ([hybrid.md](hybrid.md)) uses the same `len(tag) (u8) ‖ tag` framing for its own header.

| Message | Domain | `tag` | `payload` | PQ part signs | secp256k1 part signs |
| --- | --- | --- | --- | --- | --- |
| V2 vote | `Domain::VoteV2` | its tag | `rlp(VoteForSign)` | `hybrid_message(domain, ids, preimage)`, which wraps the preimage ([hybrid.md](hybrid.md)) | `keccak256(preimage)` |
| V2 timeout | `Domain::TimeoutV2` | its tag | `rlp(TimeoutForSign)` | `hybrid_message(domain, ids, preimage)`, which wraps the preimage ([hybrid.md](hybrid.md)) | `keccak256(preimage)` |
| V2 proposer seal | `Domain::SealV2` | its tag | seal hash | `hybrid_message(domain, ids, preimage)`, which wraps the preimage ([hybrid.md](hybrid.md)) | `keccak256(preimage)` |

This follows the digest decision record in [hybrid.md](hybrid.md) (option A). The FIPS 204 `ctx` is empty; the tag is inside the signed bytes. Today's secp256k1 digests are unchanged until the fork. The preimage applies from `PqHybrid` only, so a pre-fork ECDSA vote can't be replayed as a hybrid part.

## 2. Vote signature bytes

A hybrid vote signature is a `HybridSignature` ([hybrid.md](hybrid.md)): secp256k1 `r‖s‖v` (65 B), then the ML-DSA-65 signature (3,309 B), with no framing. That is **3,374 B**, pinned by test (`hybrid_qc_rules`), against 65 B today.

## 3. QC and TC

- `QuorumCert { proposed_block_info, signatures: Vec<HybridSignature-bytes>, gap_number }`. The RLP shape is today's, with each signature item a hybrid signature after `PqHybrid`.
- **Validity:**
  1. The total signature bytes are at most the byte cap. This is checked first, before any verification (V-B7).
  2. Each signature is attributed to a masternode of the epoch's set. It counts at most once (a duplicate counts once), and only if both parts verify against that masternode's registered `HybridKey`.
  3. Counted ≥ `ceil(masternodes × 0.667)`.
- A vote from a `hybrid` masternode with a valid ECDSA part and a wrong PQ part is not counted (V-B4).
- A TC follows the same rules with `Domain::TimeoutV2`.

## 4. Lab measurement

`pq-lab --qc N` (release build). Each run generates N masternodes with secp256k1 and ML-DSA-65 keys, signs one digest, and times one whole verdict (all N votes, both parts) over 20 rounds. Single shared VM, 8 vCPU Intel Xeon, 2026-11-18 about 00:33 UTC+4, `main` of 2026-11-18 plus this change, `fips204 =0.5.0`, `k256 0.13.4`. Raw: `labs/pq/results/2026-11-18/qc-run1.jsonl`. **One run on a busy host: not a target.**

| Masternodes (votes) | QC bytes (arithmetic, pinned) | verdict p50 | verdict min–max |
| ---: | ---: | ---: | ---: |
| 21 (Apothem median) | 70,854 | 3.67 ms | 3.43–6.45 ms |
| 73 (quorum at 108) | 246,302 | 12.46 ms | 12.06–13.67 ms |
| 78 (Apothem sample max) | 263,172 | 13.60 ms | 12.92–14.42 ms |
| 108 | 364,392 | 18.85 ms | 17.52–19.37 ms |

That is about 175 µs per hybrid vote (ECDSA plus ML-DSA-65 verify), single thread. Over a 2 s round the CPU fits; the bytes are the cost (a 108-vote QC is 364.4 kB per header, [bandwidth-model.md](bandwidth-model.md)). Parallel verification and the sidecar QC option stay open questions in the proposal.

## 5. Left for activation

- The byte cap value (G), the per-validator cut-over to `pq-only` (not in the first activation, which is hybrid only), and the header-format question for old nodes.
- Vectors V-B1..V-B7 in two clients (Q-4), a production ML-DSA implementation in [implementations.md](implementations.md), and an audit (Q-3).
