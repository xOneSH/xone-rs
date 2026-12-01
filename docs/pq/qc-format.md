# Hybrid vote and QC byte format, and the lab QC verifier

Groundwork only. No new algorithm is active on any network: the shipping rule `never_active` refuses every PQ id, so a hybrid vote counts for nothing in this build (lab test `hybrid_qc_rules`). The verifier below lives in the non-shipping lab (`labs/pq/src/qc.rs`) behind the PQ verifier interface issue `PqVerifier` interface. Rules come from [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md); activation is [apothem-activation.md](apothem-activation.md) section 4.

## 1. Signed bytes (explicit domains)

| Message | Domain | FIPS 204 context | Digest signed by both parts |
| --- | --- | --- | --- |
| V2 vote | `Domain::VoteV2` | its tag | `keccak256(tag ‖ chain_id ‖ genesis_hash ‖ rlp(VoteForSign))` |
| V2 timeout | `Domain::TimeoutV2` | its tag | `keccak256(tag ‖ chain_id ‖ genesis_hash ‖ rlp(TimeoutForSign))` |
| V2 proposer seal | `Domain::SealV2` | its tag | `keccak256(tag ‖ chain_id ‖ genesis_hash ‖ seal hash)` |

Today's secp256k1 digests are unchanged until the fork. The tagged digest applies from `PqHybrid` only, to both parts, so a pre-fork ECDSA vote can't be replayed as a hybrid part.

## 2. Vote signature bytes

A hybrid vote signature is a `HybridSignature` ([hybrid.md](hybrid.md)): version, secp256k1 `r‖s‖v` (65 B), algorithm `0x0002`, ML-DSA-65 signature (3,309 B). That is **3,385 B**, pinned by test (`hybrid_qc_rules`), against 65 B today.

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
| 21 (Apothem median) | 71,085 | 3.67 ms | 3.43–6.45 ms |
| 73 (quorum at 108) | 247,105 | 12.46 ms | 12.06–13.67 ms |
| 78 (Apothem sample max) | 264,030 | 13.60 ms | 12.92–14.42 ms |
| 108 | 365,580 | 18.85 ms | 17.52–19.37 ms |

That is about 175 µs per hybrid vote (ECDSA plus ML-DSA-65 verify), single thread. Over a 2 s round the CPU fits; the bytes are the cost (a 108-vote QC is 365.6 kB per header, [bandwidth-model.md](bandwidth-model.md)). Parallel verification and the sidecar QC option stay open questions in the proposal.

## 5. Left for activation

- The byte cap value (G), the per-validator cut-over to `pq-only`, and the header-format question for old nodes.
- Vectors V-B1..V-B7 in two clients (Q-4), a production ML-DSA implementation in [implementations.md](implementations.md), and an audit (Q-3).
