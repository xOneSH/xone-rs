# Lab results 2026-12-07: ML-DSA-65 in the leanVM guest (not measured)

**Research only. Nothing here is in a shipping crate.** This is a feasibility record, not a benchmark. Result: **ML-DSA-65 in the leanVM guest: not measured at this pin.** No guest that verifies ML-DSA exists at this pin, so no cycle count, proof size, proving time or memory figure exists for it. This record does not say it can never fit. It says what is missing and where the evidence is. The leanXMSS record is [lab-results-2026-11-27-leanvm.md](lab-results-2026-11-27-leanvm.md), and the options table that uses this record is [qc-size-decision.md](qc-size-decision.md).

## Pin

- leanVM `351f7ae421529ce164ed747eee1f78bdeaec3e80` (commit date 26 Nov 2026), the pin used by `labs/pq/leanvm/run.sh`. Repository: <https://github.com/leanEthereum/leanVM>. Paths and lines below are at this commit. They were read on 7 Dec 2026; a later revision may differ.
- No measurement was run for this record. Every statement below is a reading of the upstream sources at the pin.

## Evidence

| What | Upstream file and line at the pin | What it shows |
| --- | --- | --- |
| Instruction set | `crates/zkdsl_compiler/zkDSL.md` line 3 | Six instructions (`XOR`, `MUL`, `SET`, `DEREF`, `JUMP`, `KECCAK`) over the binary field GF(2^128), with write-once memory. |
| No runtime integers | `crates/zkdsl_compiler/zkDSL.md` lines 17 to 19 | Words are elements of GF(2^128). Addresses, the program counter and the `JUMP` condition live in the 64-bit subfield. The text says "There are no runtime integers". `+` on words is XOR. |
| Hash instruction | `crates/zkdsl_compiler/zkDSL.md` lines 426 to 462 | `KECCAK` is the hash of Ethereum's Keccak-256, with the padding `0x01 .. 0x80` placed by the compiler (line 452). The text also describes sponge-step forms (`cap=`, line 456) used by the Fiat-Shamir transcript. SHAKE needs the same permutation with a different padding and a variable output length. Whether SHAKE can be built from these forms, or needs the permutation written in the guest or a new VM primitive, is not established here. |
| No RISC-V guest | `guests/` holds one file, `lean_ethereum.py`. `AGENTS.md` lines 34 and 151 | The guest language is zkDSL, "single-file". A search of the `.rs`, `.md`, `.py` and `.toml` files at the pin found no mention of ML-DSA, Dilithium or RISC-V. |
| The only aggregation guest | `guests/lean_ethereum.py` lines 1 to 5 and 4843 to 4850 | One node verifies raw leanXMSS and leanSPHINCS signatures and sub-proofs of the same bytecode, and at most one DA digest. |
| Leaf verifiers present | `guests/lean_ethereum.py` line 3990 (`verify_lean_xmss`), line 4285 (`verify_sig_lean_sphincs`), line 4680 (`da_verify`) | Leaf verifiers exist for leanXMSS, leanSPHINCS and DA blobs. There is none for a lattice scheme. |
| Driver is per scheme | `crates/aggregation/src/node.rs` lines 12 to 21 and 43 to 44 | The aggregation driver takes `raw_lean_xmss` and `raw_lean_sphincs` lists and builds hints and claim cells for those two schemes only. |

## What an ML-DSA-65 leaf would need

A list of work items, not a plan and not an estimate. None of it exists at the pin.

1. **Integer arithmetic mod q = 8380417.** ML-DSA works on integers modulo this prime. The VM has field elements of GF(2^128) only, so each addition, subtraction and multiplication mod q would have to be emulated (bit decomposition and range checks) over that field.
2. **The number-theoretic transform (NTT) over a binary field.** ML-DSA multiplies polynomials with an NTT over integers mod q. This would be emulated with the integer arithmetic of item 1.
3. **SHAKE.** ML-DSA expands its matrix and challenge with SHAKE128 and SHAKE256. The instruction hashes Keccak-256 with its own padding (see the table), so SHAKE absorb and squeeze would have to be built from the `KECCAK` instruction's forms, or from the permutation written in the guest, or from a new VM primitive.
4. **Bit-level checks.** Norm bounds, hint decoding and the high-bits functions work on small integers and would be emulated bit by bit.
5. **Changes to the single-file guest.** A new leaf verifier in `guests/lean_ethereum.py`, a new claim slot region in `main`, and a change to the statement digest so the scheme split stays meaningful.
6. **Changes to the aggregation driver.** A new raw-signature list, hints and claim cells in `crates/aggregation` for the new scheme. `AGENTS.md` (lines 54 and 67) says such a change touches the Lean formalization and the protocol version, so it is a change to upstream, not to this lab.
7. **A measurement harness.** `labs/pq/leanvm` has nothing for it, and none was written for this record.

## Outside statements (theirs, not verified by us)

The Cypher project states that it has an ML-DSA-44 verifier in a RISC-V guest proven with a STARK. These statements are theirs, read on 7 Dec 2026 from <https://github.com/CypherTroopers/cypher/tree/afdb0d8ffd0a>. We have not run it, reviewed it or checked any figure of theirs, we copied no code from it, and we quote no number from it. It is a different VM, a different scheme (ML-DSA-44, not ML-DSA-65) and a different proof system, so it is not a measurement of leanVM.

## What this record does and does not say

- It says: at the pin above there is no ML-DSA guest, and the VM and guest lack the primitives listed. So there is no figure to put in the options table.
- It does not say that ML-DSA-65 cannot be verified in a leanVM guest, that a proof would be too large or too slow, or that any option is better. Those would need a guest and a measurement.
- No new numbers are given here. The ML-DSA-65 sizes in other records are FIPS 204 sizes, and the leanXMSS figures are in [lab-results-2026-11-27-leanvm.md](lab-results-2026-11-27-leanvm.md).
