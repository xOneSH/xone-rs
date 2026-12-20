# Lab results 2026-12-06: leanSPHINCS verifier, known answers, timing and size/gas arithmetic

**Research only. Lab, not a performance claim.** Nothing here is in a shipping crate or in `bin/xone` (`labs/pq/tests/no_ship.rs`). The parameter set is **provisional**: EIP-8504 marks the signature size and gas provisional, and the leanVM README says it is "not the definitive parameter set" (quoted from the README as filed in the tracking issue, not re-read for this note). Re-pin when EIP-8504 or EIP-8288 fixes it. No text here is a statement about security, quantum or otherwise: the tests show that a lab re-implementation agrees with upstream vectors, nothing more.

## Pins

| What | Pin |
| --- | --- |
| Scheme (EIP-8504 names this module) | ethereum/EthLib `c4474ed422d83b6b735ef802ee43960abe1b788f`, `EthLib/Cryptography/Sphincs` |
| Rust reference, and carrier of the known answers | leanEthereum/leanVM `92a97c919b2f2d6fe09853090b6b23f781ecec07`, `crates/lean_sphincs` (read only; `tests/lean_sphincs/ethlib/COMMIT` reads the EthLib pin above) |
| Second implementation (MIT) | slice-so/wallet `e249d5cfbfffc68c87df14a96e4b5aac553bfc7e`, `packages/contracts/src/verifiers/LeanSphincsVerifier.sol` |
| Interface | `leansphincs_verify(pk: Bytes32, msg: Bytes32, signature: bytes) -> bool`; false, without raising, if the signature is not 7,740 bytes (EIP-8504, not verified by us beyond the issue's quote) |

Vendored: nothing. `labs/pq/src/lean_sphincs.rs` is a re-implementation of the verify path (about 130 lines). The vectors are data, carried as one TSV (`labs/pq/testdata/lean-sphincs/ethlib-c4474ed4.tsv`) that `ethlib-tsv.py` in the same directory writes from the leanVM checkout after checking every file against the `SHA256SUMS` there.

## Known answers and tamper cases

CI runs `cargo test -p pq-lab` in the non-required `pq-lab` job of `.github/workflows/ci.yml`; the named ignored checks run in the `pq-lab-nightly` job.

`cargo test -p pq-lab --test lean_sphincs`:

- All 26 EthLib `verify` cases agree: 3 valid (`valid_known_answer`, `valid_zero_message`, `valid_zero_seed`), 19 false (tampered randomizer, FORS secret and path node, each layer's counter, chain value and sibling, wrong message, wrong `PK.seed`, wrong root, wrong key, zeroed values), and 4 whose input is rejected (short or long signature, short message, short key; the lab returns false).
- Every other length of key, message or signature returns false, never a panic.
- One bit flipped in every 7th byte of the signature, and in every byte of the key and message, returns false.
- A valid signature does not verify under another valid case's key.
- Mutation check: with `TARGET_SUM` changed from 128 to 127 the KAT test fails at `verify_valid_known_answer`.

Not covered: the 32 signatures from leanVM's signer (the lab has no signer). The older-revision vector rejection is in `frame-account.md`.

## Second implementation

`labs/pq/xcheck/lean-sphincs/run.sh` clones the pinned contract into a temporary directory and runs the same TSV through it with forge 1.7.1 (solc 0.8.36, as that repository's `foundry.toml`). All 26 cases give the same result as the lab verifier (the 31-byte message case cannot be passed through a `bytes32` interface and counts as false). Gas of one warm `staticcall` for the valid known answer: **138,746** with Solidity around the call (137,159 with only the two `GAS` reads around it, see `frame-account.md`; lab, not a performance claim; their README says "about 140,000", their claim). Cold first call and calldata copy included in neither the 26-case log nor this figure.

## Verify time

`pq-lab --lean-sphincs 2000`, release build, three runs, `labs/pq/results/2026-12-06/lean-sphincs-verify.jsonl`. Host: 13th Gen Intel Core i5-13500, 20 threads, Linux 6.8.0, rustc 1.100.1, xOneRS main of 6 Dec 2026 plus this change (the commit id is in the pull request: the public-snapshot check refuses private commit ids in docs), `sha3 0.10.9` (portable Keccak, no SIMD). Method: 20 warm-up calls, then 2,000 timed calls of one valid signature, nearest-rank percentiles. The host was busy (load average about 47 on 20 threads), so these times are an upper-ish order of magnitude, not a measurement of the scheme.

| Run | min | p50 | p99 | max |
| --- | --- | --- | --- | --- |
| 1 | 322 us | 340 us | 436 us | 3.69 ms |
| 2 | 205 us | 379 us | 581 us | 15.3 ms |
| 3 | 263 us | 340 us | 421 us | 5.13 ms |

For scale, ML-DSA-65 verify was 94.5 us p50 and SLH-DSA-128s 1.79 ms p50 in `bandwidth-model.md` (different day, different host and loop: not comparable beyond order of magnitude).

## Sizes and gas (arithmetic)

Sizes are from the issue and the pins (leanSPHINCS: key 32 B, signature 7,740 B; ML-DSA-65 and SLH-DSA-128s from `bandwidth-model.md` Table 1). Gas at 16 and 64 gas per byte is size times rate, signature only; the `+key` column adds the public key (32 B, 1,952 B, 32 B). Limit: 8,388,608 bytes (EIP-7934, as given in the issue). Bytes per block are signature bytes only: they leave out the rest of each transaction, so a real block fits fewer. All figures arithmetic.

| Scheme | Signature (B) | Gas at 16/B | Gas at 64/B | Gas at 64/B, +key |
| --- | --- | --- | --- | --- |
| leanSPHINCS (provisional) | 7,740 | 123,840 | 495,360 | 497,408 |
| ML-DSA-65 | 3,309 | 52,944 | 211,776 | 336,704 |
| SLH-DSA-128s | 7,856 | 125,696 | 502,784 | 504,832 |

(495,360 is the `LEANSPHINCS_WITNESS_GAS` the issue quotes for EIP-8504, so 64 gas per byte reproduces it.)

| Scheme | 1,000 tx | share of limit | 2,000 tx | share of limit | Most signatures that fit |
| --- | --- | --- | --- | --- | --- |
| leanSPHINCS, signature only | 7,740,000 B | 92.27% | 15,480,000 B | 184.54% | 1,083 |
| leanSPHINCS, +32 B key | 7,772,000 B | 92.65% | 15,544,000 B | 185.30% | 1,079 |
| ML-DSA-65, signature only | 3,309,000 B | 39.45% | 6,618,000 B | 78.89% | 2,535 |
| ML-DSA-65, +1,952 B key | 5,261,000 B | 62.72% | 10,522,000 B | 125.43% | 1,594 |
| SLH-DSA-128s, signature only | 7,856,000 B | 93.65% | 15,712,000 B | 187.30% | 1,067 |
| SLH-DSA-128s, +32 B key | 7,888,000 B | 94.03% | 15,776,000 B | 188.06% | 1,063 |

Three gas bases are in play for leanSPHINCS and the lab picks none: 3,000 (EIP-8288, "proven in the aggregate"), 495,360 witness gas (EIP-8504), and the EVM-verifier cost above (138,746, a third-party contract). Which one a fork would charge is open.
