# PQ signature-verify precompiles in the lab build, 2026-11-27

Research only. **No shipping crate changes**: the precompiles live in `labs/pq` (`src/precompile.rs`), which `bin/xone` does not depend on (`labs/pq/tests/no_ship.rs`). They are not at any address in `crates/xone-evm`, and no network schedules them. EIP-8355 and EIP-8052 are drafts. **This is a single-host measurement, not a target**: the host ran a Hive simulation during the runs, so it does not meet the "no other load" rule of [`docs/perf.md`](../perf.md). The p50 spread across runs is inside 10 % for every row; p99 is not used for any conclusion.

## 1. What was built

| Precompile | Draft | Input | Output | Gas (draft) |
|---|---|---|---|---|
| `VERIFY_MLDSA44` (0x12) | [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355) | `pk(1312) ++ sig(2420) ++ msg` | 32 bytes, 1 or 0, never reverts | `6500 + 6 * ceil(len(msg) / 32)` |
| `VERIFY_MLDSA65` (0x13) | EIP-8355 | `pk(1952) ++ sig(3309) ++ msg` | same | `9000 + 6 * words` |
| `VERIFY_MLDSA87` (0x14) | EIP-8355 | `pk(2592) ++ sig(4627) ++ msg` | same | `13500 + 6 * words` |
| `FALCON_HASH_TO_POINT_SHAKE256` | [EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) | `msg(32) ++ salt(40) ++ s2(626)` | packed challenge `c`, 896 bytes | 1000 |
| `FALCON_HASH_TO_POINT_KECCAKPRNG` | EIP-8052 | same | same | 1000 |
| `FALCON_CORE` | EIP-8052 | `sig(666) ++ pk(896) ++ c(896)` | 32-byte 1, or empty when well-formed but invalid; error (all gas) on a malformed input | 2000 |

ML-DSA uses RustCrypto `ml-dsa =0.1.2` (the lab's primary ML-DSA crate, `implementations.md` R1) with the empty FIPS 204 context, as EIP-8355 requires. Falcon-512 verification is written in the lab (decompression, negacyclic NTT over `Z_12289`, norm check), about 200 lines, because no crate in the register implements the EIP-8052 split. It is a straightforward implementation, not an optimised one.

## 2. Vectors

| Set | Source | Cases | Result |
|---|---|---|---|
| EIP-8355 test cases 1-3 | EIP text (SHA-256 of each assembled input) | 3 | pass: outputs 1, 0, 0 and gas 6506, 6506, 6500 |
| ML-DSA-44/65/87 | Wycheproof `testvectors_v1/mldsa_{44,65,87}_verify_test.json` (C2SP/wycheproof `main`, fetched 2026-11-27; SHA-256 `f70759c9…`, `1ca235f6…`, `54adffe1…`), every case with an empty context | 610 (221 valid) | pass |
| same, committed subset | `labs/pq/testdata/mldsa_wycheproof.tsv` (first valid and first invalid case of each flag per set, plus EIP cases) | 38 | pass in `cargo test -p pq-lab` |
| same subset, second implementation | `fips204 =0.5.0` verify on every row of the committed subset (`labs/pq/tests/mldsa_cross.rs`) | 38 | same 1/0 as the file |
| ML-DSA-44/65/87 cross-crate | `ml-dsa =0.1.2` vs `fips204 =0.5.0`, three seeds per set: same public key, byte-equal deterministic signature, each verifies the other's signature, both reject a one-bit flip (`labs/pq/tests/mldsa_cross.rs`) | 9 | pass |
| Falcon-512, NIST round 3 KAT | `falcon512-KAT.rsp` from ZKNoxHQ/ETHFALCON `5d60fa17` | 100 | pass with SHAKE256; fail with Keccak-PRNG and with a flipped message bit |
| ETHFALCON KAT (Keccak-PRNG) | `ethfalcon512-KAT.rsp`, same commit | 100 | pass with Keccak-PRNG; fail with SHAKE256 and with a flipped message bit |

Rejected inputs with a test: wrong lengths, a coefficient `>= q` in `pk` or `c`, `-0` in the compressed signature, nonzero padding bits, a well-formed signature against another challenge. The NTT product equals a schoolbook product on a random pair.

Differential fuzz: `fuzz/fuzz_targets/pq_mldsa_diff.rs` mutates a valid `pk ++ sig ++ msg` for ML-DSA-44/65/87 and asserts `ml-dsa` and `fips204` agree. First campaign, 2026-12-04, build host, empty corpus, `cargo +nightly fuzz build` (release, debug assertions), 300 s: 17,244 executions, 248 corpus units, cov 5926, 0 crashes, 0 disagreements. Run: `ci/fuzz-nightly.sh 300 pq_mldsa_diff`. SLH-DSA differential, mutation score and coverage: below.

Hybrid signature decode fuzz: `fuzz/fuzz_targets/pq_hybrid_decode.rs` applies (offset, xor) edits to a valid `HybridSignature` encoding for each reserved PQ id (or decodes raw bytes), and asserts that whatever decodes encodes back to the same bytes at the exact hybrid length. The same body runs on stable in `crates/xone-primitives/tests/pq_hybrid.rs`. First campaign, 2026-12-04, build box, private main of 4 Dec 2026, empty corpus, `cargo fuzz build --sanitizer none` (release, debug assertions), 120 s: 110,504,813 executions, 32 corpus units, 0 crashes. A mutant that skips the classical length check fails the stable test. No PQ QC wire decode exists yet (the lab QC in `labs/pq/src/qc.rs` is in memory only), so scope item 5 has no target.

More differential and parser targets (all lab-only, `fuzz/`): `pq_precompile_verify` runs the real EIP-8355 precompile code (`labs/pq/src/precompile.rs`, included by path) on cut, padded and edited `pk ++ sig ++ msg` and checks the 0/1 word, the gas formula and agreement with `fips204`; `pq_slhdsa_diff` compares SLH-DSA-SHAKE-128s verify in `fips205` with RustCrypto `slh-dsa` 0.2.0 (empty and short context); `pq_falcon_precompile` feeds arbitrary bytes to the Falcon-512 parsers and entry points (no second Falcon implementation is pinned, so it checks no-panic, pack/unpack round trip, the coefficient bound and exact-length rejection). Seeds: `python3 -I fuzz/pq_seeds.py fuzz/corpus` (a few KB per target, no keys). Campaign, 2026-12-05, build box, private main of that day, `cargo fuzz build --sanitizer none`, 181 s per target, seeded from those corpora: `pq_precompile_verify` 214,906 executions (cov 3784), `pq_slhdsa_diff` 16,325 (cov 288), `pq_falcon_precompile` 5,885,571 (cov 206); 0 crashes, 0 disagreements.

Mutation testing: `cargo mutants -p pq-lab -f labs/pq/src/precompile.rs --in-place --timeout 20 --cargo-test-arg=--bins`. 288 mutants in the file. Before the added tests, the verify paths (ML-DSA verify and gas, `unpack14`, `pack14`, `decompress`, `norm`, `falcon_verify`, `core`, `h2p_precompile`, `core_precompile`: 148 mutants) left 12 survivors, among them an exact-length empty-message boundary in `verify_mldsa`, the 2047 coefficient bound and the padding checks in `decompress`, the centring in `norm` and the length checks in `falcon_verify`. After `mldsa_empty_message_and_exact_lengths`, `decompress_round_trips_and_checks_bounds`, `decompress_rejects_nonzero_padding_bits_and_trailing_bytes`, `falcon_verify_rejects_malformed_inputs` and `norm_centres_residues_at_the_half_modulus`: 138 caught, 4 unviable, 6 survivors (95.8 % of viable). The 6 are equivalent mutants: `|` to `^` in `unpack14`, `pack14` and `decompress` (the low bits are zero after the shift), `bits < 8` to `<= 8` in `decompress` (a coefficient needs at least 9 bits, so the extra read is never reached) and two `<<` to `>>` in the trailing-bit mask of `decompress` (the accumulator is already masked). Not mutated to completion: `hash_to_point`, the NTT tables and `polymul` (loop mutants run to the timeout; the disk floor stopped the run). Coverage and a longer campaign: next paragraphs. No PQ QC wire decode exists, so scope item 5 still has no target.

Coverage of the verify paths (6 Dec 2026, lab, not a performance claim). Host: build box, 13th Gen Intel Core i5-13500, Linux 6.8. Commit: private main of 6 Dec 2026 (the id is in the pull request), rustc 1.100.1, `llvm-cov` and `llvm-profdata` 23.1.5-rust-1.100.1 (`rustup component add llvm-tools`; `cargo-llvm-cov` is not installed). Method: `RUSTFLAGS="-C instrument-coverage" cargo test -p pq-lab`, one `.profraw` per test process, merged with `llvm-profdata merge -sparse`, then `llvm-cov show` per test binary. The integration tests include `src/precompile.rs` by path, so each binary holds its own copy of the code and `llvm-cov report` over all binaries does not merge the copies; the figure below is the union per source line over all 14 binaries (a line counts when any binary ran it). Ignored tests did not run (the SLH-DSA ACVP subset, about eight minutes). Fuzz corpora are not part of this figure. Result for `labs/pq/src/precompile.rs`: 527 of 531 executable lines run, 99.25 % (arithmetic from the counts). The 4 lines that did not run: the `Encoded...::try_from` failure arms in `verify_mldsa` (line 94) and in `Bep736::run` (line 165), which the exact-length checks before them make unreachable; the `b.len() != 896` arm of `unpack14` (line 255), which its callers guarantee; and the arm of `falcon_verify` that rejects a public key with a coefficient >= q (line 488; `unpack14` is tested directly for that case, not through `falcon_verify`). A single binary on its own (the unit tests of `pq_lab`) shows 94.55 % of lines and 95.79 % of regions in this file; the BEP-736 rows run only in `tests/bep736.rs`. `labs/pq/src/qc.rs` shows 144 of 167 lines (86.23 %); the 23 lines that did not run are the `--qc` benchmark printer, not the verdict. The mutation figure above (138 caught, 6 equivalent survivors) is from 5 Dec 2026 and was not re-run here (`cargo-mutants` is not installed on this box).

Longer campaign (6 Dec 2026, same host and commit, `cargo +nightly-2026-08-21 fuzz run --sanitizer none <target> <corpus copy> -- -max_total_time=600 -rss_limit_mb=4096`, seeded from the committed corpora, run one target at a time; the project slot script for fuzz runs was not found on this box, so `cargo fuzz run` was used directly). Executions, 601 s each: `pq_mldsa_diff` 244,036 (cov 3171), `pq_hybrid_decode` 243,401,765 (cov 75), `pq_precompile_verify` 506,224 (cov 3187), `pq_slhdsa_diff` 44,709 (cov 306), `pq_falcon_precompile` 14,827,315 (cov 203). Total 259,024,049 executions in 3,005 s (arithmetic); 0 crashes, 0 disagreements, no artifact files written. The cov figures come from a different toolchain than the 4 and 5 Dec runs and are not comparable with them. PQ QC decode: blocked, no wire decode exists until the hybrid QC work, so there is no target for it.

Run every Wycheproof case: `labs/pq/testdata/wycheproof-tsv.py <dir> > all.tsv`, then `PQ_LAB_WYCHEPROOF_TSV=all.tsv cargo test -p pq-lab mldsa_wycheproof`.

CI runs `cargo test -p pq-lab` in the non-required `pq-lab` job of `.github/workflows/ci.yml`; the named ignored checks run in the `pq-lab-nightly` job.

### Fuzz runner and coverage of the fuzz targets (6 Dec 2026)

**Runner.** The issue's acceptance says the targets run "through `cargo-slot.sh`"; there is no `cargo-slot.sh` in this repository or on the build hosts. The runner is `ci/fuzz-nightly.sh [seconds-per-target] [target ...]`: it refuses a stale `Cargo.lock`, builds every target with `cargo fuzz build` (release, debug assertions, AddressSanitizer), runs each named target from `fuzz/corpus/<target>` for the given time with `-rss_limit_mb=4096`, and fails on the first crash with the input in `fuzz/artifacts/<target>/`. The nightly workflow (`.github/workflows/fuzz.yml`) runs the same script. Run the PQ set with `ci/fuzz-nightly.sh 300 pq_mldsa_diff pq_hybrid_decode pq_precompile_verify pq_slhdsa_diff pq_falcon_precompile` (`FUZZ_JOBS=2` runs two at a time). `ci/tests/test_pq_fuzz_runner.py` (in `make check`) keeps every `fuzz_targets/pq_*.rs` a `[[bin]]` of `fuzz/Cargo.toml` (so `cargo fuzz list` and the runner see it) with committed seeds, and keeps this page naming only scripts that exist.

**Campaign through the runner.** Host: Apple M5 Pro (18 cores, 48 GB), macOS 27.2, shared with four other build jobs (load average about 50), not a performance figure. Commit: private main of 6 Dec 2026 (the id is in the pull request). `rustc 1.102.0-nightly (2026-12-05)`, cargo-fuzz 0.13.2. `FUZZ_JOBS=2 ci/fuzz-nightly.sh 300 <the five PQ targets>`, seeded from the committed corpora, AddressSanitizer on. Every target exited `ok`, 0 crashes, 0 disagreements, no artifact file:

| Target | Executions in 301 s | cov | Corpus after (files) |
|---|---:|---:|---:|
| `pq_mldsa_diff` | 179,458 | 5,032 | 458 |
| `pq_hybrid_decode` | 15,366,629 | 171 | 92 |
| `pq_precompile_verify` | 421,971 | 5,078 | 516 |
| `pq_slhdsa_diff` | 32,558 | 1,754 | 107 |
| `pq_falcon_precompile` | 5,700,083 | 315 | 192 |

21,700,699 executions in all (arithmetic). The `cov` counts are from this toolchain and sanitizer and are not comparable with the 4 and 5 Dec rows above.

**Coverage of the fuzz targets.** `cargo +nightly fuzz coverage <target> <corpus>` on each target's corpus as the campaign left it (1,365 files, 5.4 MB; SHA-256 over the sorted per-file hashes `b28b3d91…`; the corpus is not committed, the seeds are), then `llvm-cov export -format=lcov` (LLVM 23.1.7-rust-1.102.0-nightly) per target and a union per source line over the five targets (a line counts when any target ran it). llvm-cov reported 1 to 12 functions with mismatched profile data per target, all in dependencies; those functions are left out of the counts. Lines are those of functions linked into a target; code no target links (for example the benchmark printer) is not in the denominator. This measures the fuzz corpora only; the unit-test coverage of the same file is a separate figure.

| Source | Lines run / instrumented | Reached by |
|---|---:|---|
| `labs/pq/src/precompile.rs` | 232 / 272 (85.3 %) | `pq_falcon_precompile` 206, `pq_precompile_verify` 26 |
| `crates/xone-primitives/src/crypto_hybrid.rs` | 82 / 111 (73.9 %) | `pq_hybrid_decode` |
| the five `fuzz/fuzz_targets/pq_*.rs` | 94 / 97 | each its own |
| `fips204 0.5.0` (crate, all files) | 756 / 998 (75.8 %) | `pq_mldsa_diff`, `pq_precompile_verify` |
| `ml-dsa 0.1.2` (crate) | 367 / 991 (37.0 %) | same |
| `slh-dsa 0.2.0` (crate) | 743 / 1,145 (64.9 %) | `pq_slhdsa_diff` |
| `fips205 0.5.0` (crate) | 344 / 909 (37.8 %) | `pq_slhdsa_diff` |

The crate rows include key generation and signing code the targets do not aim at. The 40 lines of `precompile.rs` no target ran: the BEP-736 rows (`Bep736Pc::input_len` and `run`, 27 lines; section 6), which no fuzz target calls; the KAT helper `falcon_verify` (12 lines), which is not a precompile entry point (the targets call `core`, `h2p_precompile` and `core_precompile`); and the `EncodedVerifyingKey::try_from` failure arm of `verify_mldsa` (line 94), which the exact-length check before it makes unreachable. The BEP-736 gap is closed by `pq_bep736_verify` (next paragraph); the figures above predate it.

**BEP-736 target (7 Dec 2026).** `fuzz/fuzz_targets/pq_bep736_verify.rs` runs `Bep736Pc::run` for `MLDSA44VERIFY` (0x101) and `SLHDSASHA2128SVERIFY` (0x102) on cut, padded and edited `pk ++ msg ++ sig` input. It asserts a 0 or 1 word, agreement with an independent implementation (`fips204` for ML-DSA-44, RustCrypto `slh-dsa` for SLH-DSA-SHA2-128s), that a wrong length gives 0, and that the unedited input verifies. Seeds: `python3 -I fuzz/pq_seeds.py fuzz/corpus` (committed under `fuzz/corpus/pq_bep736_verify`). Campaign: host build box, 13th Gen Intel Core i5-13500 (20 threads), Linux 6.8, the private main of 7 Dec 2026 plus this change (the id is in the pull request), `rustc 1.96.0-nightly (2026-03-24)`, cargo-fuzz 0.13.2, `cargo fuzz run --sanitizer none pq_bep736_verify <corpus copy> -- -max_total_time=600 -rss_limit_mb=4096`, seeded from the committed corpus, 601 s (lab, not a performance claim): 522,997 executions, cov 1,286, corpus 263 files after, 0 crashes, 0 disagreements, no artifact file. Run it through the runner with `ci/fuzz-nightly.sh 300 pq_bep736_verify`.

**Profile differential (G1 shared vectors and cross-client fuzz, 13 Dec 2026).** A lab fuzz target, left out of the public tree, mutates the rows of the shared corpus `conformance/pq-sig/mldsa65.tsv`: the key, the 36-byte message, the kind (a shift of 0 to 2) and both halves of the item; one mode bit swaps the ECDSA half for its high-s twin. Client A is the node: `PqPair::verify` on `ml-dsa` for the ML-DSA-65 half, and `Secp.recover` (`xone_consensus::v2::cert`, the call of `v2/profile.rs`: libsecp256k1 recovery, then the low-s rule) for the ECDSA half. Client B is `fips204` with the same trailer rule, and `k256` recovery, which refuses a high s by itself. The two must give the same ML-DSA verdict and the same recovered address or refusal (not only "is it the row's signer"), and an unedited row must keep the hybrid verdict the file commits. The target needs an optional lab feature of the fuzz crate (an optional edge to `xone-pq-profile`, as every edge to that crate is); `ci/fuzz-nightly.sh` turns it on. Seeds: 41 files from `fuzz/pq_seeds.py`. The stable-toolchain twin is `crates/xone-pq-profile/tests/pq_sig_mutations.rs` (868 one-bit edits, both verifiers must refuse each). Campaign (this client pair): shared Linux server, `nightly-2026-08-21`, AddressSanitizer on, `cargo fuzz run` with the lab feature on that target, `-- -max_total_time=300 -rss_limit_mb=4096` from the committed seeds, on the head of the change that added the target (its commit id is in the pull request and the commit message of this correction; no log of the run is in the repository): 44,515 executions in 301 s, cov 1,969, 0 crashes, 0 disagreements. A second run of the same build on another build host (load about 100, not a performance figure) replayed the committed seeds (43 runs, cov 1,924) and then fuzzed with a 300 s budget (`-max_total_time=300`) that took 424 s of wall time: 10,347 executions, 0 crashes, 0 disagreements. Mutations of the node and of client B (each must make the target fail; each is found on the seed replay alone, before any fuzzing): `Secp.recover` without its low-s rule (the node recovers an address on the high-s seed, `k256` refuses); `Secp.recover` returning another address for digests with an odd first byte (both clients recover an address and the two differ); `k256` accepting a high s (the client pair disagrees on the high-s seed). The earlier target, whose client A was a `k256` copy, did not find the two node mutations applied together. The ML-DSA half was measured with the earlier client pair (47,778 executions in 301 s, cov 1,799; unmutated control 121 s, 57,626 executions, no crash): `ml-dsa` accepting nonzero hint padding is found by the fuzz target (ML-DSA half disagrees), by `pq_sig_mutations` and by `mldsa65_wycheproof`; `ml-dsa` skipping the z bound is found by `mldsa65_wycheproof` only. Not covered: leanXMSS (its corpus is a separate open change), a second XDPoS client, and a rule for a high-s ECDSA half in the signing profile, which is open.

**Scope item 5 (PQ QC decode with the byte cap).** Still no target, and none is added: `labs/pq/src/qc.rs` builds and checks the lab QC in memory and has no wire encoding. A decode target needs the hybrid QC wire format to be decided first; it is not invented here.

## 3. Where EIP-8052 is open, and what the lab chose

1. **Bound**: the NIST reference accepts `||(s1, s2)||^2 <= 34034726`; the EIP pseudocode writes `<`. The lab uses `<=`, so the NIST KATs verify. A KAT exactly on the bound would split implementations; the EIP should say `<=`.
2. **Public key domain in `FALCON_CORE`**: the pseudocode says `h` is "in the NTT domain, computed externally", the I/O section says "896 bytes for Falcon-512 public key". The lab takes the coefficient-domain key (the NIST encoding without its header byte) and transforms it inside the call. Taking an NTT-domain key would save one forward NTT, about a third of `FALCON_CORE`.
3. **Keccak-PRNG**: the EIP says the construction "MUST define" the counter width and order but does not. The lab follows the ETHFALCON code: `state = keccak256(salt ++ msg)`, block `k` is `keccak256(state ++ u64_be(k))`, 16-bit big-endian chunks, rejection at 61445. All 100 ETHFALCON KATs agree.
4. **Message length**: the precompile takes a 32-byte message (EIP "Required Checks"). The KATs use longer messages; they go through the same internal `hash_to_point`.
5. **Signature padding**: `s2` is decoded from 626 bytes with zero padding after the encoding; nonzero padding is rejected.
6. **Errors**: `FALCON_CORE` returns empty output on a well-formed invalid signature and fails (all gas) on a malformed one, as the EIP says. EIP-8355 does the opposite (always 32 bytes). A frame-transaction VERIFY frame would have to handle both conventions.

## 4. Results (median of three runs; spread = (max - min) / median of the p50s)

Command: `cargo build --release -p pq-lab && target/release/pq-lab --precompiles 2000`, three fresh processes. Raw output: `labs/pq/results/2026-11-27/precompiles-run{1,2,3}.jsonl`.

| Field | Value |
|---|---|
| Date | 2026-11-27, about 19:15 IST |
| Host | shared development VM, 8 vCPU "Intel(R) Xeon(R) Processor", no CPU pinning, not idle (Hive simulation running) |
| Commit | `main` of 2026-11-27 plus this change; rustc 1.94.0, workspace release profile |
| Pins | `ml-dsa =0.1.2`, `sha3 =0.10.9`, `k256 0.13.4`, `secp256k1 0.33` (libsecp256k1) |

| Call | Case | Input bytes | Draft gas | p50 | p50 spread | p99 | Mgas/s at the draft gas |
|---|---|---:|---:|---:|---:|---:|---:|
| ECRECOVER (libsecp256k1, the shipping 0x01 backend) | valid | 128 | 3,000 | 31.5 µs | 3.0 % | 42.9 µs | 95.4 |
| ECRECOVER (k256, portable) | valid | 128 | 3,000 | 146.2 µs | 3.0 % | 189.3 µs | 20.5 |
| VERIFY_MLDSA44 | valid | 3,764 | 6,506 | 108.8 µs | 2.2 % | 166.0 µs | 59.8 |
| VERIFY_MLDSA44 | invalid (`c~` bit) | 3,764 | 6,506 | 108.4 µs | 3.8 % | 198.0 µs | 60.0 |
| VERIFY_MLDSA65 | valid | 5,293 | 9,006 | 164.8 µs | 2.5 % | 243.6 µs | 54.6 |
| VERIFY_MLDSA65 | invalid | 5,293 | 9,006 | 167.5 µs | 2.2 % | 191.0 µs | 53.8 |
| VERIFY_MLDSA87 | valid | 7,251 | 13,506 | 259.5 µs | 2.5 % | 307.0 µs | 52.0 |
| VERIFY_MLDSA87 | invalid | 7,251 | 13,506 | 262.6 µs | 3.3 % | 307.4 µs | 51.4 |
| FALCON_HASH_TO_POINT_SHAKE256 | valid | 698 | 1,000 | 5.8 µs | 3.0 % | 7.5 µs | 171.7 |
| FALCON_HASH_TO_POINT_KECCAKPRNG | valid | 698 | 1,000 | 3.1 µs | 3.1 % | 3.5 µs | 325.0 |
| FALCON_CORE | valid | 2,458 | 2,000 | 20.8 µs | 2.7 % | 24.8 µs | 96.1 |
| Falcon-512 total, SHAKE256 | valid | 3,156 | 3,000 | 27.0 µs | 0.2 % | 33.5 µs | 110.9 |
| Falcon-512 total, Keccak-PRNG | valid | 3,156 | 3,000 | 24.2 µs | 1.4 % | 29.3 µs | 123.8 |

**Arithmetic, not a measurement** (gas that would give the libsecp256k1 ECRECOVER rate of 95.4 Mgas/s on this host):

| Call | Draft gas | Gas at the ECRECOVER rate | Draft / that |
|---|---:|---:|---:|
| VERIFY_MLDSA44 (32-byte message) | 6,506 | about 10,400 | 0.63 |
| VERIFY_MLDSA65 | 9,006 | about 15,700 | 0.57 |
| VERIFY_MLDSA87 | 13,506 | about 24,800 | 0.55 |
| Falcon-512, both calls | 3,000 | about 2,300 to 2,600 | 1.15 to 1.30 |

### 4.1 Three-run record on the build host (7 Dec 2026)

**Shared build host, not producer-class, not a performance claim.** This run follows the 7 Dec 2026 owner-delegated decision. It is not a Gate Q-7 record and does not set a price for any public network.

| Field | Value |
|---|---|
| Date | 2026-12-07, about 20:40 IST |
| Host | build box, 13th Gen Intel Core i5-13500, 20 logical CPUs, avx2 and sha_ni present, governor `powersave`, Linux 6.8.0-101, no pinning, load average 44 to 49 during the runs (other build jobs), so not idle |
| Commit | private main of 7 Dec 2026 (the id is in the pull request) plus the `pcbench` SLH-DSA row of this change; `rustc 1.100.1`, workspace release profile |
| Pins | as section 4 (`ml-dsa =0.1.2`, `fips205 =0.5.0`, `k256 0.13.4`, `secp256k1 0.33`) |
| Command | `cargo build --release -p pq-lab`, copy the binary, then `nice -n19 pq-lab --precompiles 2000`, three fresh processes, one at a time |
| Raw output | `labs/pq/results/2026-12-07/precompiles-run{1,2,3}.jsonl` |

p50 in ns, runs 1 / 2 / 3, and spread = (max - min) / median. `docs/perf.md` section 4 asks for 10 % on p50.

| Call | Draft gas | p50 runs 1 / 2 / 3 | Spread |
|---|---:|---|---:|
| ECRECOVER (libsecp256k1) | 3,000 | 41,570 / 33,991 / 36,538 | 20.7 % |
| VERIFY_MLDSA44 valid | 6,506 | 129,333 / 117,476 / 120,681 | 9.8 % |
| VERIFY_MLDSA65 valid | 9,006 | 190,714 / 328,978 / 191,879 | 72.1 % |
| VERIFY_MLDSA87 valid | 13,506 | 294,904 / 671,083 / 287,754 | 130.0 % |
| SLHDSASHA2128SVERIFY valid (new row, 32-byte message, 60,006 gas) | 60,006 | 294,503 / 323,598 / 269,951 | 18.2 % |
| SLHDSASHA2128SVERIFY invalid | 60,006 | 295,417 / 317,513 / 306,087 | 7.2 % |

**The spread rule failed.** Only two rows are inside 10 %; the host was loaded at 2 to 2.5 times its CPU count. A second set of three runs minutes later was worse (ECRECOVER spread 57 %), so no run was selected for quietness. The figures show the new row works and give an order of magnitude; they are not a baseline.

Paired estimate per run (section 1 of the [gas proposal note](../plans/pq/gas-proposal-note.md): `verify_p50 * 3,000 / ecrecover_p50`, arithmetic on the rows above):

| Call | Run 1 | Run 2 | Run 3 | Median |
|---|---:|---:|---:|---:|
| VERIFY_MLDSA65 | 13,763 | 29,035 | 15,754 | 15,754 |
| SLHDSASHA2128SVERIFY | 21,254 | 28,560 | 22,165 | 22,165 |

The ML-DSA-65 median agrees with the 15,861 of section 4 on the earlier VM (15,754 here); run 2 is an outlier from the noise. The SLH-DSA estimate (21,254 to 28,560) is below the 60,006 placeholder in every run, so the SLH-DSA placeholder stays at 60,000. The devnet ML-DSA-65 placeholder is raised to 16,000 plus 6 per word (above the median, near the earlier range top 16,119); see [precompile-devnet.md](precompile-devnet.md). The producer-class price stays open (Gate Q-7, owner).

## 5. What this means

- **EIP-8355 base gas is low by about 1.6x to 1.8x** against ECRECOVER on the library the lab uses. The EIP says its numbers "require benchmarking". `ml-dsa 0.1.2` is portable code with no AVX2; an AVX2 implementation (libcrux, `implementations.md` R11) may close part of the gap. A gas proposal needs the same run with the implementation a client would ship.
- **Invalid signatures cost the same as valid ones** for ML-DSA (within 3 %), so there is no cheap-reject DoS gap at the draft gas.
- **EIP-8052 gas is adequate** even with the lab's unoptimised NTT. The two-call split costs about 11 % extra over one call because `FALCON_CORE` decodes `s2` again; the 896-byte challenge round-trip is data, not time.
- **Frame-transaction VERIFY budget** (EIP-8141 `MAX_VERIFY_GAS = 100000`): an ML-DSA-87 verify at its draft gas is about 14 % of it, at the ECRECOVER-rate gas about 25 %; Falcon-512 is about 3 %. Either fits one signature per VERIFY frame.
- **XDC account migration** (`pq-tx-type.md`): on time per signature, Falcon-512 (24-27 µs) is close to libsecp256k1 ECRECOVER (31.5 µs) and ML-DSA-44 is 3.5x slower. On bytes, Falcon's 666-byte signature plus 897-byte key against ML-DSA-44's 2,420 plus 1,312 matters more for blocks than the CPU.
- Still missing: a run on an idle validator-class host (docs/perf.md), and the same run with an AVX2 ML-DSA. Nothing here is a recommendation to ship either precompile.

## 6. Other layouts: BSC BEP-736, EIP-8800 and Bor (6 Dec 2026)

> 15 Dec 2026: BEP-736 for the Hooke fork (bnb-chain/BEPs#743, bnb-chain/bsc#3927, both open) moves to ML-DSA-65 at `0x71` (9,000) and SLH-DSA-SHA2-128s at `0x72` (30,000). The lab rows `BEP743_*` mirror it; the table below is the `22dab0ff` text. See [bsc-bep736-hooke.md](bsc-bep736-hooke.md).

Lab rows only; nothing is at any address in `crates/xone-evm`. Sources read on 6 Dec 2026:
BEP-736 `BEPs/BEP-736.md` at bnb-chain/BEPs `22dab0ff` (PR 736, merged 3 Dec 2026, status Draft); EIP-8800 draft as ethereum/EIPs PR 12812 head `c35f0ff6` (file `EIPS/eip-8538.md`, discussion "EIP-8800", created 5 Dec 2026); EIP-8355 at ethereum/EIPs master `23492327`; Bor PR 0xPolygon/bor#2516 at head `133a55d9` (gas figures: section 6.1).

| | EIP-8355 (lab rows 0x12-0x14) | BEP-736 (lab rows `BEP736_*`) | EIP-8800 draft | Bor PR 2516 |
|---|---|---|---|---|
| Schemes | ML-DSA-44/65/87 | ML-DSA-44, SLH-DSA-SHA2-128s | SLH-DSA-SHA2-128s/192s/256s | ML-DSA-65, SLH-DSA-SHA2-128s |
| Addresses | 0x12, 0x13, 0x14 | 0x101, 0x102 | 0x14, 0x15, 0x16 as written (reference verifier: 0x15-0x17) | 0x0113, 0x0115 |
| Input | `pk ++ sig ++ msg`, any message length | `pk ++ msg(32) ++ sig`, exact length | `pk ++ sig ++ msg`, any length | `pk ++ sig ++ msg` |
| Mode | pure, empty context | pure, empty context | pure, empty context | pure, empty context |
| Output | 32-byte 1/0, never reverts | 32-byte 1/0, never reverts | 32-byte 1/0, never reverts | 32-byte 1/0 |
| Gas | `BASE + 6 * words(msg)`: 6,500 / 9,000 / 13,500 | fixed 10,000 / 60,000 | base TBD + per-word charge | ML-DSA-65 `17000 + 6/word`, SLH-DSA-SHA2-128s `41000 + 12/word` (Bor's own provisional figures, not verified by us; section 6.1) |

- **Collision.** EIP-8800 as written puts SLH-DSA-SHA2-128s at 0x14, which EIP-8355 gives to ML-DSA-87. BEP-736's 0x101-0x102 and Bor's 0x0113/0x0115 collide with neither, and both sit next to P256VERIFY (0x100). `crates/xone-evm/tests/pq_address_reservations.rs` checks that no candidate address (0x12-0x17, 0x101, 0x102, 0x0113, 0x0115) executes in any XDC network's row at any fork height, and pins the EIP-8800/EIP-8355 overlap.
- **Same ML-DSA-44 answer through both layouts.** `labs/pq/tests/bep736.rs` signs a 32-byte digest with `fips204` and verifies it through `BEP736_MLDSA44` and the EIP-8355 `MLDSA44` row (`ml-dsa`): both give 1, and 31- or 33-byte messages, a trailing byte, flipped bits, and a non-empty-context signature give 0 at 0x101.
- **SLH-DSA-SHA2-128s at 0x102** passes the two Bor vectors with a 32-byte message (circl, OpenSSL) re-ordered to `pk ++ msg ++ sig`; the EIP-8800/Bor order is refused there.
- **Family choice.** Every external SLH-DSA design read this week (BEP-736, EIP-8800, Bor, the glaux verifier) uses **SHA2**-128s. Our reserved id `0x0004` was renamed to SHAKE-128s on 4 Dec and went back to **SHA2**-128s on 7 Dec 2026 (`algorithm-ids.md`), so the id matches every external design.
- **Gas cost of the 32-byte rule.** BEP-736 fixes the message at a 32-byte digest, as our transaction design signs today (`pq-tx-type.md`). For ML-DSA-65/87 that digest width is a finding of the lab (collision security of a 256-bit digest); for ML-DSA-44 and SLH-DSA-128s (category 1-2) a 32-byte digest does not lower the category.

### 6.1 Gas comparison (7 Dec 2026)

Side by side, for a 32-byte message (one word). Every cell names the section it comes from. Nothing here is a proposal or a recommendation, and no gas figure is chosen.

| Source | ML-DSA-65 | SLH-DSA-SHA2-128s | Where it comes from |
|---|---:|---:|---|
| EIP-8355 draft gas (lab rows) | 9,006 (`9,000 + 6/word`) | no row | section 4 (Draft gas column) and the EIP-8355 column of section 6 |
| BEP-736 fixed gas | no ML-DSA-65 row (ML-DSA-44: 10,000) | 60,000 | section 6 table, BEP-736 column |
| Bor PR 2516 | 17,006 (`17000 + 6/word`) | 41,012 (`41000 + 12/word`) | Bor's own provisional figures, not verified by us; read from https://github.com/0xPolygon/bor/pull/2516 at head `133a55d9252d4b21c140fe1a3d1507dc71d14493` (`params/protocol_params.go`, `core/vm/contracts_pq.go`) on 7 Dec 2026 |
| Devnet placeholders | 16,006 (`16,000 + 6/word`, raised 7 Dec 2026) | 60,006 (`60,000 + 6/word`) | precompile-devnet.md, section "Choice" (placeholders, not benchmarked) |
| Gas at the lab ECRECOVER rate | about 15,700 | about 22,200 (paired median, section 4.1, loaded build host) | Arithmetic, not a measurement: section 4, "Gas at the ECRECOVER rate" table (95.4 Mgas/s, shared VM, not idle). SLH-DSA-SHA2-128s on the build host (section 4.1, paired median): about 22,200 |
| `0x50` auth bytes, registered key, at 16 gas per byte | 53,984 | 126,736 | Arithmetic; an upper bound only (all bytes non-zero), pq-tx-type.md section 4. This is a byte charge, separate from verification gas. |

- Bor's code comments describe its figures as provisional. The quiet-host three-run bench (hardware rules in docs/perf.md; Gate Q-7 as defined in apothem-activation.md) is not done, so the lab figures above come from the busy shared VM of section 4.
- The Bor figures are quoted as Bor's and were not run or re-derived here. The devnet placeholders reuse the EIP-8355 formula and the BEP-736 fixed figure with a per-word charge; they are not benchmarked.
- Nothing in this subsection is a proposal or a recommendation.

## 7. EIP-7885 NTT arithmetic (6 Dec 2026)

EIP-7885 at ethereum/EIPs `71350d9f` (Draft) proposes four NTT precompiles: forward and inverse
NTT, vector mul-mod and vector add-mod. The lab holds no code for them. An earlier lab module that
followed the EIP body was deleted on 7 Dec 2026, because no design uses it.

No precompile is defined, because the EIP leaves these open:

| Open point | EIP body | op-geth asset of the EIP |
|---|---|---|
| Addresses | `TBD` | 0x12-0x15, which overlap the EIP-8355 lab rows (0x12-0x14) and the EIP-8800 draft (0x14-0x16 as written, 0x15-0x17 in its reference verifier); all are on the candidate list of `pq_address_reservations.rs` |
| Input encoding | none in the specification; the transforms take a psi table | `ring_degree (4) ‖ modulus (8) ‖ coefficients`, three fixed schemes only, element width per scheme |
| Gas | 600 per transform; `k log2(n) / 8` and `k log2(n) / 32` | 790 / 1,750 / 220 per transform; `ceil(0.32 n)` and `ceil(0.3 n)` |
| Output convention | standard residues | the ML-DSA path follows the reference implementation's Montgomery and reduction conventions |
| Security considerations | TODO | none |

The body's vector-op gas at the asset's schemes is 18 and 4 (Falcon-512) and 32 and 8 (ML-DSA),
against the asset's 164 and 154, and 82 and 77. The body's figures are arithmetic, not measured
(16 x 9 / 8 = 18; 16 x 9 / 32 = 4.5, truncated to 4; 32 x 8 / 8 = 32; 32 x 8 / 32 = 8). Which model, which addresses and whether XDC wants
a general NTT primitive next to per-scheme verify precompiles are owner decisions.

### Decision and trade-offs (7 Dec 2026)

Decided 2026-12-07: for XDC keep the per-scheme `PQ_VERIFY` design only. No general NTT or vector-math precompile, address or gas model is chosen. EIP-7885 and the NVMpy proposal are watch items.

| Trade-off | Per-scheme verify (our design) | General NTT or vector math (EIP-7885, NVMpy) |
|---|---|---|
| Address | One PQ_VERIFY address, or per-scheme rows under the lab tracker, set by the activation fork. Collision risk with EIP-8355 and EIP-8800 is on the candidate list of `pq_address_reservations.rs`; EIP-2537 is not. | EIP-7885 addresses are `TBD` in the EIP body and 0x12-0x15 in the op-geth asset; that overlaps EIP-8355 and EIP-8800. |
| Gas | Priced per scheme from the cost lab. | Conflicting figures, for example 164 and 154 in the asset against 18 and 4 in the body (Falcon-512 vector ops). A generic gas model is not settled. |
| New scheme | Needs a fork row per scheme. | The proponents argue a general primitive keeps agility (their statement, not verified by us). |
| Contract verifier against transaction signing | Gated separately: NEAR gates the contract verifier apart from transaction signing (their design, not verified by us). We keep the two separately gated as well. | Same question, not answered by the drafts. |
| Bridge verifiers for other chains' schemes | Needs its own verify precompile or contract. | Could be built from the general primitive; not tested. |

Revisit when a numbered draft exists with fixed addresses, encoding and gas, or when Ethereum ACD adopts one.

Watch items (add to the open watch list): NVMpy, "no EIP number found, 7 Dec 2026"; EIP-7885 at ethereum/EIPs `71350d9f` (Draft).

## 8. Verify-result cache, lab only (7 Dec 2026)

`labs/pq/src/verify_cache.rs` wraps two lab rows: EIP-8355 `VERIFY_MLDSA65` (0x13) and BEP-736 `SLHDSASHA2128SVERIFY` (0x102). It is lab code. Nothing is added at any address in `crates/xone-evm`, no shipping crate uses it, and this section makes no performance claim; the timing run on a quiet host and the final gas are still open.

Rules, each pinned by `labs/pq/tests/verify_cache.rs`:

- At most 8,192 entries, cleared at each block boundary.
- Key is SHA-256(input || precompile address), address as two big-endian bytes, so the same input at the other address is a separate entry.
- The value is the 32-byte output word only.
- A hit charges the full gas of the row, the same as a miss.
- When the cache is full nothing is inserted and the result is computed directly, so the output word and gas never depend on cache state.

The test compares cache on with cache off (same word and gas) for every row of `testdata/bor-2516` (ML-DSA-65 and SLH-DSA-SHA2-128s) and `testdata/mldsa_wycheproof.tsv` (set 65), a repeated input, the same input at the other address, cut and padded lengths, a full cache (8,193 distinct inputs) and an input after a block reset. Not covered: any shipping or devnet cache, and any cache over the other rows.

## 9. SLH-DSA verify calibration on a host without SHA-NI (13 Dec 2026)

**Shared server, not producer-class, not a Gate Q-7 record.** It sets the devnet verify gas of the four SLH-DSA-SHAKE rows below. It sets no price for any public network.

| Field | Value |
|---|---|
| Date | 2026-12-13, 12:27:06 to 12:34:49 IST (UTC+5:30): the first and last `uptime` lines of the three run logs, 07:57:06 to 08:04:49 in the host's zone (CET, UTC+1); the raw files carry the same end times |
| Host | shared server, Intel Xeon E-2236 at 3.40 GHz, 12 logical CPUs, avx2 present, **sha_ni absent**, governor `powersave`, Linux 5.4.0-135, no pinning. Load average 10 to 15 during the runs (other build jobs and services), so not idle |
| Commit | private main of 13 Dec 2026 plus this change; `rustc 1.100.1` (`rust-toolchain.toml`), workspace release profile |
| Pins | `fips205 =0.5.0`, `ml-dsa =0.1.2`, `secp256k1 0.33` |
| Command | `cargo build --locked --release -p pq-lab`, copy the binary, then `pq-lab --precompiles 2000`, three fresh processes, one at a time |
| Raw output | `labs/pq/results/2026-12-13/slh-dsa-verify-run{1,2,3}.jsonl` (p50 and p99 of every row) |

The new rows (`slh_sets` in `labs/pq/src/pcbench.rs`) call `fips205` as the devnet verifier does: `PublicKey::try_from_bytes`, then `verify` in pure mode with an empty context, on a 32-byte message. A flipped first signature byte (`invalid`) costs the same as a valid signature within the spread.

p50 of a valid verify in ns. Spread is (max - min) / median.

| Call | p50 ns, runs 1 / 2 / 3 | Spread |
|---|---|---:|
| ECRECOVER (libsecp256k1) | 31,562 / 31,703 / 61,714 | 95.1 % |
| ML-DSA-65 (`ml-dsa`) | 202,058 / 205,825 / 227,136 | 12.2 % |
| SLH-DSA-SHA2-128s | 1,117,843 / 1,203,560 / 1,198,239 | 7.2 % |
| SLH-DSA-SHAKE-128s | 1,726,103 / 1,737,788 / 3,138,250 | 81.3 % |
| SLH-DSA-SHAKE-192s | 2,497,841 / 2,797,983 / 2,736,007 | 11.0 % |
| SLH-DSA-SHAKE-256s | 3,855,506 / 3,615,212 / 3,928,458 | 8.1 % |
| SLH-DSA-SHAKE-256f | 7,578,693 / 8,189,509 / 7,410,565 | 10.3 % |

The single-row p50 values fail the 10 % rule of `docs/perf.md` section 4: the load changed between runs (run 3 ECRECOVER is twice runs 1 and 2). So the gas uses a paired measurement. Each of the 2,000 rounds times one verify and then eight ECRECOVER calls back to back, and takes the ratio. The median ratio times 3,000 is the gas at the ECRECOVER rate (`paired` rows of the raw output). Load that changes between rounds cancels out of the ratio.

Gas at the ECRECOVER rate, paired median per run:

| Call | Runs 1 / 2 / 3 | Spread | Highest |
|---|---|---:|---:|
| ML-DSA-65 (`ml-dsa`) | 19,049 / 19,126 / 17,786 | 7.0 % | 19,126 |
| SLH-DSA-SHA2-128s | 104,517 / 104,552 / 95,311 | 8.8 % | 104,552 |
| SLH-DSA-SHAKE-128s | 155,527 / 158,919 / 154,931 | 2.6 % | 158,919 |
| SLH-DSA-SHAKE-192s | 225,596 / 226,353 / 219,456 | 3.1 % | 226,353 |
| SLH-DSA-SHAKE-256s | 326,974 / 330,366 / 330,343 | 1.0 % | 330,366 |
| SLH-DSA-SHAKE-256f | 644,955 / 648,327 / 645,248 | 0.5 % | 648,327 |

Every paired row is inside 10 %. **Rule: the devnet verify base gas is the highest of the three runs, rounded up to 1,000.**

| Id | Set | Was (placeholder) | Now |
|---|---|---:|---:|
| `0x0010` | SLH-DSA-SHAKE-128s | 60,000 | 159,000 |
| `0x0012` | SLH-DSA-SHAKE-192s | 85,000 | 227,000 |
| `0x0014` | SLH-DSA-SHAKE-256s | 125,000 | 331,000 |
| `0x0015` | SLH-DSA-SHAKE-256f | 255,000 | 649,000 |

The per-word charge stays 6 gas per 32 bytes of message.

- **SLH-DSA-SHA2-128s (`0x0004`) stays at 60,000.** This host measures about 105,000. The section 4.1 host, which has SHA-NI, measured about 22,200. The SHA2 sets depend on SHA extensions and the SHAKE sets do not. Id `0x0004` is also the gas of the `0x0115` precompile, which QNet (chain 5051) executes from block 1801. A new figure changes the gas of blocks QNet has already executed, so it needs a fork row. That is an owner decision.
- **ML-DSA-65 measures 17,800 to 19,100 here**, above its 16,000 placeholder. It is not changed here, for the same reason (`0x0113` on QNet).
- The other SLH-DSA rows (`0x000b` to `0x000f`, `0x0011`, `0x0013`) keep their placeholders. The SHA2 placeholders are scaled from 60,000 and are low on a host without SHA-NI.
- A producer-class run (Gate Q-7) can only raise or confirm these figures. It does not replace the rule.

## 10. ML-DSA-44 and ML-DSA-87 verify calibration (13 Dec 2026)

**Shared server, not producer-class, not a Gate Q-7 record.** It sets the devnet verify gas of ids `0x0008` (ML-DSA-44) and `0x0003` (ML-DSA-87), which were placeholders scaled from ML-DSA-65, and the figures apply only from the genesis row `pqFixedVerifyBlock` (below). It sets no price for any public network.

| Field | Value |
|---|---|
| Date | 2026-12-13, 23:22:52 to 23:30:51 IST (UTC+5:30): the first and last `uptime` lines of the three runs, 18:52:52 to 19:00:51 in the host's zone (CET, UTC+1) |
| Host | the section 9 server: Intel Xeon E-2236 at 3.40 GHz, 12 logical CPUs, avx2 present, sha_ni absent, governor `powersave`, Linux 5.4.0-135, no pinning. Load average 7.5 to 11.5 during the runs (other jobs), so not idle |
| Commit | public main of 13 Dec 2026; `rustc 1.100.1` (`rust-toolchain.toml`), workspace release profile |
| Pins | `ml-dsa =0.1.2`, `secp256k1 0.33` |
| Command | `cargo build --locked --release -p pq-lab`, copy the binary, then `pq-lab --precompiles 2000`, three fresh processes, one at a time |
| Raw output | `labs/pq/results/2026-12-13/mldsa-verify-run{1,2,3}.jsonl` |

The rows are the existing `VERIFY_MLDSA44` and `VERIFY_MLDSA87` rows of `labs/pq/src/pcbench.rs`: the same `ml-dsa` decode and pure-mode, empty-context verify as the devnet verifier, on a 32-byte message. The input order of a layout does not change the work, so one figure serves the `0x50` transaction verify, the `pk ++ sig ++ msg` path and the fixed layouts (EIP-8051 at `0x0026`, BEP-736 at `0x0101`, [precompile-devnet.md](precompile-devnet.md)).

p50 of a valid verify in ns:

| Call | p50 ns, runs 1 / 2 / 3 | Spread |
|---|---|---:|
| ECRECOVER (libsecp256k1) | 67,700 / 33,104 / 34,576 | 100.1 % |
| ML-DSA-44 (`ml-dsa`) | 233,054 / 132,054 / 141,500 | 71.4 % |
| ML-DSA-65 (`ml-dsa`) | 230,897 / 224,975 / 223,697 | 3.2 % |
| ML-DSA-87 (`ml-dsa`) | 346,334 / 340,632 / 340,482 | 1.7 % |

The single-row p50 values of ECRECOVER and ML-DSA-44 fail the 10 % rule (run 1 ran under a load spike: ECRECOVER is twice runs 2 and 3), so the gas uses the paired measurement of section 9: each of 2,000 rounds times one verify and then eight ECRECOVER calls, and the median ratio times 3,000 is the gas at the ECRECOVER rate.

Gas at the ECRECOVER rate, paired median per run:

| Call | Runs 1 / 2 / 3 | Spread | Highest |
|---|---|---:|---:|
| ML-DSA-44 (`ml-dsa`) | 11,757 / 12,224 / 12,177 | 3.8 % | 12,224 |
| ML-DSA-65 (`ml-dsa`) | 19,010 / 18,898 / 17,955 | 5.6 % | 19,010 |
| ML-DSA-87 (`ml-dsa`) | 29,259 / 29,078 / 29,044 | 0.7 % | 29,259 |

Every paired row is inside 10 %. Rule of section 9: the devnet verify base gas is the highest of the three runs, rounded up to 1,000. The spread is (max - min) / median of the three runs, as in section 4; dividing by the maximum instead moves no row by more than 0.1 point.

| Id | Set | Before `pqFixedVerifyBlock` (placeholder) | From it (measured) |
|---|---|---:|---:|
| `0x0008` | ML-DSA-44 | 12,000 | 13,000 |
| `0x0003` | ML-DSA-87 | 24,000 | 30,000 |

The per-word charge of the `0x50` verify stays 6 gas per 32 bytes. The fixed layouts charge the base figure alone, as their drafts do.

- **The figures are a fork, not a default.** A genesis row `pqFixedVerifyBlock` (null or absent: never) gates both the measured gas above and the fixed-layout verifiers `0x0026` and `0x0101` ([precompile-devnet.md](precompile-devnet.md)). Without the row, or before its block, a type `0x50` ML-DSA-87 verify costs 24,000 and ML-DSA-44 12,000 (plus 6 per word) and neither address exists, exactly as before the measurement. The row needs a scheduled `pqTxBlock` and is at or after it. A change to these prices on a chain that already passed `pqTxBlock` would change the gas of blocks it has already executed, so it is made only through the row.
- **Networks.** No network sets the row in this change, so every network keeps its gas: QNet (5051) has no `pqTxBlock` and runs only `0x0113` and `0x0115`; 5052 and 5053 are profile chains. The devnets 5052 to 5059 that set `pqTxBlock` are protected the same way, each once it passes `pqTxBlock` (5056 and 5059 have: `pqTxBlock` 1802). A devnet takes the measured gas and the addresses by naming a block after its head in its genesis and upgrading every node first; 5057 has no `0x0026` yet, so it needs the row to get it.
- **ML-DSA-65 stays at 16,000** (it measures 18,000 to 19,000 here again): `0x0113` runs on QNet, so a new figure needs a fork row (owner).
- The two figures sit above the EIP-8051 draft's own estimate for ML-DSA-87 (27,000) and the BEP-736 fixed 10,000 for ML-DSA-44. A producer-class run (Gate Q-7) can only raise or confirm them.
