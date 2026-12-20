# PQ implementation-assurance register

Work item: the PQ standards register and cost lab issue, post-quantum track A. Research only. No activation, no security claim implied.

**Status of every library in this file: lab input until reviewed.** Nothing here approves a library for any shipping crate, key, validator or release. The `xone-rs-pq-readiness` skill rule applies: a pure-Rust implementation, or a FIPS algorithm name, is not module validation (see `standards.md` section 7).

Register note, 4 Dec 2026: reserved id `0x0004` is named SLH-DSA-SHA2-128s since 7 Dec 2026 (the `fips205` 0.5.0 row below, feature `slh-dsa-sha2-128s`; the cost lab measured the SHAKE set, see `algorithm-ids.md`). Reserved id `0x0006` is `leanXMSS-Keccak256-2L16`, exercised only in the separate `labs/pq/leanvm` workspace at leanVM `351f7ae4` (bindings 0.19.0). Neither id is active. No independent audit of the leanXMSS implementation was found. See [algorithm-ids.md](algorithm-ids.md) and [kat-sources.md](kat-sources.md).

Access date for every web source: **2026-11-11**. Standards pins are in [`standards.md`](standards.md). Measured speed is in [`lab-results-2026-11-11.md`](lab-results-2026-11-11.md). Speed is not assurance.

## 1. Method and evidence tags

- Source of each crate: the `.crate` file from `https://static.crates.io/crates/<name>/<name>-<version>.crate`, unpacked, with its SHA-256 in section 6. The SHA-256 of the three lab crates equals the checksum in `Cargo.lock`.
- "README" means the README in that `.crate`. "CHANGELOG" means the CHANGELOG in it.
- Licence, version dates, owners, download counts: crates.io API.
- Advisories: the RustSec advisory database (`rustsec/advisory-db`, `crates/<name>/`), read on 2026-11-11 for the crates in this register and for every crate in the lab's dependency tree.
- Unsafe, asm and FFI counts: `cargo geiger` is not installed on the host. Counts are from `grep -w unsafe` over `src/` of each crate (excluding tests and benches) and from `find` over the vendored C. They count lines that contain the keyword, comments excluded. They do **not** cover dependencies. Treat them as lower-bound indicators, not a geiger report.
- "no claim" means the README and docs that were read do not say it. It does not mean the property is absent.
- Dependency count: `cargo tree -e normal --prefix none` in a scratch crate with only that dependency, unique name-and-version lines, the crate itself removed. "+N build" is the extra count with build dependencies.

## 2. Lab choice

| Role | Crate and pin | Why |
|---|---|---|
| ML-DSA, primary | RustCrypto `ml-dsa =0.1.2`, features `alloc`, `getrandom`, `zeroize` | Pure Rust, no `unsafe` in `src/`. Owned by the RustCrypto signatures team. Stable since 0.1.0 (2026-05-17), latest release 2026-10-31. Its CHANGELOG shows active constant-time fixes. Not audited |
| ML-DSA, cross-check | `fips204 =0.5.1`, features `default-rng` and the three sets | Pure Rust, no `unsafe`. States a source-level constant-time claim with dudect measurements. One maintainer. Used to show how far two pure-Rust libraries differ on the same loop |
| SLH-DSA | `fips205 =0.5.0`, features `default-rng`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s`, `-128f`, `-192f` | Pure Rust, no `unsafe`. Only stable pure-Rust FIPS 205 crate with a release in 2026 (0.5.0 on 2026-10-23). RustCrypto `slh-dsa` is not used: its stable line is 0.1.0 of 2024-08-18 and its 0.2 line is still a release candidate (section 3, row R3) |
| ECDSA baseline | `k256 0.13.4`, the workspace pin (feature `ecdsa` only) | What `xone-primitives` uses today. Same loop |
| TLS provider | `rustls =0.23.46` with `aws-lc-rs =1.19.0` (`aws-lc-sys =0.47.0`), `prefer-post-quantum` | Gives X25519MLKEM768 first with X25519, P-256 and P-384 kept, on every rustls config (RPC, signer, ethstats, rpc-client). RPC listeners also take the opt-in `--rpc.tls.policy tls13` and `--rpc.tls.policy pq-only` (`X25519MLKEM768` only); see [`docs/ops/rpc-tls.md`](../ops/rpc-tls.md). C and assembly in `aws-lc-sys`; pins and build needs in [`keystore.md`](keystore.md) section 3 |
| ML-KEM-768 | `fips203 =0.5.0`, features `default-rng`, `ml-kem-768` | Pure Rust, no `unsafe`, the same maintainer and constant-time claim as `fips204`. Lab input for the hybrid handshake prototype (`labs/pq/src/kem.rs`) only. A shipping KEM needs its own review and audit row first |
| BEP-708 RLPx v5 lab | `curve25519-dalek =5.1.0` (X25519 via `MontgomeryPoint::mul_clamped`, all-zero output rejected), `hmac =0.12.1` with `sha2 0.10` (HKDF-SHA256 per RFC 5869, written in `labs/pq/src/rlpx_v5.rs`), `fips203 =0.5.0` (ML-KEM-768) | Models BSC draft BEP-708 (`docs/pq/hybrid-kem.md`). Checked against RFC 5869 case 1, RFC 7748 section 6.1, and a lab vector that the Go standard library (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`) reproduces byte for byte (`labs/pq/xcheck/bep708`). Lab input only; a shipping RLPx KEM would use `aws-lc-rs` and needs its own row |
| Lab precompiles | `ml-dsa =0.1.2` (EIP-8355), `sha3 =0.10.9` (SHAKE256 for Falcon hash-to-point), Falcon-512 verify written in `labs/pq/src/precompile.rs`, `secp256k1 0.33` as the ECRECOVER reference | Models EIP-8355 and EIP-8052 call shapes and gas. The Falcon code is lab code checked against 200 KATs, not a reviewed implementation. Results: [`precompile-lab.md`](precompile-lab.md) |
| Falcon-512, profile pair (`ecdsa+falcon512`) | `fn-dsa =0.4.0` (Thomas Pornin), no default features, in `xone-pq-profile` only | Pure Rust, keygen and verify integer-only; signing uses native `f64` on x86_64 and aarch64 (SSE2/NEON, strict IEEE-754) and emulated floats elsewhere, constant-time on a best-effort basis per its README. Implements the pre-draft FN-DSA (FIPS 206 not published): its README says keys and signatures may change before 1.0, hence the exact pin. The profile stores header `0x29` and restores `0x39` for the pinned FN-DSA verifier. The NTT key representation and little-endian hash-to-point differ from the round-3 EVM verifier. See the [5053 wire notes](../../labs/pq/signet/README.md#the-5053-run). Not audited |
| Falcon-1024, profile pair (`ecdsa+falcon1024`) | Same `fn-dsa =0.4.0` pin, degree 1,024 | Uses NTT key coefficients and little-endian hash-to-point. The profile stores header `0x2a` and restores `0x3a` for FN-DSA verification. See the [Falcon-1024 vectors](../../spec/pq/vectors/README.md#files). Not audited |

Not in the lab: FFI libraries (R7-R10), `libcrux` (R11, R12). Reasons are in the rows. A pure-Rust choice means no C toolchain and no FFI in the lab, as the task asked.

### 2b. Shipping code path, `rlpx-pq` feature only (7 Dec 2026)

| Role | Crate and pin | Where it is used | Rollback |
|---|---|---|---|
| ML-KEM-768 (`aws_lc_rs::kem::ML_KEM_768`), X25519 (`aws_lc_rs::agreement`), HKDF-SHA256 (`aws_lc_rs::hkdf`) | `aws-lc-rs =1.19.0` (`aws-lc-sys =0.47.0`), already linked for rustls; features `aws-lc-sys`, `alloc` | `crates/xone-net/src/ecies_pq/kem.rs`, built only with the default-off cargo feature `rlpx-pq` (BEP-708 RLPx v5, experimental, devnet-only, `--rlpx.pq`). Not in any release profile. | Delete the feature and `src/ecies_pq`: one revert, no datadir or wire state survives. |

This row is a use of a library that is already in the tree, not an approval of it. It is not module validation and it carries no assurance claim; section 4 and section 8 apply to it as they do to the TLS provider above. ML-KEM key generation and encapsulation are random in this API, so the deterministic lab vector covers the key schedule and X25519 only.

### 2a. Secret destruction rule (pass/fail)

A PQ library that a fork ships must destroy its secret and intermediate values as soon as it no longer needs them. FIPS 203 s.3.3, FIPS 204 s.3.6.3, FIPS 205 s.3.1 and SP 800-227 s.3.2 rule RS5 state this duty. The library must enable its `zeroize` feature, or show an equal behavior. A library that does neither fails the rule. Section 6, column "Zeroization of secrets", records the state of each row. The lab follows the same rule: `pqkey` keeps the root, derived seeds and stored secrets in `zeroize::Zeroizing`.

## 3. Register: identity and supply chain

| Id | Crate and version | Standard implemented (as stated by the crate) | Licence | Maintainer and owners | Release cadence (crates.io) | Direct and transitive crates (`cargo tree -e normal`) |
|---|---|---|---|---|---|---|
| R1 | `ml-dsa 0.1.2` (2026-10-31) | FIPS 204 final. ML-DSA-44, -65, -87 | Apache-2.0 OR MIT | RustCrypto. Owners: user `tarcieri` and team `rustcrypto:signatures` | 22 versions since 2023-08-24. 0.1.0 on 2026-05-17, 0.1.1 on 2026-06-05, 0.1.2 on 2026-10-31 | 27 with default features; 21 with the lab features |
| R2 | `ml-kem 0.3.4` (2026-10-31) | FIPS 203 final. ML-KEM-512, -768, -1024 | Apache-2.0 OR MIT | RustCrypto. `tarcieri` and team `rustcrypto:kems` | 24 versions. 0.3.0 on 2026-04-28, 0.3.3 on 2026-10-17, 0.3.4 on 2026-10-31 | 21 |
| R3a | `slh-dsa 0.1.0` (2024-08-18) | "Implemented based on the FIPS-205 Standard". CHANGELOG: updated from the initial public draft to final | Apache-2.0 OR MIT | RustCrypto (`tarcieri`, `rustcrypto:signatures`) | Stable line frozen since 2024-08-18 (a 0.0.3 backport appeared in 2025). Not a recent release | 28. Resolves `signature 2.3.0-pre.7`, a pre-release, and requires `hybrid-array 0.2.0-rc.8` in its manifest |
| R3b | `slh-dsa 0.2.0-rc.5` (2026-04-28) | Same | Apache-2.0 OR MIT | Same | Pre-release only: rc.0 2025-09-13 to rc.5 2026-04-28. No stable 0.2 | 32 |
| R4 | `fips204 0.5.0` (2026-10-23) | FIPS 204 final (August 13, 2024). Three sets | MIT OR Apache-2.0 | IntegrityChain; single crates.io owner `integritychain`. SECURITY.md: "volunteers on a reasonable-effort basis" | 0.4.6 on 2024-12-22, then 0.5.0 on 2026-10-23: 22 months with no release | 22 |
| R5 | `fips203 0.5.0` (2026-10-23) | FIPS 203 final | MIT OR Apache-2.0 | Same maintainer | 0.4.3 on 2025-02-25, then 0.5.0 on 2026-10-23 | 23 |
| R6 | `fips205 0.5.0` (2026-10-23) | FIPS 205 final. All 12 sets | MIT OR Apache-2.0 | Same maintainer | 0.4.1 on 2024-12-23, then 0.5.0 on 2026-10-23 | 25 |
| R7 | `pqcrypto-mldsa 0.1.2` (2025-08-05) | Bindings to PQClean ML-DSA-44, -65, -87 (`clean`, `avx2`, `aarch64`) | MIT OR Apache-2.0 | `thomwiggers` | 0.1.0 2024-11-04, 0.1.1 2025-02-27, 0.1.2 2025-08-05. **Marked unmaintained**: RUSTSEC-2026-0166 (2026-06-04). The upstream PQClean repository is archived on GitHub (last push 2026-08-04) | 7, +7 build (`cc`, `glob`, ...) |
| R8 | `pqcrypto-mlkem 0.1.1` (2025-08-05) | Bindings to PQClean ML-KEM | MIT OR Apache-2.0 | `thomwiggers` | 0.1.0 2024-10-24, 0.1.1 2025-08-05. Unmaintained: RUSTSEC-2026-0161 | 6, +7 build |
| R9 | `pqcrypto-sphincsplus 0.7.2` (2025-08-05) | Bindings to PQClean `sphincs-*-simple` (SPHINCS+ round 3.1 names). The vendored `crypto_sign/` has only `sphincs-*-simple` directories, from `mkannwischer/sphincsplus` (per `META.yml`), and no `slh-dsa` directory. FIPS 205 Appendix A lists differences from the SPHINCS+ submission, so **not shown to implement FIPS 205** (no vectors were run) | MIT OR Apache-2.0 | `thomwiggers` | 19 versions since 2019. Unmaintained: RUSTSEC-2026-0160 | 6, +7 build |
| R10 | `oqs 0.11.0` (2025-05-01), `oqs-sys 0.11.0+liboqs-0.13.0` | Bindings to liboqs **0.13.0** (vendored). Its README (0.13.0) says its SPHINCS+ implementations track round 3, not FIPS 205. Upstream liboqs 0.16.0 (2026-07-09) lists ML-DSA from `mldsa-native` and SLH-DSA from `slhdsa-c` (tier 3, "Community"). The Rust crate has not followed: no release since 2025-05-01, though the repository had a commit on 2026-09-28 | MIT OR Apache-2.0 for the crate. liboqs: MIT in general, with third-party modules under their own licences (`liboqs/LICENSE.txt`; subfolder licences not reviewed) | Owners: `thomwiggers` and team `open-quantum-safe:liboqs-rust-release-managers` | 13 versions since 2017. Old RustSec entries RUSTSEC-2022-0045 and -0047 (SIKE, Rainbow) are patched from 0.7.2 and do not affect 0.11.0 | 6, **+31 build** (`bindgen`, `clang-sys`, `cmake`, `regex`, ...). Needs `cmake` and `libclang` on the build host |
| R11 | `libcrux-ml-dsa 0.0.11` (2026-10-07) | FIPS 204. Portable and AVX2 code | Apache-2.0 | Cryspen: `franziskuskiefer`, `keks`, team `celabshq:crates` | 19 versions since 2025-09-10. Pre-1.0 (0.0.x). Four RustSec advisories in 2026 (section 4) | 17 |
| R12 | `libcrux-ml-kem 0.0.11` (2026-10-07) | FIPS 203. Portable, NEON and AVX2 code | Apache-2.0 | Cryspen, same owners | 26 versions since 2024-07-02 | 12 |
| B1 | `k256 0.13.4` (baseline, not PQ) | secp256k1 ECDSA | Apache-2.0 OR MIT | RustCrypto | 0.14.0 exists (2026-07-08); the workspace is on 0.13.4 | 40 with the workspace features |

Excluded: `pqcrypto-dilithium 0.5.0` (2023-10-16) and `pqc_dilithium 0.2.0`. They implement pre-standard CRYSTALS-Dilithium, not FIPS 204.

## 4. Register: assurance

| Id | Independent audit (scope and date, or "none") | Constant-time and side-channel evidence | Conformance vectors | Advisories (RustSec, 2026-11-11) |
|---|---|---|---|---|
| R1 | **none**. README: "has never been independently audited!" | **No claim** in README or docs. Source comments say division and NTT use constant-time forms. History says otherwise is possible: RUSTSEC-2025-0144 (CVE-2026-22705): timing side-channel from a hardware divide in `Decompose` during signing, patched from 0.1.0-rc.3 (0.1.2 is patched). CHANGELOG 0.1.2 lists "Fixed constant time issues" | `tests/README.md`: NIST ACVP key-gen, sig-gen, sig-ver files (commit 65370b8 of ACVP-Server). Also Wycheproof and proptests in the repository. The ACVP JSON files are not inside the published `.crate`, so this was not re-run | RUSTSEC-2025-0144, patched in 0.1.2 |
| R2 | **none**. README: "has never been independently audited!" | **No claim** in README. CHANGELOG 0.3.3: "Eliminate secret-dependent CBD table lookups". 0.3.4: "Harden reduction", "Harden equality testing", "Harden zeroization" | Wycheproof in `tests/` | none found |
| R3a, R3b | **none**. README: "has never been independently audited!" | No claim | ACVP keygen, sig-gen, sig-ver tests and known-answer tests in `tests/` (0.1.0) | none found |
| R4 | **none claimed.** No audit mentioned in README or SECURITY.md | README claim: key generation and signing "do not branch on secret data" within one attempt. Rejection sampling makes the attempt count vary. "Checked by source review and by the dudect measurements". Source-level only: "the compiler and CPU are trusted"; verify makes no constant-time claim. Dudect output not re-run here | README: NIST ACVP key-gen, sig-gen, sig-ver (incl. HashML-DSA), C2SP Wycheproof, CCTV accumulated tests. Only the key-gen file is in the `.crate` | none found |
| R5 | **none claimed** | README claim: key generation, encapsulation and decapsulation do not branch on secret data, apart from expanding the matrix from the public seed. Source-level, dudect | NIST ACVP key-gen and encap/decap | none found |
| R6 | **none claimed** | README claim: key generation and signing "never branch, loop or index memory on secret data". Source-level, dudect. Verify: no claim | NIST ACVP key-gen, sig-gen, sig-ver (incl. HashSLH-DSA) | none found |
| R7, R8, R9 | **none.** PQClean `SECURITY.md`: implementations "have not been subjected to rigorous security audits or formal security validations", "best suited for research purposes", production use "should be preceded by a detailed expert security review" | PQClean README requirement list: "No branching on secret data (dynamically checked using valgrind)" is an **unchecked** box (`[ ]`), as is "No access to secret memory locations". So no automated constant-time check is claimed. The wrapper crates add no claim | PQClean functional tests and NIST KATs (`META.yml` has KAT hashes). Not re-run | R7 RUSTSEC-2026-0166, R8 RUSTSEC-2026-0161, R9 RUSTSEC-2026-0160, plus `pqcrypto-internals` RUSTSEC-2026-0163 and `pqcrypto-traits` RUSTSEC-2026-0162. All: informational, unmaintained, no patch, upstream archived |
| R10 | **none.** liboqs README (vendored 0.13.0 and upstream 0.16.0): "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA", "has not received the level of auditing and analysis that would be necessary to rely on it for high security use" | **No claim** in the vendored README. Not checked in the upstream docs folder (not vendored) | liboqs ships its own tests. Not re-run | none for 0.11.0 |
| R11 | **none stated** in the README. Not an audit: README says the portable and AVX2 code for field arithmetic, NTT and serialization is formally verified with `hax` and F*. Verification scope is a subset of the code | README: nothing on constant time beyond the `libcrux-secrets` dependency (secret-independence types). For ML-KEM the README says constant-time operations are "best-effort", validated "via inspection of the generated assembly" | ACVP feature flag present. Not re-run | **RUSTSEC-2026-0076** panic in hint decoding during verification (fixed 0.0.8), **-0077** wrong signer-response norm check in verification (0.0.8), **-0125** AVX2 verification accepts a crafted invalid signature under a maliciously generated key (0.0.9), **-0126** AVX2 did not fully reduce, notice (0.0.9). Dependencies: `libcrux-sha3` -0074 (0.0.8), -0207 and -0208 (0.0.10), `libcrux-secrets` -0212 (0.0.6; wrong constant-time select on aarch64), `libcrux-intrinsics` -0133 (0.0.4). 0.0.11 resolves `libcrux-sha3 0.0.11`, `libcrux-secrets 0.0.7`, `libcrux-intrinsics 0.0.9`: all above the patched versions |
| R12 | **none stated**. README: portable and AVX2 code, and the generic high-level code, formally verified (`hax`, F*). Status file `proofs/verification_status.md` not in the `.crate` | README: constant-time is "best-effort"; `check-secret-independence` feature type-checks secret independence at compile time for the portable path; off by default | Not re-run | none for `libcrux-ml-kem` itself; shares the `libcrux-sha3`, `-secrets`, `-intrinsics` advisories above |
| B1 | NCC Group, report linked from the README: `research.nccgroup.com/2023/08/30/public-report-entropy-rust-cryptography-review/`. README: two high severity issues were found (ECDSA and Schnorr) and "have since been corrected". The audited version is not stated in the README. Scope beyond that was not read | README: designed so secret-dependent operations run in constant time using `subtle`. "Not suitable" for processors with variable-time multiplication | Not run | See section 5: `crypto-bigint 0.5.5` |

## 4a. Machine-checked assurance decision (7 Dec 2026)

Option (a) chosen, 2026-12-07: no formal-verification work now.

Why: R11 (`libcrux-ml-dsa 0.0.11`) is pre-1.0, its `hax` and F* verification covers a subset of the code, it has 35 `unsafe` lines, and RUSTSEC-2026-0076, -0077, -0125 and -0126 were read against it. The lab pins `ml-dsa =0.1.2` and `fips204 =0.5.1`.

Stated assurance level for the PQ verifiers a fork would ship: known-answer vectors (ACVP, Wycheproof) plus differential fuzzing across two implementations. Nothing more is claimed. This register makes no correctness or security claim.

Machine-checked scope per register row:

| Rows | Machine-checked scope |
|---|---|
| R11, R12 | A subset only: portable and AVX2 field arithmetic, NTT and serialization, via `hax` and F*, as the README says. Not read or re-run by us. |
| R1 to R10, B1 | None stated in the README; not checked further. |

Constant time stays the dudect item in [cost-lab-plan.md](cost-lab-plan.md).

Revisit before gate Q-3 (independent audit) of any governed fork ([proposals/governance-activation.md](proposals/governance-activation.md)), or earlier when a 1.0 library has a verified verify path and no open advisories.

## 5. Observation for the security owner: shipping tree, not PQ

`cargo tree -p xone -e normal -i crypto-bigint` shows `crypto-bigint 0.5.5` in the shipping binary through `k256 0.13.4` (`xone-primitives`). RustSec has **RUSTSEC-2026-0387** (2026-10-23, `crypto-bigint`): "Multiple timing variability issues in operations intended to be constant-time", patched from 0.7.6, no unaffected range listed, so 0.5.5 is not patched. Whether the 0.5.x line contains the listed branches was not checked. The shipping paths use ECDSA recovery and verification on public data; the exposure is signing with a secret key (test code, the planned signer). A `k256 0.14.0` exists (2026-07-08). Upgrading `k256` is a separate item; this lab does not change the shipping tree. The same advisory database also lists `cmov`, `ctutils` and `keccak` entries that the lab's PQ tree already satisfies (`cmov 0.5.4`, `ctutils 0.4.8`, `keccak 0.1.6` are above the patched versions).

## 6. Register: engineering

| Id | Entropy source | Zeroization of secrets | Platform support | unsafe, asm and FFI (grep, not geiger) |
|---|---|---|---|---|
| R1 | OS RNG through the `getrandom` feature (`Generate`). `sign_randomized` takes a caller `TryCryptoRng` (rand_core 0.10). The default `Signer` impl is the deterministic FIPS 204 variant | Optional feature `zeroize`, **off by default**. `SigningKey` has a `Drop`; `ZeroizeOnDrop` only with the feature. 0.1.2 wires `shake/zeroize`. The lab enables it, pinned at `=0.1.2` (section 2a) | `no_std`. MSRV 1.87. Pure Rust with no `unsafe`, so no SIMD intrinsics: portable code only | 0 `unsafe` in 3,899 lines of `src/`. No `forbid(unsafe_code)` attribute, so it is not enforced. No asm, no FFI |
| R2 | OS RNG or caller RNG | Optional feature `zeroize` ("memory zeroing for all cryptographic secrets"), off by default | `no_std`. MSRV 1.87 | 0 `unsafe` in 2,603 lines |
| R3a | Caller `rand_core 0.6` RNG | No `zeroize` reference in `src/` (0) and no `Drop` impls | MSRV 1.75 | 0 in 3,370 lines |
| R3b | Same | Optional `zeroize` feature, 2 `Drop` impls | `no_std`, MSRV 1.85 | 0 in 3,631 lines |
| R4 | `rand_core 0.6` `OsRng` through `default-rng`; `*_with_rng` for a caller RNG; seed functions | `zeroize` is a normal dependency. Key types derive `Zeroize, ZeroizeOnDrop` (`src/types.rs`) | `no_std`, no heap allocation, MSRV 1.85. Embedded target: `default-features = false`. `default-rng` does not build on targets without a `getrandom` backend (README). C shared library and WASM demo exist in the repository | 0 `unsafe` in 4,278 lines. README: "without any unsafe code". No asm, no FFI in the crate |
| R5 | Same pattern | Same | Same | 0 in 2,620 lines |
| R6 | Same pattern. Hedged or deterministic signing is a caller parameter (`hedged`) | Same. `DummyRng` for seed-based keygen wipes itself on drop | Same | 0 in 3,802 lines |
| R7 | `PQCRYPTO_RUST_randombytes` in `pqcrypto-internals` calls `getrandom::fill`; panics over FFI if the RNG fails | None in the Rust wrapper (0 `zeroize`, 0 `Drop`). Key types are plain byte-array newtypes. The C code makes no zeroization claim in the README | Needs a C compiler. README lists `clean`, `avx2` and `aarch64` variants "if supported"; optional `neon` feature. `wasi` needs `WASI_SDK_DIR`. `no_std` wrapper | 42 `unsafe` lines in 4,467 lines of wrapper. C: about 44,000 lines for the three ML-DSA directories (clean, avx2, aarch64), 8 `.S` assembly files in the `ml-dsa-65` directory (aarch64), 0 inline `asm`. **FFI: yes** |
| R8 | Same | Same | Same | 18 `unsafe` lines in 1,268 lines. C: about 33,400 lines, 9 `.S` files in `ml-kem-768`. FFI: yes |
| R9 | Same | Same | Same | 96 `unsafe` lines in 9,081 lines. C: about 70,400 lines for the `sphincs-*` directories. FFI: yes |
| R10 | liboqs `OQS_randombytes` (inside liboqs; not inspected). The wrapper exposes the C API | None in the Rust wrapper (0 `zeroize`). `SecretKey` is a plain buffer newtype. liboqs has `OQS_MEM_cleanse` (`common.c`) | Needs `cmake`, `libclang` (bindgen) and a C toolchain. `vendored` feature is on by default and builds the bundled liboqs 0.13.0. The README says the default features pull in OpenSSL through `oqs-sys`. `non_portable` feature for CPU-specific builds. `no_std` possible only with default features off | 57 `unsafe` lines in 1,259 lines of wrapper, plus the `oqs-sys` bindgen layer. C in the vendored liboqs: about 23,000 lines `ml_dsa`, 84,000 `ml_kem`, 56,000 `sphincs`, 13,000 common; 12 `.S` files in `ml_dsa`. **FFI: yes** |
| R11 | Caller supplies randomness as bytes. README example uses the OS RNG and says that is "not recommended", prefer a NIST DRBG | No `zeroize` reference in `src/` (0) | `no_std` (default `std` feature). Portable, plus AVX2 and NEON through the `simd256` and `simd128` features. `libcrux-secrets` has aarch64 inline assembly (see RUSTSEC-2026-0212) | 35 `unsafe` lines in 13,604 lines, `#![deny(unsafe_code)]` at the root with `allow` in the AVX2 modules (`simd/avx2/ntt.rs`, `invntt.rs`, `samplex4.rs`, `instantiations/avx2.rs`). Dependencies (`libcrux-intrinsics`, `libcrux-sha3`, `libcrux-secrets`) hold more and are not counted |
| R12 | Caller supplies randomness. Optional `rand` feature | No `zeroize` reference in `src/` (0) | `no_std`, portable, NEON, AVX2 | 50 `unsafe` lines in 21,020 lines, `#![deny(unsafe_code)]` |
| B1 | `k256` signs with RFC 6979 (deterministic); no RNG | `ecdsa 0.16.9` `SigningKey` implements `ZeroizeOnDrop` | `no_std` | 0 `unsafe` (`#![forbid(unsafe_code)]`) |

## 7. Pinned crate files

SHA-256 of the `.crate` files read. Re-pinning needs a new row and a new access date.

| Crate | SHA-256 |
|---|---|
| `ml-dsa-0.1.2` | `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c` |
| `ml-kem-0.3.4` | `84ca78b66f46050d49fa21693ae8adab2081d8101b65d8067316b6b70b64a0d1` |
| `slh-dsa-0.1.0` | `069c0368c5352eeea0134fa9bfd45feb28c5c5412719b2db81c12c784adb1aef` |
| `slh-dsa-0.2.0-rc.5` | `371c02fe34044d8866ddf7cb0e8204a87ef31a39f0408bed41c4253ea9dd61ed` |
| `fips204-0.5.0` | `a823e139c2d539b1b735d31cdce8b0b356671585eac3d54dec79d1d15052093b` |
| `fips203-0.5.0` | `602e37d80ffd53e1b6037a91bbc471d94bd18a6d1f86493b721b7ef4609a013c` |
| `fips205-0.5.0` | `4a5a5dcc490a93ad15deabf0534af8b2b6e9d20e01e8066f6fcba4da7e316100` |
| `pqcrypto-mldsa-0.1.2` | `f9f812cd126a2582599478a434fea75937b4b05d234c64a49e0cea129e130528` |
| `pqcrypto-mlkem-0.1.1` | `eb14d207f3749e8a59a026c22ceaa72d70fff931cfbf4c8d9b08f3fc56dc6e60` |
| `pqcrypto-sphincsplus-0.7.2` | `4f6ff8925443869aab1332bb8b0fe3b75cf113516bccf05da4dc71bc33162252` |
| `pqcrypto-dilithium-0.5.0` | `685de0fa68c6786559d5fcdaa414f0cd68ef3f5d162f61823bd7424cd276726f` |
| `oqs-0.11.0` | `48caac02cf42ba00b865a747e332828a75341d97ae35ad1ae9785e56de212e78` |
| `oqs-sys-0.11.0+liboqs-0.13.0` | `ac6d66ee528a895ce5cc08851698d109c5d7ee5d7a0b3b40d61550eda91e414f` |
| `libcrux-ml-dsa-0.0.11` | `31f8706f014055bed7b2706efb8e646e4590d95e447dfc146be2ed4705920dda` |
| `libcrux-ml-kem-0.0.11` | `4ceed00367748ec0b545bc4a7b0521f8c9fd476d02484340f0a95b0f45f828cd` |

## 7a. Vector sources run against the lab verifiers (2026-12-05)

| Source | Pin | Run against | Result |
|---|---|---|---|
| Bor pull request `mldsa65Verify.json`, sha256 `a478e1d1f5d2233e43f02afca387d535689b5bac5c1c962a5116d95bf412a88d` | head `133a55d9252d4b21c140fe1a3d1507dc71d14493` | lab `MLDSA65` precompile (`ml-dsa` 0.1.2) and `fips204` 0.5.0 | 362 of 362 rows give Bor's 1/0 (three ACVP-derived rows not copied) |
| Bor pull request `slhdsaSha2128sVerify.json`, sha256 `f9b5034d7fd4f0ba1688c198a147bfa5a18d8081d24db0e73643e4c67193838d` | same head | `fips205` 0.5.0, SLH-DSA-SHA2-128s (the scheme of id `0x0004`) | 76 of 76 rows match |
| C2SP Wycheproof `mldsa_{44,65,87}_sign_{seed,noseed}_test.json` (Apache-2.0) | `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` | `ml-dsa` (seed files) and `fips204` (all) | 438 of 438 non-`Internal` rows |
| NIST ACVP-Server ML-DSA keyGen, sigGen, sigVer (private tree, no licence file) | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | `ml-dsa` and `fips204` | subset passes |
| `ml-dsa` vs `fips204` sign/verify cross-test (44, 65, 87) | n/a | `labs/pq/tests/mldsa_cross.rs` | passes |

Committed subsets and the commands for the full runs: `labs/pq/testdata/bor-2516/README.md`, `wycheproof-sign/README.md`. Lab only; no scheme is active.

## 7b. Verdict-freeze rule for consensus verify libraries

A consensus verify library is a crate whose accept or reject answer decides block, transaction, precompile or quorum-certificate validity. Rule:

1. A version change of a consensus verify library is a consensus change, not a dependency refresh. This includes a change of the native code it resolves to (for example `secp256k1-sys`), even when only `Cargo.lock` changes.
2. Before merge, the change shows identical verdicts between the old and the new version across the full KAT, ACVP, Wycheproof and project vector sets of that library. "Identical" means the same accept or reject on every row, not only the same pass count.
3. Any verdict change ships only behind a fork row: the bump merges only as that fork row's change, the verdicts stay identical until the row activates, and every differing row is listed in the record of item 4 and covered by the row. A bump with a verdict change and no fork row does not merge. Adding a fork row is an owner decision; this section adds none and sets no fork block.
4. The vector run is part of the bump itself, and its result (old and new version, vector sets, row counts, date) is recorded in the table below.

Covered crates. Pins are from `Cargo.toml` and `Cargo.lock` at the head this section was written against.

| crate | pin | vector sets | last verdict check |
|---|---|---|---|
| `ml-dsa` | `=0.1.2` (`crates/xone-evm/Cargo.toml`, optional, feature `pq-devnet`; lock 0.1.2) | Bor `mldsa65Verify.json`, Wycheproof ML-DSA seed files, ACVP subset, `ml-dsa` vs `fips204` cross-test (section 7a) | unknown: section 7a records runs on this pin only; there is no old-versus-new record |
| `fips205` | `=0.5.0` (`crates/xone-evm/Cargo.toml`, optional, feature `pq-devnet`, feature `slh-dsa-sha2-128s`; lock 0.5.0) | Bor `slhdsaSha2128sVerify.json`, ACVP SLH-DSA subset (section 7a) | unknown: section 7a records runs on this pin only; there is no old-versus-new record |
| `secp256k1` (libsecp256k1 binding: ecrecover, and the recovery step of seal and quorum-certificate checks via `xone-primitives`) | `0.33` (workspace `Cargo.toml`, range, not exact; lock 0.33.1 with `secp256k1-sys` 0.14.1) | project vector: `crates/xone-evm/tests/precompile_backends.rs` against `tests/data/precompile_backends.txt` (output hashes recorded on the previous backends); Wycheproof and other sets for this crate: unknown | unknown: the test compares to a file recorded on the previous backends, with no dated old-versus-new run on file |
| `k256` (low-S check of seals and quorum certificates in `xone-consensus`) | `0.13` (workspace `Cargo.toml`, range, not exact; lock 0.13.4; the lock file also holds 0.14.0 for other dependents) | project unit tests in `crates/xone-consensus/src/v2/cert.rs`; other sets: unknown | unknown: no old-versus-new record |

15 Dec 2026: `Cargo.lock` now holds `lean_xmss` 0.1.0 twice. One is the existing 144-bit pin, leanVM `c61a17c4`, unchanged. The other is a second lab-only package, `lean_xmss_160`, which is [leanVM’s 160-bit change](https://github.com/leanEthereum/leanVM/pull/1182) at `54f18e6c` (160-bit set, 40-byte public key, 2,264-byte signature). `ci/verdict-freeze.lock` records both. This is not a version change of the 144-bit library. Every 144-bit accept and reject path still resolves to the same source, so there is no old-versus-new pair for item 2. The 160-bit library is a new verify path of a new lab row pair (`ecdsa+leanxmss160`), off in every default and release build. Its verdicts are covered by the `xone-pq-profile` and `xone-consensus` lab tests: accepted at its leaf, refused by the 144-bit verifier and for another message. No KAT, ACVP or Wycheproof set exists for it yet. If upstream changes the parameters, this is a new pin and keys made on `54f18e6c` must be regenerated.

16 Dec 2026: the 160-bit leanVM pull request merged on 15 Dec 2026 as `f8e8dad1` (head `1c463adf`). Between `54f18e6c` and the merge commit `crates/lean_xmss` changes only in secret wiping and a `hash_secret` refactor of the same hashes, and `crates/lean_xmss/tests/` (the known answer, its 11 reject cases and the pinned pruned public keys) is byte-identical (SOURCE-READ, `git diff`). Those upstream known answers are now copied to `conformance/pq-sig/leanxmss160/` and run against the pin by `crates/xone-pq-profile/tests/leanxmss160_upstream_kat.rs`, through the serial and the parallel key build. The pin stays on the fork commit `0f4c99b4`, because upstream has no parallel key build; no key made on the pin changes.

15 Dec 2026, leanxmss160 parallel keygen: `lean_xmss_160` moves to the fork commit `0f4c99b4` (`AnilChinchawaleXDC/leanVM`, branch `xmss-parallel-keygen`), which is `54f18e6c` plus a parallel, resumable key build (`pruned_parallel`). The verify path, the signature and the public key are unchanged (the commit adds a build function and touches no verify code), so there is no old-versus-new verdict pair; `ci/verdict-freeze.lock` is unchanged (still `lean_xmss 0.1.0 0.1.0`). The lab tests of `xone-pq-profile` and `xone-consensus` still pass on it. See `docs/pq/leanxmss160-parallel-keygen-2026-12-15.md`.

17 Dec 2026: the record also names `sha3` (every version the lock holds: `0.10.9`, `0.11.0`, `0.12.0`), `fn-dsa` `0.4.0` and `slh-dsa` `0.2.0`, and the resolved commit of each `lean_xmss` git source. No version of those crates moved. Check (b) now requires an exact pin for `sha3`, `fn-dsa` and `slh-dsa` as well. `labs/pq/tests/verdict_freeze.rs` compares Falcon-512 and Falcon-1024: each fitting round-3 known-answer vector through the devnet verifier and through `fn-dsa`, one fixed `fn-dsa` signature per degree, a flipped message byte of every fitting vector, and a flipped signature byte of the first vector and of the fixed signature. The two verifiers do not accept each other's signatures. Both reject a mutated one.

17 Dec 2026: `fips204` moves from `=0.5.0` to `=0.5.1`. The 0.5.1 release is the same API. It reduces every input of the inverse NTT, which closes a possible 32-bit overflow while verifying a chosen public key and signature (RUSTSEC-2026-0682). The release notes say results are unchanged except on inputs that overflowed, and that no such input is known. `ci/verdict-freeze.lock` records 0.5.1. The rows of `labs/pq/testdata/verdict-freeze/verdicts.tsv` are `ml-dsa` and `fips205`; they do not call `fips204`, so that file is unchanged. The crate is a dev-dependency of the node crates and a normal dependency of `pq-lab` and the fuzz crate.

Two of the four rows are ranges, not exact pins. A range lets `cargo update` change a verdict path without a diff in `Cargo.toml`, only in `Cargo.lock`.

Lab check for `ml-dsa` and `fips205` (implemented, lab only): `labs/pq/tests/verdict_freeze.rs` runs the committed Bor and Wycheproof rows and fixed mutations of the Bor rows (bit flips, truncation) through the pinned libraries and compares each accept or reject with `labs/pq/testdata/verdict-freeze/verdicts.tsv`; it lists every differing row. It also fails when `Cargo.lock` or the exact pin in `crates/xone-evm/Cargo.toml` or `labs/pq/Cargo.toml` differs from the `# pin` lines of that record, so a bump cannot merge without the record being re-made on purpose (`PQ_LAB_VERDICT_BLESS=1`; the reviewer checks that no verdict moved, or that the move is behind a fork row). It compares one version with the record of the previous one; it does not run old and new side by side. `secp256k1` and `k256` are not covered by it.

Local check for every covered crate (implemented; no workflow edit while Actions is on hold): `ci/check-verdict-freeze.sh`, run by `make premerge` with the lab run `cargo test -p pq-lab --test verdict_freeze`. It (a) fails when `Cargo.lock` holds another version of a covered crate than `ci/verdict-freeze.lock` says (`ml-dsa`, `fips204`, `fips205`, `sha3`, `fn-dsa`, `slh-dsa`, `lean_xmss`, `secp256k1` and its native `secp256k1-sys`, `k256`; every version in the lock, so a lockfile-only bump fails too). For a git package, (a) also compares the resolved commit, so a `lean_xmss` revision change fails while the version stays `0.1.0`. It (b) fails when a `Cargo.toml` declares `ml-dsa`, `fips204`, `fips205`, `sha3`, `fn-dsa` or `slh-dsa` without an exact `=` pin, and (c) fails when the `# pin` lines of the lab verdict record are not the recorded versions. A bump therefore lands only in a change that also edits `ci/verdict-freeze.lock`, which is where the reviewer asks for the old-versus-new vector run of item 2 and the dated row of the table above. It does not run the old version itself; for `secp256k1` and `k256` the vector sets of item 2 are still to be named.

## 8. What this register does not establish

- No library was reviewed by a person. Vector runs are listed in section 7a; they are not an audit.
- A reduced dudect-style harness exists (`labs/pq/tests/timing_dudect.rs`, row Q10 of [cost-lab-plan.md](cost-lab-plan.md)) for R1, R4, R5 and R6 (sign, decapsulate). R2, R11 and R12 are not covered. No Valgrind harness exists. Stock Valgrind memcheck would not flag variable-latency instructions such as division, so it could not have found the R1 advisory class. Claims above are the crates' own statements or advisories.
- Timing results, dudect only, wording "no leak detected at n samples" or "leak detected". Label: shared build host under load; a pass is weak evidence, not a constant-time claim. Run of 7 Dec 2026, release build, one pinned core, n = 20,000, threshold max |t| > 4.5, load average 11.9 to 19.3 around the runs:

| Id | Operation | dudect result | memcheck result |
|---|---|---|---|
| R1 | ML-DSA-65 sign | no leak detected at n=20,000 (max \|t\| 1.76), after the harness fix below | no harness |
| R4 | ML-DSA-65 sign | no leak detected at n=20,000 (max \|t\| 1.65) | no harness |
| R5 | ML-KEM-768 decapsulate | no leak detected at n=20,000 (max \|t\| 1.13) | no harness |
| R6 | SLH-DSA-SHAKE-128f sign | no leak detected at n=20,000 (max \|t\| 1.87) | no harness |

- R1 first run reported "leak detected" (max |t| 63.62 at n=20,000; 199.53 at n=200,000). The attempt-count check found a harness confound: `ml-dsa` `Signer::sign` is deterministic, so the fixed-key class had one constant rejection-attempt count. With a fresh random `rnd` per call the row shows no leak at n=20,000. R1 was not marked ineligible.
- Proposed rule (approved by the owner 7 Dec 2026): "no leak detected" at the written n is required for a library to be eligible before Gate Q-3. A result is input to the audit, not a replacement for it.
- Counts of `unsafe` do not include dependencies and are not a `cargo geiger` report.
- RustSec was read as of 2026-11-11. An empty result means no entry in that database, not that no bug exists.
- Not covered: `mldsa-native` and `slhdsa-c` (the upstream C code liboqs 0.16.0 now uses), other languages, hardware modules, and any library not on crates.io.

## 9. Sources

- crates.io API: `https://crates.io/api/v1/crates/<name>`, `/versions`, `/owners`.
- RustSec advisory database: `https://github.com/rustsec/advisory-db/tree/main/crates/<name>` (entries named above).
- liboqs 0.16.0 README: `https://github.com/open-quantum-safe/liboqs/blob/main/README.md`; release list `https://github.com/open-quantum-safe/liboqs/releases` (0.16.0 on 2026-07-09). liboqs-rust: `https://github.com/open-quantum-safe/liboqs-rust`.
- PQClean archived status: `https://github.com/PQClean/PQClean` (archived flag, last push 2026-08-04); RustSec text cites `PQClean/PQClean#604`.
- NCC Group, Entropy Rust Cryptography Review (linked from the `k256` README): `https://research.nccgroup.com/2023/08/30/public-report-entropy-rust-cryptography-review/` (not read in full).
