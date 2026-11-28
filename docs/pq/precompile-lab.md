# PQ signature-verify precompiles in the lab build, 2026-11-27 (#2979)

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
| Falcon-512, NIST round 3 KAT | `falcon512-KAT.rsp` from ZKNoxHQ/ETHFALCON `5d60fa17` | 100 | pass with SHAKE256; fail with Keccak-PRNG and with a flipped message bit |
| ETHFALCON KAT (Keccak-PRNG) | `ethfalcon512-KAT.rsp`, same commit | 100 | pass with Keccak-PRNG; fail with SHAKE256 and with a flipped message bit |

Rejected inputs with a test: wrong lengths, a coefficient `>= q` in `pk` or `c`, `-0` in the compressed signature, nonzero padding bits, a well-formed signature against another challenge. The NTT product equals a schoolbook product on a random pair.

Run every Wycheproof case: `labs/pq/testdata/wycheproof-tsv.py <dir> > all.tsv`, then `PQ_LAB_WYCHEPROOF_TSV=all.tsv cargo test -p pq-lab mldsa_wycheproof`.

## 3. Where EIP-8052 is open, and what the lab chose

1. **Bound**: the NIST reference accepts `||(s1, s2)||^2 <= 34034726`; the EIP pseudocode writes `<`. The lab uses `<=`, so the NIST KATs verify. A KAT exactly on the bound would split implementations; the EIP should say `<=`.
2. **Public key domain in `FALCON_CORE`**: the pseudocode says `h` is "in the NTT domain, computed externally", the I/O section says "896 bytes for Falcon-512 public key". The lab takes the coefficient-domain key (the NIST encoding without its header byte) and transforms it inside the call. Taking an NTT-domain key would save one forward NTT, about a third of `FALCON_CORE`.
3. **Keccak-PRNG**: the EIP says the construction "MUST define" the counter width and order but does not. The lab follows the ETHFALCON code: `state = keccak256(salt ++ msg)`, block `k` is `keccak256(state ++ u64_be(k))`, 16-bit big-endian chunks, rejection at 61445. All 100 ETHFALCON KATs agree.
4. **Message length**: the precompile takes a 32-byte message (EIP "Required Checks"). The KATs use longer messages; they go through the same internal `hash_to_point`.
5. **Signature padding**: `s2` is decoded from 626 bytes with zero padding after the encoding; nonzero padding is rejected.
6. **Errors**: `FALCON_CORE` returns empty output on a well-formed invalid signature and fails (all gas) on a malformed one, as the EIP says. EIP-8355 does the opposite (always 32 bytes). A frame-transaction VERIFY frame (#2977) would have to handle both conventions.

## 4. Results (median of three runs; spread = (max - min) / median of the p50s)

Command: `cargo build --release -p pq-lab && target/release/pq-lab --precompiles 2000`, three fresh processes. Raw output: `labs/pq/results/2026-11-27/precompiles-run{1,2,3}.jsonl`.

| Field | Value |
|---|---|
| Date | 2026-11-27, about 19:15 IST |
| Host | shared development VM, 8 vCPU "Intel(R) Xeon(R) Processor", no CPU pinning, not idle (Hive simulation running) |
| Commit | `main` @ `8a19e15c` plus this change; rustc 1.94.0, workspace release profile |
| Pins | `ml-dsa =0.1.2`, `sha3 =0.10.9`, `k256 0.13.4`, `secp256k1 0.30` (libsecp256k1) |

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

## 5. What this means

- **EIP-8355 base gas is low by about 1.6x to 1.8x** against ECRECOVER on the library the lab uses. The EIP says its numbers "require benchmarking". `ml-dsa 0.1.2` is portable code with no AVX2; an AVX2 implementation (libcrux, `implementations.md` R11) may close part of the gap. A gas proposal needs the same run with the implementation a client would ship.
- **Invalid signatures cost the same as valid ones** for ML-DSA (within 3 %), so there is no cheap-reject DoS gap at the draft gas.
- **EIP-8052 gas is adequate** even with the lab's unoptimised NTT. The two-call split costs about 11 % extra over one call because `FALCON_CORE` decodes `s2` again; the 896-byte challenge round-trip is data, not time.
- **Frame-transaction VERIFY budget** (EIP-8141 `MAX_VERIFY_GAS = 100000`): an ML-DSA-87 verify at its draft gas is about 14 % of it, at the ECRECOVER-rate gas about 25 %; Falcon-512 is about 3 %. Either fits one signature per VERIFY frame.
- **XDC account migration** (`pq-tx-type.md`): on time per signature, Falcon-512 (24-27 µs) is close to libsecp256k1 ECRECOVER (31.5 µs) and ML-DSA-44 is 3.5x slower. On bytes, Falcon's 666-byte signature plus 897-byte key against ML-DSA-44's 2,420 plus 1,312 matters more for blocks than the CPU.
- Still missing: a run on an idle validator-class host (docs/perf.md), and the same run with an AVX2 ML-DSA. Nothing here is a recommendation to ship either precompile.
