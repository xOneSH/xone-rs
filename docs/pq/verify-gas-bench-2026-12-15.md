# Verify-only gas benchmark of the PQ schemes, 15 Dec 2026

**Lab record, shared hosts, not producer-class.** It proposes verify gas for lab rows. It changes no consensus gas: no
genesis, fork row or precompile price moves with this record.

## Method (SOURCE-READ)

Two published methods, both computed from the same runs:

- **BSC (bnb-chain/bsc#3927, `core/vm/contracts_pq_test.go` `BenchmarkPQVerify`, head `4d45611b`):** time each
  verifier next to ECDSA verify and price it at the ECDSA rate. Here: ECRECOVER (libsecp256k1, the shipping 0x01
  backend) at 3,000 gas, paired: each of 2,000 rounds times one verify then eight ECRECOVER calls and takes the ratio;
  gas = median ratio x 3,000. This is the rule of [precompile-lab.md](precompile-lab.md) section 9.
- **Tempo (tempoxyz/tempo#9866, merged 11 Dec 2026):** "about 1 gas/ns" of verification above the ecrecover baseline
  (ML-DSA-65: 34 us p50 on aws-lc gives 40,000 = 3,000 + 37,000). Here: 3,000 + p50 ns.

## Runs (MEASURED)

| Field | Box | fleet host |
|---|---|---|
| CPU | Intel Xeon (VM), 8 vCPU, sha_ni, avx2, avx512f | Intel Core i5-13500, 20 threads (P and E cores, no pinning), sha_ni, avx2, governor `powersave`, Linux 6.8 |
| Load | load average 6.5 to 6.8 (other jobs on the box) | load average 28.7 to 33.2 (fleet services; nothing touched) |
| Time | 11:10:19 to 11:10:45 IST (UTC+5:30) | 11:11:26 to 11:12:04 IST (UTC+5:30) |
| How | `nice`, three fresh processes, 2,000 rounds | the same binary copied to the host, `nice -n 19`, three processes, 2,000 rounds |

Binary: `cargo bench --locked -p xone-pq-profile --bench verify_gas --no-run` at this branch (leanSPHINCS 160
change plus this bench), `rustc 1.100.1`, release profile; sha256 `132b0f9a...95e4ec`. Pins: `ml-dsa =0.1.2`,
`fips205 =0.5.0`, `fn-dsa =0.4.0`, `lean_xmss` c61a17c4 (144) and 54f18e6c (160, leanEthereum/leanVM#1182), `secp256k1 0.33`.
The raw output directory `labs/pq/results/2026-12-15/` has three JSONL and metadata pairs per host under the `verify-gas-` prefix (`box` and `fleet`); the metadata has the start and end time of each run. That directory is not in the public snapshot: `labs/pq/results/` is listed in `ci/public-snapshot-exclude.txt`.

Every case asserts that its valid signature verifies and its flipped one does not before timing.

### p50 of a valid verify, ns

| Scheme (verifier) | pk / sig bytes | Box runs 1 / 2 / 3 | Spread | fleet host runs 1 / 2 / 3 | Spread |
|---|---|---|---:|---|---:|
| ECRECOVER (libsecp256k1) | | 35,700 / 35,678 / 35,718 | 0.1 % | 52,954 / 64,607 / 48,911 | 29.6 % |
| ML-DSA-65 (`ml-dsa`) | 1,952 / 3,309 | 190,002 / 189,021 / 189,356 | 0.5 % | 225,991 / 286,859 / 320,654 | 33.0 % |
| SLH-DSA-SHA2-128s (`fips205`) | 32 / 7,856 | 292,000 / 291,160 / 291,071 | 0.3 % | 318,084 / 316,249 / 325,966 | 3.1 % |
| leanSPHINCS-144 (frame verifier) | 36 / 5,646 | 57,154 / 55,940 / 56,083 | 2.2 % | 60,016 / 56,287 / 59,029 | 6.3 % |
| leanSPHINCS-160 (frame verifier) | 40 / 6,772 | 65,056 / 63,820 / 63,863 | 1.9 % | 66,979 / 84,486 / 61,242 | 34.7 % |
| Falcon-1024 (`fn-dsa`) | 1,793 / 1,280 | 34,687 / 34,976 / 34,792 | 0.8 % | 44,121 / 46,847 / 43,774 | 7.0 % |
| leanXMSS-144 (`lean_xmss`) | 36 / 1,894 | 27,497 / 26,151 / 25,852 | 6.3 % | 51,058 / 40,198 / 27,028 | 59.8 % |
| leanXMSS-160 ([`lean_xmss` upstream change](https://github.com/leanEthereum/leanVM/pull/1182)) | 40 / 2,264 | 25,467 / 25,582 / 25,559 | 0.4 % | 53,620 / 54,639 / 47,770 | 12.8 % |

The box rows are inside the 10 % rule of `docs/perf.md` section 4; the fleet host single-row values are not (the load
moved). The paired ratio below cancels that load.

A refused leanSPHINCS signature (byte flipped mid-signature) costs about 12,000 to 17,000 ns, a quarter of a valid
one: the verifier stops early. The gas must follow the valid path. The other schemes cost the same either way within
the spread (ML-DSA-65 on fleet host aside, load).

### Gas from the runs (ARITHMETIC)

| Scheme | ECRECOVER rate, box runs | ECRECOVER rate, fleet host runs | Highest | Tempo rule, box (3,000 + highest p50) | Tempo rule, fleet host |
|---|---|---|---:|---:|---:|
| ML-DSA-65 | 15,982 / 15,951 / 15,965 | 15,628 / 14,407 / 15,617 | 15,982 | 193,002 | 323,654 |
| SLH-DSA-SHA2-128s | 24,590 / 24,505 / 24,489 | 17,231 / 17,654 / 20,017 | 24,590 | 295,000 | 328,966 |
| leanSPHINCS-144 | 4,761 / 4,656 / 4,659 | 4,514 / 4,659 / 4,753 | 4,761 | 60,154 | 63,016 |
| leanSPHINCS-160 | 5,431 / 5,314 / 5,327 | 5,203 / 4,837 / 5,401 | 5,431 | 68,056 | 87,486 |
| Falcon-1024 | 2,960 / 2,996 / 2,982 | 2,736 / 2,612 / 2,793 | 2,996 | 37,976 | 49,847 |
| leanXMSS-144 | 2,297 / 2,272 / 2,270 | 2,181 / 1,534 / 2,346 | 2,346 | 30,497 | 54,058 |
| leanXMSS-160 | 2,301 / 2,311 / 2,300 | 2,594 / 2,796 / 2,520 | 2,796 | 28,582 | 57,639 |

The two methods differ by an order of magnitude because ECRECOVER here takes 35,700 ns for 3,000 gas (0.084 gas/ns),
while Tempo charges about 1 gas/ns on top. Tempo's 34 us for ML-DSA-65 is aws-lc; `ml-dsa =0.1.2` takes 190 us on the
box, so the RustCrypto verifier is the slow input of both columns.

## Proposed gas (TARGET, lab rows only)

Rule of [precompile-lab.md](precompile-lab.md) section 9: the highest paired ECRECOVER-rate value over all runs,
rounded up to 1,000, and never below ECRECOVER's 3,000.

| Scheme | Proposed verify gas | In-tree today | Upstream |
|---|---:|---|---|
| ML-DSA-65 | 16,000 | lab EIP-8355 row; BEP-743 lab row 9,000 | BSC 9,000 (CIRCL); Tempo 40,000 incl. calldata rule |
| SLH-DSA-SHA2-128s | 25,000 | 0x0115 Bor/QNet 60,000 + 6/word (unchanged, QNet runs it) | BSC 30,000 |
| leanSPHINCS-144 | 5,000 native | frame verifier 21,200 (devnet-0 text, unchanged) | EIP-8141 devnet-0 |
| leanSPHINCS-160 | 6,000 native | frame verifier 23,500 (TARGET, the leanSPHINCS 160 change) | none yet |
| Falcon-1024 | 3,000 | devnet registry row (unchanged) | none |
| leanXMSS-144 | 3,000 | lab profile (consensus signature, no precompile price) | none |
| leanXMSS-160 | 3,000 | lab profile (consensus signature, no precompile price) | none |

The leanSPHINCS frame verifier price is not a native-speed price: the devnet-0 text charges what the EVM
verifier costs, so 21,200 stays ([pinned Hegotá EEST fixtures](../../conformance/eest/PIN-hegota)) and 23,500 for 160 keeps the same method. The native figures
are what a precompile would cost.

## OPEN

- A quiet, pinned producer-class host (P-cores only, `performance` governor) for a Gate Q-7 record; fleet host was at
  load 30 and the box is a shared VM.
- ML-DSA-65 on aws-lc (Tempo's backend) or CIRCL (BSC's): the `ml-dsa` crate is 5x slower than Tempo's figure.
- Falcon-1024 through the devnet precompile (`xone-evm` `pq_falcon`, schoolbook, no NTT) is not timed here; this
  record times the `fn-dsa` profile verifier.
- Calldata and memory costs are not in these figures (Tempo adds the whole encoding's calldata).
