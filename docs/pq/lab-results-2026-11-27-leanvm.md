# Lab results 2026-11-27: leanXMSS and leanVM aggregation for XDPoS QCs (#2983)

**Research only.** Nothing here is in a shipping crate. The harness is `labs/pq/leanvm`. It is a separate Cargo workspace because leanVM needs Rust 1.95 or later, and nothing in the xOneRS workspace depends on it. Run it with `RUSTUP_TOOLCHAIN=stable labs/pq/leanvm/run.sh <out-dir>`. The raw output is in `labs/pq/results/2026-11-27/leanvm/`. The proposal that uses these numbers is [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md) section 3.6.

## Pins and host

- leanVM `c5ee9d239e42d0bc8113eb4aee3e2cae5faf1764`. This is the pq-devnet-0 pin (bindings v0.15.0), and every pq-devnet-0 client runs it for signer, prover and verifier. A proof made with another revision does not verify.
- `lean_xmss` at the same revision: `LOG_LIFETIME = 32` (2^32 leaves per key), public key 32 B, signature 2,404 B, message 32 B.
- Host: Linux 6.12 x86_64, 8 vCPU (Intel Xeon), rustc 1.100.0. The run started after the Hive run on the same host had finished. Nothing else heavy ran on it. It is a shared cloud VM, not validator hardware: treat the times as an order of magnitude.
- Aggregation: `leanvm-bench --prover <stable|experimental> aggregate --xmss N --log-inv-rate 2 --repeat 3`. The proving time is the bench's own figure over 3 passes, and the spread it prints is kept. `log-inv-rate 2` is the bench default. A larger rate gives a smaller proof and a slower prover; this run did not measure that trade-off. Each bench run signs N messages with fewer than N keys, at distinct leaves. This changes key-generation time only, not the proof.

## 1. leanXMSS single signature (`labs/pq/leanvm`, 200 signatures at consecutive leaves)

| Operation | p50 | p99 |
| --- | --- | --- |
| key_gen (top tree) | 4.65 s | 5.17 s |
| prepare a bottom tree (2^16 leaves) | 4.79 s | 4.88 s |
| sign at a prepared leaf | 224.9 ms | 1,536 ms |
| verify | 63.4 µs | 72.5 µs |

Signing at this pin recomputes the Merkle path below the cached tree level, which is why it takes about 225 ms. A wrong public key is refused (asserted).

## 2. leanVM aggregation proof (one proof for N signatures)

| Signers N | Prover | Proof size | Proving time | Verify | Peak memory |
| --- | --- | --- | --- | --- | --- |
| 8 | stable | 148.3 KiB (151.9 kB) | 0.074 s ± 29% | 9.26 ms | 0.29 GiB |
| 21 | stable | 159.4 KiB (163.2 kB) | 0.083 s ± 6% | 8.93 ms | 0.34 GiB |
| 73 | stable | 169.3 KiB (173.4 kB) | 0.169 s ± 21% | 8.89 ms | 0.50 GiB |
| 108 | stable | 170.4 KiB (174.5 kB) | 0.219 s ± 36% | 9.20 ms | 0.68 GiB |
| 8 | experimental | 148.3 KiB | 0.140 s ± 260% (first pass 0.33 s) | 8.99 ms | 0.30 GiB |
| 21 | experimental | 159.4 KiB | 0.060 s ± 7% | 8.66 ms | 0.34 GiB |
| 73 | experimental | 169.3 KiB | 0.098 s ± 19% | 8.91 ms | 0.57 GiB |
| 108 | experimental | 170.4 KiB | 0.152 s ± 61% | 8.81 ms | 0.76 GiB |

Proof size and VM cycles depend only on N: 25,859 cycles at 8 and 106,301 at 108. Both provers give the same sizes. The proof grows from 152 kB to 175 kB between 8 and 108 signers, so it is almost a fixed cost.

## 3. Against the list QC (`bandwidth-model.md` table 4, kB = 1,000 B)

| QC signatures | ECDSA list | ML-DSA-44 list | ML-DSA-65 list | leanXMSS list (2,404 B each) | leanVM proof | Proof growth per epoch (900 blocks) |
| --- | --- | --- | --- | --- | --- | --- |
| 8 | 0.52 kB | 19.36 kB | 26.47 kB | 19.23 kB | 151.9 kB | 136.7 MB |
| 21 | 1.36 kB | 50.82 kB | 69.49 kB | 50.48 kB | 163.2 kB | 146.9 MB |
| 73 | 4.75 kB | 176.66 kB | 241.56 kB | 175.49 kB | 173.4 kB | 156.0 MB |
| 108 | 7.02 kB | 261.36 kB | 357.37 kB | 259.63 kB | 174.5 kB | 157.0 MB |

A signer bitmap (14 B at 108 masternodes) is extra and does not change the rows.

Reading the table:

- The proof costs fewer bytes than an ML-DSA-65 list from about 50 signers up (151.9 kB / 3,309 B ≈ 46 to 53 signers), and fewer than an ML-DSA-44 or leanXMSS list from about 70 signers up. At the 73-signature quorum minimum it ties with ML-DSA-44 and saves 28% against ML-DSA-65. At 108 signers it saves 51% against ML-DSA-65 (about 7.5 GB a day instead of 15.4 GB).
- At 8 or 21 signers (net2040 and Apothem medians), the proof costs 2.3x to 5.7x more than an ML-DSA-65 list. Aggregation pays only on a large committee.
- Verifying one proof takes about 9 ms whatever N is. A 108-signature ML-DSA-65 QC takes 10.20 ms per round (`bandwidth-model.md` table 5). CPU does not decide between them.
- Time budget in a 2 s round: sign 225 ms (p50) on each voter, plus gather, plus proving 0.15 to 0.22 s on the aggregator (8 vCPU), plus 9 ms verify on every node. This is about 0.45 s of the 2 s round before network time, so it fits but is not small. The p99 sign time of 1.5 s does not fit and needs work (prepare the path ahead, or a later leanVM).
- No ECDSA-sized PQ QC exists in any row. At 108 signers the smallest PQ QC is still about 25x the ECDSA QC.
