# Lab results 2026-11-27: leanXMSS and leanVM aggregation for XDPoS QCs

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

## 4. Hypothetical leanVM proof on the EL: bytes and ms per block (arithmetic)

Research arithmetic only. No EL verifies a leanVM proof, none is planned, and nothing here is measured on an EL. Every output below is labelled arithmetic.

### Inputs (lab, not a performance claim)

| Input | Value | Source in this file |
| --- | --- | --- |
| Proof size, 8 signers | 148.3 KiB = 151,859 B (148.3 x 1,024 = 151,859.2) | section 2 table, line 27 |
| Proof size, 108 signers | 170.4 KiB = 174,490 B (170.4 x 1,024 = 174,489.6, rounded up) | section 2 table, line 30 |
| Verify time | about 9 ms per proof (8.66 to 9.26 ms over all rows) | section 2 table, lines 27 to 34; summary at line 53 |
| Block limit | 8,388,608 B (EIP-7934 limit as quoted in this repo) | `pq-tx-type.md` line 92 and `qc-size-decision.md` line 48 |

KiB versus kB: the table quotes KiB (1,024 B) first and kB (1,000 B) in brackets. The two are different units. 148.3 KiB is 151,859 B, which the table rounds to 151.9 kB. The arithmetic below uses bytes.

Caveats on the inputs. They are a stale pin: leanVM `c5ee9d23`, the pq-devnet-0 revision (line 7), and a later devnet revision may change proof size and verify time. They come from one run on a shared 8 vCPU cloud VM that is not validator hardware (line 9). The record says the run started after another job on the host had finished, but the host was shared, and the proving-time spreads in the same table reach 260% (line 31), so treat the verify time as an order of magnitude. The EL cost of verifying a proof was not measured at all, only the standalone verifier of the lab harness.

### Outputs (arithmetic)

Proofs per block (floor of 8,388,608 / proof size): 55 at 151,859 B, 48 at 174,490 B. This ignores the rest of the block and any gas limit, so it is an upper bound for the precompile case only.

Bytes and verify time per block for k proofs, with ms = 9 ms x k (arithmetic; assumes verifies run one after another, no batching and no parallelism):

| k proofs | Bytes, 8 signers | % of limit | Bytes, 108 signers | % of limit | ms per block |
| --- | --- | --- | --- | --- | --- |
| 1 | 151,859 | 1.81% | 174,490 | 2.08% | 9 |
| 4 | 607,436 | 7.24% | 697,960 | 8.32% | 36 |
| 16 | 2,429,744 | 28.96% | 2,791,840 | 33.28% | 144 |

### The two cases

- **Precompile.** The proof is call data of a transaction, so it counts against the block limit. The table is byte-only: it does not include gas. Call data is already charged gas per byte, and a block gas limit may allow fewer proofs than the byte cap does. The precompile's own gas price is not set here and would need a measurement on an EL.
- **Block-witness data.** The proof travels beside the block. Whether witness bytes would count against the EIP-7934 limit depends on a design that does not exist in this repo. The proof counts above (55 and 48) apply only if witness bytes are charged to that limit. Otherwise the byte cap does not bound how many proofs a block can carry, a separate witness byte or proof-count limit would be needed to bound verify time, and the ms per block grows with k as 9 ms x k.

### Should an EL ever verify STARKs

Options only. Owner decision; not chosen.

| Option | What it would need |
| --- | --- |
| Yes | A measured verify cost on a quiet host at a current leanVM revision, a gas rule or a witness rule that bounds k, a proof-format pin that outlives devnet revisions, and a second independent verifier. |
| No | A recorded reason (for example the table above at the chosen k, or the pinned-revision risk) and a statement that STARK aggregation stays at the consensus layer. |
| Not yet | A revisit trigger. The record to revisit is the pq-devnet-2 genesis and a quiet-host measurement. |

This section makes no claim of quantum resistance and no performance claim.
