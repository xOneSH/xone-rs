# PQ cost lab: ML-KEM-768 and the hybrid handshake, 2026-11-17 (#1962)

Research only, with no activation and no security claim. **This is a single-host measurement, not a target.** The host was busy during the runs (a Hoodi follower and Hive containers), so it does not meet the "no other load" rule of [`docs/perf.md`](../perf.md). The p50 values were stable across runs; the p99 values were not (spread above 20 %, see the table). Do not rank libraries or size a node from these numbers. They extend [lab-results-2026-11-11.md](lab-results-2026-11-11.md) (signatures, including the invalid-signature verify cost) with key establishment.

## Command

```text
cargo build --release -p pq-lab
target/release/pq-lab --kem 2000     # three runs, one after another, fresh process each
```

Raw output: `labs/pq/results/2026-11-17/kem-run{1,2,3}.jsonl` (one JSON line per operation: n, min, p50, p95, p99, max in ns, plus the key and ciphertext sizes).

## Environment

| Field | Value |
| --- | --- |
| Date | 2026-11-17, about 19:45 UTC |
| Host | shared development VM, 8 vCPU "Intel(R) Xeon(R) Processor", no tier label, no CPU pinning, not idle |
| Commit | `main` @ `219be807`, plus the lab change of this PR |
| Toolchain | release profile of the workspace, pinned toolchain (`rust-toolchain.toml`) |
| Pins | `fips203 =0.5.0` (features `default-rng`, `ml-kem-768`), `k256 0.13.4` (feature `ecdsa`, no precomputed tables), `sha2 0.10` |
| Parameter set | ML-KEM-768 (FIPS 203), secp256k1 |

## Results (median of the three runs' percentiles; spread = (max − min) / median)

| Operation | p50 | p50 spread | p99 | p99 spread |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 keygen | 43.1 µs | 0.7 % | 66.1 µs | 52.9 % |
| ML-KEM-768 encaps | 47.8 µs | 1.0 % | 70.0 µs | 57.0 % |
| ML-KEM-768 decaps | 61.6 µs | 1.2 % | 90.3 µs | 52.0 % |
| Combiner (SP 800-56C one-step, SHA-256) | 0.14 µs | 6.3 % | 0.26 µs | 40.2 % |
| Whole hybrid key agreement, both sides | 309.7 µs | 2.5 % | 441.7 µs | 62.6 % |

The p99 rows are **outside** the `docs/perf.md` tolerance (20 %) because of the other load on the host. The p50 rows are inside the 10 % tolerance.

**Arithmetic, not a measurement:**
- The two secp256k1 ECDH operations take about 309.7 − 43.1 − 47.8 − 61.6 ≈ 157 µs of the whole agreement, about 78 µs each with the portable `k256` code.
- The added bytes per connection are 1,184 B (encapsulation key) plus 1,088 B (ciphertext) = 2,272 B, against the about 300 B of today's auth and ack.

## What the children can cite

- **Handshake (#1957):** ML-KEM adds about 152 µs of CPU per connection, at p50 on this host, to a handshake whose ECDH already costs about the same. That is negligible against dial timeouts. The cost is bytes once per connection, not per message.
- **Masternode QC (#1958) and accounts (#1959):** the signature numbers stay those of 2026-11-11 and `bandwidth-model.md` table 5. Invalid-signature verify was measured there, and no cheap reject path was found.
- **Still missing for Gate Q-7:** a run on a host that meets `docs/perf.md` (assigned hardware, idle, pinned CPU), with all three runs inside tolerance.
