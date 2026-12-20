# Epoch Prover Hook for Non-Masternode Full Nodes (DRAFT)

> **Status:** Internal devnet design for the XDPoS PQ Consensus v0.5 design, section 5.9
> (in-client epoch prover on ordinary full nodes, never on masternodes). This note covers only the
> hook: job input, proof envelope, role guard, bounded queue and the pluggable backend and
> verifier traits. No prover is linked and no proof is generated or verified by this hook.
> Nothing here activates on any live network without a fork-block decision by the owner.

## 1. Role guard
Only a non-masternode full node may enqueue or run epoch proof jobs. A node that is an active
masternode signer refuses both, so proving never competes with the 2-second block and vote path.

## 2. Job input: EpochProofInput
| Field | Meaning |
|---|---|
| epoch | epoch E whose history is proved |
| pq_keys_root | PQKeysRoot committed for E (PQRegistry slot 7) |
| prev_epoch_proof_hash | hash of the accepted proof of E-1, or zero for the first |
| sidecar_commitment | commitment over the epoch's consensus sidecars |
| quorum_cert_count | number of QCs in E, 1..=4096 |

A job with a zero pq_keys_root or a quorum_cert_count outside 1..=4096 is refused.

## 3. Proof envelope: EpochProofEnvelope
| Field | Rule |
|---|---|
| version | 1 |
| epoch | epoch proved |
| pq_keys_root | must equal the committed PQKeysRoot of that epoch |
| prover_scheme_id | non-zero identifier of the proof system |
| proof_bytes | 1..=524288 bytes (512 KiB) |

Envelope checks are structural only. Cryptographic verification is delegated to an
EpochProofVerifier supplied by the driver.

## 4. Queue and scheduler
- At most 16 pending jobs; jobs are deduplicated by epoch.
- The driver takes the oldest pending job; the library spawns no threads and does no I/O.
- When an accepted proof for epoch E arrives from peers (epoch-proof messages 0xe6..=0xe8), the
  pending or running job for E is cancelled and later completions for E are discarded.
- A produced envelope is checked structurally and against the job's pq_keys_root, then passed to
  the verifier hook.

## 5. Constant-Time & Side-Channel Notes
Job inputs, envelopes and proofs are public data; no signing key enters the prover hook. The
test-only stub backend and verifier exist for unit tests and make no soundness claim.

## 6. Node daemon and operator flags
- `crates/xone-node/src/services/pq_epoch_prover.rs` holds `EpochProverDaemon`, the Option B
  driver. It owns an `EpochProverQueue` fixed to the full-node role and runs jobs on 1 to 4 named
  OS threads (`pq-epoch-prover-N`, default 1). The daemon is off by default and is not started
  unless `--pq.epoch-prover` is set.
- Every backend call, and the backend factory, runs inside `catch_unwind`. A panic is counted as a
  panicked and failed job; the worker and the node stay alive. After 3 consecutive backend
  failures or panics the circuit breaker opens: workers stop taking jobs and pending jobs stay
  queued.
- An accepted peer proof for epoch E cancels the pending or running job for E; a completion that
  arrives later is discarded. At most 16 jobs are pending.
- `bin/xone` flags: `--pq.epoch-prover` (default false), `--pq.epoch-prover.threads` (default 1,
  1..=4) and `--pq.epoch-prover.backend` (`none` by default, `option-b`, or `external`).
- Startup refusal, before P2P or consensus starts: `--pq.epoch-prover` on a validator/masternode
  signer (`--mine` or `--mine.shadow`) is refused. It is also refused while `--pq.epoch-prover.backend=none`
  or when `external` is selected without a registered backend. No stub backend is ever used
  outside tests.
