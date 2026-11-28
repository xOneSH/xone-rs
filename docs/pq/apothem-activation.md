# Apothem PQ activation specification (#1961)

The activation design, not the activation. This document sets no fork block. `crates/xone-chainspec` on `main` has no PQ row with a height for mainnet (50) or Apothem (51), and the `apothem_activation_sets_no_fork_block` test in `crates/xone-primitives/src/pq_tx.rs` pins the build rule `never_active`. Another client can implement against this document. Every number that needs governance is marked **(G)** and is not chosen here.

Inputs:
- [proposals/governance-activation.md](proposals/governance-activation.md): Gate Q, mechanics, stop conditions.
- [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md): the QC format and its size.
- [pq-tx-type.md](pq-tx-type.md): the transaction type and migration (#1959).
- [proposals/transport-identity.md](proposals/transport-identity.md): the hybrid handshake (#1957).
- [hybrid.md](hybrid.md): hybrid signature bytes.
- [algorithm-ids.md](algorithm-ids.md): ids.
- NIST IR 8547 Sec. 3.2 (classical and PQ fielded together, then PQ-only) and Sec. 4.1 (legacy use: verifying already-protected data stays allowed).

## 1. Entry criteria: Gate Q

Apothem activation can be scheduled only when **all** of Q-1 to Q-8 have their evidence on record. Each one is a document or a run record linked from the activation PR.

| Gate | Evidence required before an Apothem height is set |
| --- | --- |
| Q-1 | This document plus the byte layouts in `spec/` (header QC, vote, timeout, tx type `0x50`, registry), each with its failure cases. |
| Q-2 | A signed review by the security and consensus owners. |
| Q-3 | An independent audit of the spec and of each client's implementation and PQ library. |
| Q-4 | Vector files (QC accept/reject V-B1..V-B7, tx decode/verify, migration) that pass in **at least two independent clients**. |
| Q-5 | A multi-client private devnet run, then net2040 and the devnets 5551/551, each with a run record: blocks, restarts, key rotation, mixed versions. |
| Q-6 | At least one wallet and one remote signer that produce hybrid transaction signatures and PQ masternode votes. |
| Q-7 | Cost-lab results on hardware that meets `docs/perf.md`, including ML-KEM (#1962). |
| Q-8 | A recorded governance decision for Apothem by the XDC governing body (named by the owner). |

If any gate lacks evidence, the Apothem row stays `Unscheduled` (`99,999,999,999`, `spec/chainspec/unscheduled-sentinel.md`).

## 2. Fork rows

There are three Apothem rows in `crates/xone-chainspec/generated/forks.json`. Each one ships as `Unscheduled`, and setting a real height is a separate governance act per row.

| Row | Height | Effect from the row |
| --- | --- | --- |
| `PqRegistration` | `R` (G), at an epoch start (Apothem epoch = 900 blocks) | The key registry accepts masternode PQ keys and account `mode 0` migration transactions (type `0x50`). Validity of QCs is unchanged. |
| `PqHybrid` | `H = R + W` (G), at an epoch start, with `W` ≥ 2 epochs | The hybrid QC rule (section 4) and type `0x50` `mode 1`. Accounts in `hybrid` mode must use type `0x50`. The hybrid p2p capability is advertised by default (section 6). |
| `PqOnly` | `P` (G), optional, never before an Apothem report on `H` | Masternodes in `pq-only` mode, and type `0x50` `mode 2`. Absent unless governance asks for it. |

The heights fall on epoch boundaries because the masternode set and its registered modes are read at the epoch switch block. A mid-epoch change would make one epoch's QCs follow two rules.

## 3. Registration window (`R` to `H`)

- **Masternodes:** a masternode registers `(address, pq_alg = 0x0002 ML-DSA-65, public_key)` by a type `0x50` `mode 0` transaction from its coinbase/owner account. The PQ part proves possession, and the secp256k1 part proves the owner agrees. Both components must verify (AND), or the transaction is invalid.
- **Enforcement:** the epoch switch block at `H` lists, for every masternode of the next set, whether it has a registered PQ key. A masternode without one at `H` is **not** in the next set. It is not slashed, and it may register and rejoin at a later epoch. The node operator sees this beforehand with `xone masternode pq-status` (to be written), and release notes for `R` say so.
- **Accounts:** any account may migrate (`mode 0`) from `R` on. Accounts that do nothing stay `classical` and keep working: there is **no account cutoff on Apothem** in this plan. A cutoff would be its own governed fork after the Apothem report, with an announcement to exchanges and wallets.
- **Notification:** at least two releases before `R` (G), the release notes and `docs/ops/apothem-follow.md` name `R` and `H`, the masternode action, and the wallet action. Exchanges and wallet teams listed by the owner are told directly.

## 4. Hybrid QC rule at `H`

From the first block at or after `H`:

- A vote, timeout or proposer seal from a masternode in `hybrid` mode counts only if it is a `HybridSignature` ([hybrid.md](hybrid.md)) whose secp256k1 part AND PQ part both verify against the registered key, over `tag || chain_id || genesis_hash || payload`. The chain id and genesis hash close the cross-network timeout gap (threat model section 7).
- A QC/TC reaches the threshold (`count >= masternodes * 0.667`) only with counted votes. An ECDSA-only vote from a masternode in `hybrid` mode is not counted (V-B4).
- QC byte cap: a peer message or header QC larger than the cap (G, about 108 × 3,385 B = 365.6 kB plus framing for ML-DSA-65) is refused before any signature is verified (V-B7). The intake count cap of 150 is kept, and the byte cap is added.
- Header format: the QC field carries the hybrid signature list. Old nodes cannot parse it, and that is expected: they fork off at `H` (section 7).

## 5. Legacy use (IR 8547 Sec. 4.1)

- Headers, QCs, TCs and transactions before `R` are verified with today's rules forever. A node that syncs from genesis applies each rule by height.
- A follower **without a masternode key** syncs through `R`, `H` and `P`. It needs only the verification code and the registry state, never a PQ secret. The test is a fresh Apothem follower that syncs past `H` from genesis and from a snapshot taken after `H` (part of Q-5).
- Snapshot and checkpoint trust after `H` follows [proposals/history-checkpoints.md](proposals/history-checkpoints.md). The anchor carries the registry root.

## 6. Transport on Apothem

- The hybrid ML-KEM-768 + secp256k1 handshake is a capability that both sides advertise. Before `H` it is off by default on every network (in the build of #1957 the flag exists and is disabled).
- From the release that carries `H`, Apothem nodes advertise it by default. They still accept classical peers, so that history sync from not-yet-upgraded or archive peers keeps working. Refusing classical peers is a later policy release, never a consensus rule.
- Mainnet transport default is not changed by this plan.

## 7. Mixed versions

| Node | Before `R` | `R` to `H` | After `H` |
| --- | --- | --- | --- |
| Old client (no PQ rules) | in consensus | refuses type `0x50` blocks, so it forks off at the first block with a migration tx | forked off |
| New follower | in consensus | in consensus, verifies registrations | in consensus, verifies hybrid QCs |
| New masternode, not registered | in consensus | in consensus | dropped from the next set at `H` |
| New masternode, registered | in consensus | in consensus | signs hybrid |

Because an old client forks off at the first type `0x50` block after `R`, the upgrade deadline is `R`, not `H`. The release notes state that.

## 8. Rollback and stop criteria for the Apothem run

Stop the rehearsal, file an issue, and do not proceed to the next row if any of these happens:

1. Two clients disagree on a state root, a QC verdict, or a registry entry (Q-4 / Q-5 vectors or live).
2. A QC is accepted with only classical signatures from a `hybrid` masternode after `H`.
3. **QC size overflow:** a header or peer message hits the byte cap in normal operation, or block propagation p95 exceeds the round time (2 s) for more than one epoch.
4. **Missed rounds:** timeout certificates in more than 5 % (G) of rounds over an epoch, against the pre-`R` baseline of the same set.
5. **Peer split:** fewer than two thirds of the known Apothem nodes reach the new head within one epoch of `H`.
6. A safety record or registry/key state is found behind its last durable value after a restore.
7. A library fails a NIST vector or a timing test.

**Rollback:**
- Before a row's height is reached, a release that moves the row back to `Unscheduled` undoes it with no state change.
- After `H`, undoing the hybrid rule is a second governed fork (`PqHybridOff` at a new epoch start). The registry state stays, so that a retry needs no new registrations.
- A validator's safety record is never restored from a backup that is behind it (ADR-010).

## 9. Mainnet

A placeholder only. A mainnet schedule depends on the Apothem report, which covers at least the run from `H` through a number of epochs (G) with no stop condition, and on a governance decision after it. No mainnet block, date or row height is proposed here, and the mainnet rows stay `Unscheduled`.
