# Apothem PQ activation specification

The activation design, not the activation. This document sets no fork block. `crates/xone-chainspec` on `main` has no PQ row with a height for mainnet (50) or Apothem (51), and the `apothem_activation_sets_no_fork_block` test in `crates/xone-primitives/src/pq_tx.rs` pins the build rule `never_active`. Another client can implement against this document. Every number that needs governance is marked **(G)** and is not chosen here.

Inputs:
- [proposals/governance-activation.md](proposals/governance-activation.md): Gate Q, mechanics, stop conditions.
- [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md): the QC format and its size.
- [pq-tx-type.md](pq-tx-type.md): the transaction type and migration.
- [proposals/transport-identity.md](proposals/transport-identity.md): the hybrid handshake.
- [hybrid.md](hybrid.md): hybrid signature bytes.
- [algorithm-ids.md](algorithm-ids.md): ids.
- NIST IR 8547 Sec. 3.2 (classical and PQ fielded together, then PQ-only) and Sec. 4.1 (legacy use: verifying already-protected data stays allowed).

## 1. Entry criteria: Gate Q

Apothem activation can be scheduled only when **all** of Q-1 to Q-8 have their evidence on record. Each one is a document or a run record linked from the activation PR.

| Gate | Evidence required before an Apothem height is set |
| --- | --- |
| Q-1 | This document plus the byte layouts in `spec/` (header QC, vote, timeout, tx type `0x50`, registry), each with its failure cases. |
| Q-2 | A signed review by the security and consensus owners. |
| Q-3 | An independent audit of the spec and of each client's implementation and PQ library. The audit tests each PQ library against the secret destruction rule in [`implementations.md`](implementations.md) section 2a. |
| Q-4 | Vector files (QC accept/reject V-B1..V-B7, tx decode/verify, migration) that pass in **at least two independent clients**, and the ACVP and KAT results for every enabled id, in each client. The ACVP vectors stay private ([`kat-sources.md`](kat-sources.md): the ACVP-Server repository has no licence file), so only the results are recorded. The client makes no FIPS 140-3 claim beyond what [`standards.md`](standards.md) section 7 already records. |
| Q-5 | A multi-client private devnet run, then net2040 and the devnets 5551/551, each with a run record: blocks, restarts, key rotation, mixed versions. |
| Q-6 | At least one wallet and one remote signer that produce hybrid transaction signatures and PQ masternode votes. The wallet protects the root and every seed at rest as it protects a private key (FIPS 204 s.3.6.3, SP 800-57 Pt 1 Rev 5 s.6.2.2.3). |
| Q-7 | Cost-lab results on hardware that meets `docs/perf.md`, including ML-KEM. |
| Q-8 | A recorded governance decision for Apothem by the XDC governing body (named by the owner). |

If any gate lacks evidence, the Apothem row stays `Unscheduled` (`99,999,999,999`, `spec/chainspec/unscheduled-sentinel.md`).

## 2. Fork rows

`crates/xone-chainspec/generated/forks.json` has no `Pq*` row today. The three rows below are the design; when a row is added it ships as `Unscheduled`, and setting a real height is a separate governance act per row.

| Row | Height | Effect from the row |
| --- | --- | --- |
| `PqRegistration` | `R` (G), at an epoch start (Apothem epoch = 900 blocks) | The key registry accepts masternode PQ keys and account `mode 0` migration transactions (type `0x50`). Validity of QCs is unchanged. |
| `PqHybrid` | `H = R + W` (G), at an epoch start, with `W` ≥ 2 epochs | The hybrid QC rule (section 4) and type `0x50` `mode 1`. Accounts in `hybrid` mode must use type `0x50`. The hybrid p2p capability is advertised by default (section 6). |
| `PqOnly` | `P` (G), optional, never before an Apothem report on `H` | Masternodes in `pq-only` mode, and type `0x50` `mode 2`. Designed but unscheduled and refused: the first activation is hybrid only (decision of 7 Dec 2026, [accounts-wallets.md](proposals/accounts-wallets.md)). No id is approved for mode 2 now. |

The heights fall on epoch boundaries because the masternode set and its registered modes are read at the epoch switch block. A mid-epoch change would make one epoch's QCs follow two rules.

## 3. Registration window (`R` to `H`)

- **Masternodes:** a masternode registers `(address, pq_alg = 0x0002 ML-DSA-65, public_key)` by a type `0x50` `mode 0` transaction from its coinbase/owner account. The PQ part proves possession, and the secp256k1 part proves the owner agrees. Both components must verify (AND), or the transaction is invalid.
- **Enforcement:** the epoch switch block at `H` lists, for every masternode of the next set, whether it has a registered PQ key. A masternode without one at `H` is **not** in the next set. It is not slashed, and it may register and rejoin at a later epoch. The node operator sees this beforehand with `xone pq status` (see 3.1), and release notes for `R` say so.
- **Accounts:** any account may migrate (`mode 0`) from `R` on. Accounts that do nothing stay `classical` and keep working: there is **no account cutoff on Apothem** in this plan. A cutoff would be its own governed fork after the Apothem report, with an announcement to exchanges and wallets.
- **Notification:** at least two releases before `R` (G), the release notes and `docs/ops/apothem-follow.md` name `R` and `H`, the masternode action, and the wallet action. Exchanges and wallet teams listed by the owner are told directly.

### 3.1 Readiness gate: minimum rule, deferral, status output

**Not implemented in the node.** This section records the proposal and a lab model (`labs/pq/src/readiness_gate.rs`, vectors in `labs/pq/tests/readiness_gate.rs`). The epoch-switch list code and the registry read in it do not exist. The read-only status report does: `xone pq status` (below).

**Owner decision: the minimum rule (not chosen).** If few masternodes registered, the next set is small and safety rests on those few keys, so the rule needs a deterministic minimum. The value is "proposed, owner to pick".

| Option | Minimum registered members of the pool | Note |
|---|---|---|
| A (proposed) | `max(4, ceil(2/3 x previous epoch count))` | The lab default. Scales with the set; the floor of 4 covers small test sets. |
| B | `ceil(2/3 x previous epoch count)` | No floor. A very small previous set gives a very small minimum. |
| C | a fixed number set by the owner | Does not follow the size of the set. |
| D | other, set by the owner | The lab model takes the floor and the ratio as parameters. |

**Counting.** Registered members are counted in the gap-snapshot pool before penalties and before the max cut. A member counts if its key is registered and its `valid_from_epoch` is not later than the epoch being built.

**Deferral semantics.**

- Below the minimum: the hybrid rule does not start at this switch. The set is today's `calc(pool, penalties, max)`. The check repeats at the next epoch switch. The node would log and export the deferral.
- At or above the minimum: members without a registered key are removed from the pool, then `calc` runs unchanged. They are not added to the penalties. A member that registers later counts from its `valid_from_epoch` and rejoins at that switch.
- Inputs are the gap snapshot and the registry state at the gap block only, so every node computes the same set.
- Open point for the owner: section 4 starts the hybrid QC and header rules "from the first block at or after `H`". With deferral, those rules would have to start at the first epoch switch that passes the gate, and until then membership, QC and header rules stay today's. Section 4 is not changed here.
- The count is taken before penalties and before the max cut, as in the lab model. So penalties can leave a set smaller than the minimum while the minimum is met. Example: `minRegistered` 6, a pool of 6 with all 6 registered, and 3 of them penalised: the gate starts and the next set has 3 members. The node accepts this small set. Only an empty set defers: the switch then keeps today's set (the test `the_minimum_counts_registered_members_before_penalties` in `crates/xone-consensus/tests/pq_readiness.rs` pins both cases).

**`pq status` output.** `xone pq status [--rpc URL] [--epoch N] [--address A]` (read-only, in every build) pins all reads to the head block. It reads the active candidates of 0x88 (or each `--address`), and for each one the vote-role record of the registry for one registry epoch: by default `targetEpoch()`, the first epoch that a change sent now reaches. It prints whether the key is registered (`yes`, `no` or `revoked`), the algorithm id and `valid_from_epoch`. Then it prints one line with the proposed minimum (option A, from the size of the current set in `XDPoS_getMasternodesByNumber`) and the registered count:

```
block 1234
vote-role keys for registry epoch 12
candidate                                   registered  alg     valid_from_epoch
0x0101010101010101010101010101010101010101  yes         0x0002  12
0x0303030303030303030303030303030303030303  no          -       -
minimum: 4 needed (proposed, owner to pick; current set 6), 1 of 2 registered -> below the proposed minimum
```

The report does not say "deferred": the node does not apply the gate, and the minimum is not chosen. With `--address` the last line gives the minimum for the whole set and the count of the queried validators only, with no verdict (a subset says nothing about the network); a repeated `--address` is read once. Exit status 2 means that the node cannot be read, answered with an error (this includes `XDPoS_getMasternodesByNumber` for the size of the current set), or has no registry or no 0x88 contract. The lab model (`render_status` in `labs/pq`) keeps the deferral wording.

**Other chain (not verified by us).** The Cypher PQ branch checks only that its PQ heights are in order in its config ([params/config.go lines 700-735 at afdb0d8ffd0a](https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/params/config.go#L700-L735)). We did not verify whether anything else checks registration before its dual-QC height. Read 2026-12-07; behaviour described here, no code copied.

## 4. Hybrid QC rule at `H`

From the first block at or after `H`:

- A vote, timeout or proposer seal from a masternode in `hybrid` mode counts only if it is a `HybridSignature` ([hybrid.md](hybrid.md)) whose secp256k1 part AND PQ part both verify against the registered key, over the preimage defined once in [qc-format.md](qc-format.md) section 1 (proposed: `u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || payload`); the PQ part signs it and the secp256k1 part signs its Keccak-256. The chain id and genesis hash close the cross-network timeout gap (threat model section 7).
- A QC/TC reaches the threshold (`count >= masternodes * 0.667`) only with counted votes. An ECDSA-only vote from a masternode in `hybrid` mode is not counted (V-B4).
- QC byte cap: a peer message or header QC larger than the cap (G, about 108 × 3,374 B = 364.4 kB for ML-DSA-65) is refused before any signature is verified (V-B7). The intake count cap of 150 is kept, and the byte cap is added.
- Header format: the QC field carries the hybrid signature list. Old nodes cannot parse it, and that is expected: they fork off at `H` (section 7).

## 5. Legacy use (IR 8547 Sec. 4.1)

- Headers, QCs, TCs and transactions before `R` are verified with today's rules forever. A node that syncs from genesis applies each rule by height.
- A follower **without a masternode key** syncs through `R`, `H` and `P`. It needs only the verification code and the registry state, never a PQ secret. The test is a fresh Apothem follower that syncs past `H` from genesis and from a snapshot taken after `H` (part of Q-5).
- Snapshot and checkpoint trust after `H` follows [proposals/history-checkpoints.md](proposals/history-checkpoints.md). The anchor carries the registry root.

## 6. Transport on Apothem

- **Today:** the hybrid handshake is experimental, devnet-only, stage 0 (`hybrid-kem.md` section 7): a default-off build feature plus `--rlpx.pq`, refused on chain 50 and 51. Allowing it on Apothem or mainnet, and every later stage, are owner actions.
- The hybrid ML-KEM-768 + secp256k1 handshake is a capability that both sides advertise. Before `H` it is off by default on every network (in the build of the PQ hybrid handshake issue the flag exists and is disabled).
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

### 8.1 Planned metrics and threshold parameters

The [PQ consensus exporter](../ops/pq-monitoring.md#exported-metrics) exposes five of the seven series below in `pq-devnet` and `pq-profiles-lab` builds. Builds without either feature omit them. For planned rows the types, labels and cadence are proposals. Gates M4 to M7 are those of `docs/plans/pq-xdc-mainnet-migration.md` section 6.2.

| Metric | Type | Labels | Update cadence | Feeds criterion (section 8 list, rollback) | Feeds gate | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `xone_pq_masternodes_registered` | gauge | `epoch` | per epoch (set for the next epoch at its start) | readiness rule at `H`; `PQ_PARAM_MIN_REGISTERED` | M4, M5, M6 | planned, not implemented; default-off PQ feature |
| `xone_pq_votes_total` | counter | `result` = `counted`, `refused`, `invalid` | per PQ QC or TC check, one count per signature item with the certificate's result | supports vote and certificate diagnostics for criterion 4 and rollback | M4, M5, M6 | exported in PQ builds |
| `xone_pq_qc_bytes` | gauge | none | signature bytes of the last QC that verified | supports criterion 3 (QC size cap) | M4, M5 | exported in PQ builds |
| `xone_pq_tc_bytes` | gauge | none | signature bytes of the last TC that verified | supports criterion 3 (timeout-message size cap) | M4, M5 | exported in PQ builds |
| `xone_pq_time_to_qc_seconds` | histogram | none | when the node observes a QC for its current round | quorum latency diagnostic for criterion 3 | M4, M5 | exported in PQ builds |
| `xone_pq_timeouts_total` | counter | none | per successful PQ timeout certificate check, excluding blank bootstrap certificates | supports timeout diagnostics for criterion 4 and rollback | M4, M5 | exported in PQ builds |
| `xone_pq_accounts_registered_total` | counter | none | per epoch (read as a rate over epochs) | progress, not a stop criterion; M7 is judged on exposed value from the census | M5, M7 (progress only) | planned, not implemented; default-off PQ feature |

The counters measure this node's verifier activity. Criterion 4 needs distinct rounds from the observation window. A check count alone cannot establish missed rounds, consecutive QC failures, or finality progress. To compare certificate size with a cap, check whether the cap applies to signature bytes or to the full encoded certificate.

Time to QC runs from the local round start to the node observing a QC for that round. Its p95 covers rounds with an observed QC. Measure block propagation separately for criterion 3, and use distinct round outcomes to account for timeouts.

The exporter also has signer diagnostics for loaded key sets, the last signable round, unused leaves, leaf-log refusals, and the last key set used to sign. In a `pq-profiles-lab` build, `xone_pq_next_keyset_switch_round` reports the first round of the next scheduled key set when a profile signer is running and a later set is scheduled.

Threshold parameters. Each is an owner parameter in this document, not a code constant. "Proposed, owner to confirm" means the value is already in the list above. "Owner to set" means the document has no value.

| Parameter | Criterion | Value | Status |
| --- | --- | --- | --- |
| `PQ_PARAM_QC_BYTE_CAP` | 3: header or peer message hits the byte cap in normal operation | the byte cap | owner to set |
| `PQ_PARAM_PROPAGATION_P95_ROUND_RATIO` | 3: block propagation p95 against round time | p95 exceeds the round time (2 s) | proposed, owner to confirm |
| `PQ_PARAM_PROPAGATION_EPOCHS` | 3: how long the p95 breach lasts | more than one epoch | proposed, owner to confirm |
| `PQ_PARAM_MISSED_ROUNDS_G` | 4: timeout certificates as a share of rounds over an epoch, against the pre-`R` baseline of the same set | 5 % (G) | proposed, owner to confirm |
| `PQ_PARAM_PEER_SPLIT_SHARE` | 5: share of known nodes that reach the new head within one epoch of `H` | at least two thirds | proposed, owner to confirm |
| `PQ_PARAM_PEER_SPLIT_EPOCHS` | 5: window to reach the new head | one epoch of `H` | proposed, owner to confirm |
| `PQ_PARAM_QC_FAIL_CONSECUTIVE` | rollback: QC failure on consecutive rounds | number of rounds | owner to set |
| `PQ_PARAM_FINALITY_STALL_EPOCHS` | rollback: finality stalled for N epochs | N | owner to set |
| `PQ_PARAM_MIN_REGISTERED` | readiness rule at `H` (migration plan 6.4): minimum registered masternodes | the minimum | owner to set |
| `PQ_PARAM_EXPOSED_VALUE` | M7: exposed value from the census below which `S` may proceed | the threshold | owner to set |

### Key-compromise canaries

These canaries are the first observable signs of a broken or stolen classical key. They are named, by description, as planned objective inputs for the precautionary (tier 1) level of the graded-response proposal. Without them that level has only subjective inputs. No canary starts a penalty, a pause or a fork by itself; the owner decides.

| Metric | Type | Labels | Update cadence | Source | Status |
| --- | --- | --- | --- | --- | --- |
| `xone_forensics_proofs_total` | counter | none | on each event | Counts a vote equivocation (one signer, two blocks, one round) and a quorum-certificate forensics proof together, in `crates/xone-node/src/services/producer.rs` (`record_equivocations`). The signed votes are kept locally. The node logs the equivocation at WARN. | implemented. Equivocations are counted locally; they are not penalised and not reported to the network. No alert rule or PQ response input reads the count yet. |
| `xone_pq_registry_unexpected_writes_total` | counter | `kind` = `register`, `rotate`, `revoke`, `other` | per block | a write to the PQ registry that has no matching, expected owner action (definition of "expected" is open) | planned, not implemented; default-off PQ feature |
| `xone_system_contract_owner_events_total` | counter | `contract` = `0x88`, `event` = `resign`, `withdraw`, `unvote`, `owner_change` | per block | the 0x88 call or log in an imported block | planned, not implemented; default-off PQ feature |
| `xone_system_contract_owner_events_over_value_total` | counter | `contract` = `0x88`, `event` | per block | counts a 0x88 event whose stake or vote value is at or above `PQ_PARAM_CANARY_VALUE`; a cumulative counter, so a scrape between blocks does not miss it | planned, not implemented; default-off PQ feature |
| `xone_canary_tripwire_spends_total` | counter | none | per block | counts a transaction in an imported block whose sender is the NUMS tripwire account below; any value above zero is the signal, so it has no owner threshold | planned, not implemented; the account does not exist yet (D-17) |

The existing `xone_equivocations_total` (labels `kind` = `vote`, `proposal`) also counts kept evidence; the proposed alert rule for `PQ_PARAM_EQUIVOCATION_COUNT` uses `xone_equivocations_total{kind="vote"}`, because `xone_forensics_proofs_total` also counts quorum-certificate forensics proofs. A forensics proof is a separate signal.

Canary threshold parameters. Each is an owner parameter, not a code constant. The document has no value for any of them.

| Parameter | Use | Value | Status |
| --- | --- | --- | --- |
| `PQ_PARAM_CANARY_VALUE` | 0x88 `resign`, `withdraw`, `unvote` or owner-change event at or above this value counts as a tier 1 input | the value | owner to set |
| `PQ_PARAM_CANARY_WINDOW` | window over which canary events are summed | the window | owner to set |
| `PQ_PARAM_EQUIVOCATION_COUNT` | equivocation count in the window that counts as a tier 1 input | the count | owner to set |
| `PQ_PARAM_REGISTRY_WRITES_COUNT` | unexpected PQ registry writes in the window that count as a tier 1 input | the count | owner to set |

NUMS tripwire account (migration plan section 21.1, W4; planned, not created). A careful attacker who can forge a signature gains more by moving stake once than by equivocating, so the equivocation count may stay at zero. The tripwire is an XDC account whose secp256k1 public key is a nothing-up-my-sleeve (NUMS) point: the output of a published hash-to-curve of a public seed (proposed: the RFC 9380 suite `secp256k1_XMD:SHA-256_SSWU_RO_`; the seed string and domain tag are not chosen). Its address is the last 20 bytes of the Keccak-256 hash of the 64-byte public key, as for any account. Anyone can repeat the derivation and check that the key came from the seed, so nobody can know its private key. The account has no code, and XDC refuses transaction type `0x04` (`pq-tx-type.md`), so it can spend only by a secp256k1 signature. Any spend from it shows that someone can forge such a signature, and it is an objective input for tier 1. Funding, and the amount, are owner decision D-17; until then the account is not funded and the counter has nothing to watch. Same idea as the BitMEX Research Bitcoin canary (April 2026, secondary source).

Rule: no new penalty for equivocation while keys may be forgeable. While a signature can be forged, a second vote under a key may be the work of an attacker, so a penalty would let an attacker punish an honest validator. An equivocation stays evidence that is counted and kept, and it is an input to review, not a cause of a penalty. A pause of 0x88 withdrawals is a separate, unscheduled design: [proposals/0x88-withdrawal-pause.md](proposals/0x88-withdrawal-pause.md).

Criteria that need evidence that is not one of these metrics:

- Key-compromise canaries, limits: a single node sees only the equivocations of votes it received itself, so a count of zero on one node does not show that none happened. The pool drops the second vote of a signer and does not report it; geth's vote-equivocation proof (`ProcessVoteEquivocation`) is not produced, so no proof of this kind goes to other nodes (see `spec/consensus/v2-bft-vote-path.md` and `spec/consensus/v2-forensics.md`). The mapping from the planned 0x88 events to the exact contract logs is unverified: the access-control logic of 0x88 is not in the pinned source (inventory row T19). The tripwire fires only if an attacker chooses to spend it; a capable attacker may ignore it and steal elsewhere, so it is one input, not the only one, and a zero count does not show that keys are safe.
- Criterion 1 (clients disagree on a state root, QC verdict or registry entry): evidence is a comparison of the two clients' outputs on the same vectors or live blocks. A single node's counter cannot show it.
- Criterion 2 (classical-only QC accepted from a `hybrid` masternode after `H`): evidence is a consensus test or a node log of the accepted QC. The vote counter does not distinguish it.
- Criterion 5 (peer split): evidence is a head-by-peer observation of the known nodes. It is not in the seven metrics above.
- Criterion 6 (safety record or registry state behind its last durable value after a restore): evidence is a comparison of the restored state with the last durable value.
- Criterion 7 (library fails a NIST vector or timing test): evidence is the test result.
- Criterion 3, limits of the metrics: the QC and TC gauges measure the certificate at the head, not the full encoded header or peer message, and time to QC includes voting, not delivery to peers. Evidence that a message hit its cap, and block propagation p95 as seen by followers, come from a cap-hit log at the enforcement point and a head-by-peer observation. Time to QC is a diagnostic.
- Consecutive QC failure and finality stalled: a cumulative timeout counter cannot show either. Evidence is the round-indexed QC outcome and the last finalized height, read from the node, not from these seven metrics.
- M6 (no secp256k1 vote counted after `P`): the `counted` result does not record the scheme. Evidence is a consensus test or an audit log of the scheme at the counting decision.
- M7 and exposed value, and fresh-follower header sync rate (section 6.6 of the migration plan): not in these seven metrics. Exposed value comes from the census output compared with the owner's threshold (`PQ_PARAM_EXPOSED_VALUE`, owner to set); the account counter shows progress only. The sync rate is a measurement by the runner on a fresh follower.
- A confirmed break or critical bug in the ML-DSA implementation (rollback condition): evidence is a written, reproducible report, not a metric.

## 9. Mainnet

A placeholder only. A mainnet schedule depends on the Apothem report, which covers at least the run from `H` through a number of epochs (G) with no stop condition, and on a governance decision after it. No mainnet block, date or row height is proposed here, and the mainnet rows stay `Unscheduled`.
