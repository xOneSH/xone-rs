# ADR-010: Signer safety (anti-equivocation state)

Status: proposed (Gate B and D design review). Nothing here is proven on a real disk or on two hosts. Issue: signer anti-equivocation state. Depends on ADR-005.
Code: `crates/xone-consensus/src/v2/safety.rs` (pure rules, record bytes, fence), `crates/xone-db/src/safety.rs` (store trait, in-memory fault store), `sim/` (simulator). Test plan: `tests/signer/PLAN.md`.

## 0. Sources

- **[G file:line]** geth-XDC `XDCIndia/go-ethereum` at the pin named in the signer anti-equivocation state issue (`6fc8e8c2088b7f18264f5663036669d04fa7becf`). The copy read is a plain source tree without `.git`; its lines agree with the issue's links (`vote.go:292-297`, `timeout.go:225-296`). Paths are under `consensus/XDPoS/engines/engine_v2/` unless they start with `core/` or `params/`.
- **[A file:line]** Aptos `safety-rules`, `aptos-labs/aptos-core` main at `c60a164e56d06d5a3681aa3d58d4c4aaa093946c`, `consensus/safety-rules/src/`. Read through the GitHub API on 2026-11-11.
- CometBFT's signing discipline is named by the issue. I did not read it.
- **[D]** a decision of this ADR. **[U]** not verified.

## 1. What geth does today, and what is missing

| # | Behaviour at the pin | Source |
|---|---|---|
| G1 | The voting rule: no vote when `currentRound <= highestVotedRound`; the block round must equal the current round; vote if there is no lock QC, or the proposal's QC round is above the lock round, or the block extends the lock block | `vote.go:404-446` (`isExtendingFromAncestor` at `vote.go:449-462`) |
| G2 | `highestVotedRound` is latched after the local handler accepted the vote and before broadcast, with the round being voted (not `currentRound`), and written with `WriteBFTHighestVotedRound` | `vote.go:281-298` |
| G3 | The signature is made before the latch and the write (`signSignature` at `vote.go:234`). It stays in the process until broadcast, so it cannot leak first, but the order is sign, then write | `vote.go:233-298` |
| G4 | The write is a plain `Put`; the DB is pebble with `NoSync`. The record lives in chaindata, so restoring chaindata lowers it | `core/rawdb/accessors_xdc.go:125-131`; `ethdb/pebble/pebble.go:234` |
| G5 | A missing or malformed value reads as 0, called a "safe default". 0 is the lowest value, so a wiped record allows any vote | `core/rawdb/accessors_xdc.go:114-122`, `engine.go:581-596` |
| G6 | The lock QC is persisted (`WriteBFTLockQC`) when `processQC` raises it. It only rises: new lock round must be above the old one | `utils.go:499-510`, `core/rawdb/accessors_xdc.go:168-181` |
| G7 | `highestQuorumCert` rises by round and is not persisted. `highestTimeoutCert` rises by round and is not persisted | `utils.go:479-486`; `timeout.go:474-478` |
| G8 | `sendTimeout` signs for `currentRound` and writes no record. `OnCountdownTimeout` calls it again at every timeout period, so the same timeout is sent several times per round | `timeout.go:225-297`, `timeout.go:299-329` |
| G9 | The timeout payload is `(round, gapNumber)`, not `round` alone. `gapNumber` comes from the epoch of the current head, by one of two branches (epoch switch at the round, or the head's epoch info). If the head changes inside one round across an epoch boundary the payload may change **[U, not tested]**. The issue asks to confirm that the payload is deterministic per round "as the reason" no record is written: it is deterministic only for a fixed head | `timeout.go:230-264, 267-270` |
| G10 | The leader's guard is `highestSelfMinedRound`: no proposal for a round `<=` it. It is persisted with a plain write | `mining.go:24-31`; `engine.go:134-143` |
| G11 | A timeout does not change `highestVotedRound`. After a timeout in round r a proposal for r can still be voted until a TC moves the round | `timeout.go:225-297` (no write), `vote.go:406` |
| G12 | Timeout length is `Base^min(exp, MaxExponent) * TimeoutPeriod`. Current mainnet row: 60 s, Base 1.0, MaxExponent 0 | `params/config.go:2491-2496`, `params/config.go:2551-2558` |

Reference pattern, [A]: a timeout for round r is refused if r is below `last_voted_round`, raises `last_voted_round` to r, and the record is written before the signature is made (`safety_rules_2chain.rs:37-49`; write at 47, sign at 49). A vote needs a round above `last_voted_round` (`safety_rules.rs:213-231`). A second vote request for the same round returns the stored vote (`safety_rules_2chain.rs:68-73`).

## 2. Signer identity

The signer is the address of the validator key (`x.signer`, set with the sign function). The record stores the 20-byte address. At start the unit compares it with the configured address and refuses on a mismatch (a record of another key is never adopted). One store directory holds one identity. A new key means a new directory and a new record; there is no migration of rounds between keys.

## 3. The safety record

All integers little endian. `SafetyRecord::encode`, 339 bytes (format version 2; version 1 had three slots and 299 bytes):

```
off  len  field
0    4    magic "XSR1"
4    2    format version (1)
6    20   identity (address)
26   8    seq: count of writes of this record. Not a clock
34   8    highest_voted_round: highest round of a vote (a timeout does not raise this; geth G11)
42   160  signed[vote], signed[timeout], signed[propose], signed[seal_v1]: round u64 | digest 32 (round 0 = none)
202  1    lock flag (0 or 1)
203  48   lock QC: hash 32 | round u64 | number u64 (all zero if the flag is 0)
251  48   highest QC, same layout
299  8    highest_tc: round of the highest TC
307  32   keccak256 of bytes 0..307
```

- The checksum is keccak256 (same choice as ADR-005 section 6.2). Decode checks length, magic, version, checksum, and that an unset lock is all zero. Any failure is a refusal to sign, never a reset to zero (this removes G5).
- Only rounds, hashes and numbers of QCs are kept. The certificates stay in chaindata. `BlockRef` has the fields of `BlockInfo` (branch `feat/xb-04-header-vectors-v2-types`); it is replaced by it when that merges.
- **Monotonic invariant:** every field of a new record is `>=` the same field of the old one (`SafetyRecord::dominates`). `decide`, `observe_qc`, `observe_tc` and `sight` can only raise. A test and the simulator check it.
- `per-type highest signed round`: the three `signed` slots. `highest_voted_round` is the highest vote only (geth G11; section 7).

## 4. The store

Decision [D]: its own directory `datadir/xone/safety/`, not inside `chain.mdbx`, and not a table in an MDBX environment of its own.

- Separate from chaindata: restore, snapshot import, `SetHead` and unwind work on `chain.mdbx`, `static/` and `journal/` (ADR-005 section 1). A tool that replaces those must not be able to replace the record. The safety directory is outside every backup set of those tools; a full-disk image or VM snapshot is the case the fence (section 8) covers.
- A file, not MDBX: the record is one 339-byte value with one writer. MDBX would add an mmap environment, its sync-mode choice (ADR-005 section 4) and a second copy of its failure modes for one key. A file needs one fsync per write.
- Layout: `safety.rec` of two slots of 1024 bytes, created at `init`, fsynced with its directory once. A write goes to the slot that does not hold the newest valid frame, then `fsync`. A frame is `store_seq u64 | intent 41 | record_len u16 | record | keccak256 of the preceding bytes`. A torn write damages only the slot being written; the other slot is the last acknowledged state. Start-up takes the valid frame with the highest `store_seq`. This needs only write ordering around `fsync`, not atomic `rename` (ADR-005 N7 is `[U]`).
- No valid slot in an existing file: `StoreError::Corrupt`, refuse. Missing file: refuse until the operator runs `xone signer init`, which writes a zero record for the identity. A zero record is treated as unproven (section 8).
- `load()` syncs the file before it returns a frame, so a frame that was only in the page cache after a crash is durable before anything relies on it.
- Failure policy: any error of write or sync is fail-stop for signing, as ADR-005 section 9: the unit stops signing, the process exits, `FSYNC_FAILED` with the boot id is written (best effort) and a restart in the same boot refuses. No retry of `fsync`.
- An exclusive `flock` on `datadir/xone/safety/safety.rec` (there is no LOCK file) keeps a second process on the same host out.

`SafetyStore` has two methods: `load()` and `persist_intent(intent, record) -> Ack`. `Ack` is made only after the sync returned. The in-memory store (`fault-injection` feature, never in a release artifact) can fail before the write, after the write, at the sync, or after the sync without an ack.

## 5. Never lowered

The record changes only through `decide`, `observe_*` and `sight`, which only raise it. `xone-db` exposes no function that writes, truncates or replaces it from the chain side. In particular:

- `BlockWriter::unwind_to`, operator `SetHead`, datadir restore, and snapshot import do not read or write `datadir/xone/safety/`.
- Any tool that copies `datadir/xone/safety/` back from a backup is an operator action outside the node. The node cannot tell, so it treats every start as unproven (section 8).
- After a chain rollback the record stays high: the signer may refuse to vote in rounds it re-visits. That is the intended cost.
- PQ role keys (design only, not implemented): the signer deletes a rotated-out key once its `valid_to_epoch` has passed, and a restored backup or datadir copy must not bring it back. This extends the rule above from the record to key material. The test that a restored backup cannot sign for a finished epoch is written with the registry work. See `docs/pq/proposals/validators-qc-tc.md` section 3.1.

## 6. Write-ahead protocol

```
event -> consensus step -> Intent(kind, round, digest) + chain facts
      -> fence open?            no: refuse
      -> decide(record, intent, durability)
           refuse: nothing written, nothing signed
           same record back (a retry): skip the write
      -> persist_intent(intent, new record)   write + fsync
      -> Ack
      -> sign
      -> send
```

Rules: no signature exists before the `Ack`. The record in memory is replaced only after the `Ack`. Any store error stops signing until restart. The driver (`xone-node`, not in this item) owns this order; the simulator has its own driver with the same order.

| Crash point | State after restart | Result |
|---|---|---|
| before the write | old record | nothing signed; the consensus step re-delivers |
| written, not synced | old or new record (the load syncs it) | nothing signed |
| synced, no ack | new record | nothing signed; a retry of the same intent gives the signature; a different digest for that round is refused |
| ack, before sign | new record | same: the retry signs |
| signed, before send | new record | the signature is dropped; the retry signs the same bytes (deterministic signer) |
| after send | new record | a retry is a replay |

**Idempotent retry.** `decide` returns the input record unchanged when the intent equals the stored slot of its kind (same round and digest). The unit then signs again without a write. The signer must be deterministic (RFC 6979 ECDSA, as geth's `crypto.Sign`) so that the retry gives the same signature. A different digest for the same round is `Refusal::Conflict`. A retry of a vote after a timeout for the same or a later round is refused (section 7), so "the same signature or none" holds. Degraded storage refuses a retry too.

## 7. Rules and the timeout rule

`decide` (the voting rule inputs are from G1):

- Round 0 is never signed (it is the initial value of every guard, `engine.go:235`, `vote.go:406`).
- Vote: refuse if the round is `<=` `highest_voted_round` (G1, `vote.go:406`); refuse if the proposal does not extend the lock and its QC round is not above the lock round (`vote.go:422-443`; no lock means vote, `vote.go:422-424`). `extends_lock` and `qc_round` are computed by the consensus step from the chain (`isExtendingFromAncestor` reads headers and can fail; a failure there is the step's refusal, not a vote). The block round equal to the current round (`vote.go:414`) is a consensus-step check; the record holds no current round.
- One signature per kind and round: a second digest for the same kind and round is `Conflict`.
- Propose: refuse a round `<=` the highest proposed round (G10, `mining.go:26`).
- QC and TC observations: highest QC and highest TC rise by round (G7); the lock rises to the candidate QC if its round is higher (G6). They are written with the next intent; a crash loses only observations that no signature relied on, and they are re-derived from the chain.

**Timeout rule (decision [D]).** Signing a timeout for round r:

1. is refused if r is below `highest_voted_round` (no timeout under a round already voted: [A] `safety_rules_2chain.rs:37-42`);
2. records `signed[timeout] = (r, digest)` in the same write that precedes the signature, and does not raise `highest_voted_round` (geth G11);
3. therefore blocks every later vote for a round `< r` (`TimedOut`); geth votes only at `currentRound`, which never goes below a round it timed out;
4. is allowed after a vote for the same round r (a node may vote, then time out), and a repeat of the same timeout is a replay (G8: geth sends it every period);
5. a repeat vote, proposal or V1 seal with another digest for round r is `Conflict`. A timeout of the same round with another digest (another `gapNumber`, G9) is signed: geth `sendTimeout` recomputes the gap from the current head;
6. does not block a proposal (`Propose` has its own record).

A vote that was authorised and written but never sent is not released after a timeout for the same or a later round was signed (retry protection). A timeout itself does not raise the vote bound: a late proposal for that round can still be voted, as in geth G11.

## 8. Cross-host fencing and stale restore

Decision [D]: a **conservative quiet window with observation**, not a lease or epoch token. Every start (cold start, crash restart, failover, restore, `init`) is unproven. The rule, as implemented by `Fence` and `SafetyRecord::sight`:

1. At start the fence is closed: no signature of any kind.
2. The window is `W = 2 * TimeoutPeriod * Base^MaxExponent` of the V2 config for the highest known round (G12). Mainnet now: `2 * 60 * 1.0 = 120 s`. It is counted in wall seconds of a monotonic clock, not in loop iterations. A second counts only while the node has at least 3 peers (`FENCE_MIN_PEERS`) and has heard a valid gossip message (vote, timeout, QC or TC verified against the masternode set) in the last 5 s (`FENCE_GOSSIP_FRESH`). `Fence::credit` adds the whole seconds since the last call, so a late loop loses no second; time without peers, or after the gossip is older than 5 s, is skipped. A partitioned node does not open.
3. During the window every message verified as signed by our key that this process did not emit (vote, timeout, a QC or TC signature, the validator of a sealed header) is checked with `SafetyRecord::sight(kind, round, digest)`. If it is above the record (round above the slot of that kind, or the same round with another digest) the record is raised to it and persisted, and the window restarts from zero (`Fence::sighted`). A sighting that the record already covers changes nothing.
4. When `W` counted seconds pass with no unexplained sighting, the fence opens. A sighting after that closes it again by the same rule.

Why this works for the two cases:

- **Second host with the same key.** A live signer emits a vote or a timeout at least once per timeout period (G8, `timeout.go:299-329`; votes per round), so within `W` the new host sees it, raises its record, restarts the window, and never opens while the other lives. A host that starts beside a live one yields. After the first host is stopped, the second opens `W` after its last sighting, with a record raised to what the network saw.
- **Stale-backup restore.** The restored record is below what the old instance signed. Every signature it sent is on the network and is seen in the window (QCs, votes, timeouts, sealed headers carry our signature). The record is raised above all of them before the fence opens. This is the proof of "a newer record": the restored record is not used until the network has shown no signature of ours above it for `W` connected seconds. A wiped record (zero) is the same case.

Why not a lease or an epoch token in the record: a token in a local record cannot stop another host unless a shared service checks it at every signature. That service is a new dependency and a new way to stop all validators; a lease still needs a wait of one lease period after a holder dies, which is this window. A token also does not help a restore, which brings back an old token. The record carries `seq` for ordering only. If the owner wants a lease later, it is another gate in front of `Fence::open`, no change to `decide`.

Residual risks (not claimed to be covered; the simulator covers none of them):

- R1. A signature that reached nobody (sent into a partition and never seen) leaves no trace. A restore from before it can sign another digest for that round. `sim::tests::unseen_signature_is_the_residual_risk` shows it. Mitigation is operational: do not restore the safety directory; prefer a new key.
- R2. Two hosts that open at the same moment, or a host that starts while the other is partitioned away from it, can both sign until a sighting arrives. A random extra delay in `[0, W)` on start lowers the chance of the first case and is not specified here. Open question 2.
- R3. After a restore the first `W` seconds are a blackout of this validator (120 s on mainnet today). The same blackout applies to every ordinary restart, because a restore cannot be told from a restart. Open question 2.

## 9. Interface to storage publication (ADR-005)

`BlockWriter::durability()` returns `Durability`. The driver passes it to `decide` for every intent. `Durability::Durable` is the only value that allows a signature; `Degraded(Reconciling | NoSpace | Io | FsyncFailed)` is `Refusal::Degraded(cause)` for every kind, a retry included. A signature may refer only to a head of a published generation (ADR-005 sections 2 and 11): the consensus step builds the intent only from published data. The safety store has its own failure state (section 4); it does not use `Durability`.

## 10. Layering: only the safety unit reaches the signer

- The key and the sign function live in a crate `xone-keys` (later item). Its `Signer::sign` takes an `Authorized` value that only `xone-consensus::v2::safety` can build, and that is built only after an `Ack` (or a replay). The type makes "sign before persist" a compile error outside the unit.
- Only the crate that holds the safety unit may depend on `xone-keys`. The workspace check (`tests/signer/PLAN.md`) reads `cargo metadata` and fails for any other dependent, direct or through a re-export.
- The simulator uses a stand-in signer inside `sim/`. `xone-sim` is not a dependency of any shipped crate; the release-tree check from `xone-rs-release` must show no `fault-injection` feature and no `xone-sim` in `bin/xone`.

This item does not add `xone-keys` or `Authorized`. The simulator's own driver follows the order of section 6, and its mutants show what breaks without it.

Implemented (Dec 2026): the plan above named a crate `xone-keys`, a script `tests/signer/check-layering.sh` and a fixture `tests/signer/fixtures/bypass/`. None of them exists. The key is held by `xone-signer` behind `xone-consensus::unit::SafetyUnit`; `Authorized` is in `crates/xone-consensus/src/unit.rs` (with a `compile_fail` doctest); the dependent restriction is `RESTRICTED` in `ci/layering.py`, run by `ci/check-layering.sh`. Read `xone-keys` in this section as `xone-signer`.

## 11. What the simulator proves

`sim/` runs one validator from a seed (SplitMix64): proposals with random chain facts, timeouts with an occasional different gap, leader proposals, QCs, TCs, ticks, kills at seven points (before the write, written not synced, fsync error, synced no ack, after the ack, after sign, after send), spontaneous restarts, stale restores (an older durable record, or a wiped one), partitions (inbound messages dropped), degraded storage, and re-delivery of earlier intents. Oracle: the set of emitted signatures. Failures: two digests for one kind and round; a new vote for a round below an earlier emitted timeout (one vote in the timed-out round is allowed, geth G11); a record that went down across a non-stale restart.

Seeds and runtime are in the PR. Seeded mutants: no write before sign (caught), no fence after a stale restore (caught). Two mutations of `decide` were also checked by hand and caught (no timeout bump; `<` instead of `<=` in the vote bound). The model assumes that a signature that left the node is seen during the quiet window (R1 is outside it).

## 12. Open questions for the owner

1. **Timeout rule.** Decided and confirmed by the owner on 2026-11-22: follow geth G11 (`engine_v2/vote.go:404-411` bounds a vote by the voted round only; `sendTimeout` does not raise it). A timeout does not raise `highest_voted_round`, so a late proposal for the same round can still be voted until a TC moves the round. The double-vote rule (one digest per vote round) is unchanged. A vote below a signed timeout round is still refused, and the lock rule is unchanged. An authorised vote is still not re-released after a later timeout of that round. Code: `decide` in `crates/xone-consensus/src/v2/safety.rs` (vote bound `<=` on the voted round, timeout bound `<`); tests `timeout_rule`, `late_proposal_is_voted_after_timeout_of_the_same_round`, `no_vote_below_a_signed_timeout`.
2. **Quiet window.** Approve `W = 2 * TimeoutPeriod * Base^MaxExponent` (120 s now) on every start, or a shorter window for a start that follows a clean stop? A clean-stop marker is itself part of what a restore can bring back. Add a random start delay (R2)?
3. **Store form.** Two-slot file in `datadir/xone/safety/` (section 4) instead of an MDBX environment: approve?
4. **Lease.** Is a shared lease service wanted for validators with failover? It adds a dependency and a way to stop signing.
5. **Round numbering.** Is round 0 never signed correct at the V2 switch? I did not check which round the first V2 block carries (`GetRoundNumber` returns 0 at or below the switch block, `utils.go:801-810`) **[U]**.
6. **Timeout payload.** Decided: two different gaps in one round can happen (a late epoch block while the round is still open). The unit signs the new timeout digest, as geth does. The double-vote rule is unchanged.
7. **Chain facts.** `extends_lock` and `qc_round` come from the consensus step. Is it accepted that the safety unit trusts them (a bug there is a consensus-step bug), or should the unit re-check ancestry from headers it reads itself?
8. **Key custody.** Who owns `xone signer init` and the rule "new key, new directory"?

## 13. Gate B and Gate D

See `tests/signer/PLAN.md`. Gate B: the real file store under the ADR-005 fault matrix and the same kill points; layering fixture. Gate D: two hosts with throwaway keys on a local devnet, restore and failover cases, producer qualification. Any conflicting signature or lowered record blocks Gate D.

## 14. Addendum: the unit, the V1 seal slot, the join

- `xone_consensus::unit::SafetyUnit` is the section 10 unit: it owns the key (`Backend`: the local key, or a remote signer with its fencing token), decides, writes, then signs. A signature needs an `Authorized` value that only that module can build (`compile_fail` doctest); `xone-builder` signs only through the `Sealer` trait, and `ci/layering.py` still allows only `xone-consensus` and `xone-node` to depend on `xone-signer`. A sign transaction goes through the unit and does not change the record.
- A fourth slot, `Kind::SealV1`, holds V1 seals and M2 co-signatures by block number. A V1 height and a V2 round are different counters; in one slot a V1 height (millions on Apothem) would refuse every V2 round after the switch. The slot does not raise `highest_voted_round`. Format version 2.
- `SafetyRecord::join` (fieldwise maximum): the BFT machine keeps its own copy of the record for its observations (QCs, TC, lock), the unit holds every signature including proposals. `drive` hands the machine's record to `Sealer::sign_joined`, which joins it before the write, so the machine's later writes cannot lower a proposal round.
- `FileSafety` (`xone-node`) is the two-slot file of section 4, with an exclusive lock. Still not run under the ADR-005 fault matrix (Gate B).
- The quiet window of section 8 is a parameter of `SafetyUnit::open`. Since the ADR-010 quiet window issue it is a parameter of the network, `ChainSpec::quiet_window`: the formula of section 8 on the newest V2 config, at least 120 s on mainnet and Apothem, never 0 (net2040 120 s, the devnets 20 s). `--miner.quietwindow` can only raise it (`plan` refuses a lower value). The producer feeds `SafetyUnit::sight` with every vote and timeout that recovers to our key and with every V2 head whose validator signature recovers to it; an unexplained one is written to the record and restarts the window. Mainnet is still refused by the producer in this slice.

## 15. Addendum: planned key handover

Evidence: on net2040 (2026-11-25) a borrowed seat loaded by `xone signer set-identity` waited the full 120 s window, and net2040 times a slot out after 60 s. The seat missed turns, so a planned key move could not mint at once. Section 14 made `--miner.quietwindow` raise-only on purpose, so a lower value is not the right tool.

Decision [D]: a separate, explicit **handover wait**. The window `W` of section 8 stays the default and stays raise-only. `--miner.handover <secs>` on the node (start and every runtime swap) and `xone signer set-identity --handover <secs>` (RPC `xone_setSigner`, optional third parameter) lower only the **first** wait of the fence, down to 0. A value at or above `W` is no handover.

- `Fence::set_handover(first)` sets `left = min(left, first)`. It does not touch the restart window, so `Fence::sighted` still restarts the full `W`. The doppelganger check stays; only the first wait goes.
- The check of section 8 point 3 is unchanged: a vote, timeout, QC signature or sealed header of our key that this process did not emit, and that the record does not cover, raises the record, closes the fence and restarts the full `W`. A handover on a key that is still live elsewhere signs at most until the first such signature arrives, then stops for `W` s.
- `check_recent_sighting` (the swap's pre-check of a recent block or vote of the key) uses the handover wait, so with `--handover 0` there is no pre-check and with `--handover 30` a key seen in the last 30 s is refused.
- Every start or swap with a wait below `W` logs `WARNING: HANDOVER MODE ...` (`handover_warning`). `xone_setSigner` answers `quietWindow` with the wait in force; the CLI prints a warning.
- Mainnet is still refused. A `--dev` key has no window to lower.

Residual risk R3: in handover mode the first signatures can go out before an old signer's last in-flight messages arrive. The operator must stop the old signer first (`xone signer clear-identity` or a stop) and only then load the key. The record raise on the first sighting prevents a second digest for a round the old signer signed, as with a stale restore (R1). Tests: `a_conflicting_signature_during_a_handover_still_blocks_signing` (`crates/xone-builder/tests/producer_unit.rs`), `a_handover_wait_below_the_default_is_accepted_and_warns` (`crates/xone-node/tests/producer_plan.rs`), step 6 of `runtime_signer_swap_from_standby_and_back_with_audit_log` (`crates/xone-node/tests/signer_swap.rs`).

## 16. Addendum: cold start of a private network

Evidence: on a 4-masternode private devnet (chain 5052, 2026-12-08) all signers were stopped and started again. No node could sign: section 8 point 2 counts a second only after valid gossip, and with every fence closed nobody sends a vote or a timeout. The only way out was `--miner.handover 0`, which drops the first wait entirely.

Decision [D]: `--miner.coldstart` (config `mining.cold_start`), private networks only. Until this process has heard its first valid vote or timeout, a V2 head counts connected time with at least `FENCE_MIN_PEERS` peers as if gossip were fresh (`fence_heard` in `crates/xone-node/src/services/producer.rs`, the same rule that already applies at block 0 and on a V1 head). After the first valid gossip the rule of section 8 applies unchanged.

- The full window `W` still has to pass, with the peers connected. Sightings (section 8 point 3) still close the fence and restart `W`. The safety record still refuses a second digest for any kind and round, so a restarted signer cannot sign twice in a round it signed before the stop.
- Chain ids 50 and 51: `plan` refuses the flag and `fence_heard` ignores it. Every network that does not set it (net2040 and any spec loaded from a file) keeps section 8 unchanged.
- `xone network init` writes it to each generated `config.toml`.
- Residual risk: a live signer on the same key that is not connected to this node is not seen during the silence (as R2). On a private network the operator owns every key.

Test: `a_cold_start_counts_silent_connected_time_on_a_private_v2_head_only` (producer unit test), `a_cold_start_is_refused_on_mainnet_and_apothem` (`crates/xone-node/tests/producer_plan.rs`), and a local 4-signer devnet stopped and started at once.

### 16.1 Retries count as live gossip

Evidence: on a 4-masternode private devnet (chain 5053, 2026-12-08) all signers were stopped and started one at a time, one of them with `--miner.coldstart`. That one opened, sealed the next block and sent its vote and timeout. The other three heard them once, counted 5 s, then stayed fenced ("no valid vote or timeout for 10 s") with 15 s of the window left. The open signer re-signed the same timeout on every timer, but the copy was byte-identical: the sender's per-peer filter (`Gossip::originate`, `targets`) did not send it again, and a receiver's global filter would have dropped it as a duplicate. No 3 of 4 timeouts, so no TC and no new round: a permanent stall that only `--miner.handover 0` on two more signers ended. `--miner.coldstart` on every node does not avoid it, since it stops counting at the first valid gossip heard.

Decision [D]: a retry of the same message is sent again and counted again.

- Sender: the second and later timeout of a round (the round did not advance since the last timer) and our vote of that round go to every peer again (`Gossip::resend`, `Peers::resend_bft`), not only to peers that never had them. The first timeout of a round still goes once to each peer.
- Receiver: a copy whose hash was first seen, or last handed on, at least `REPEAT_AFTER` (5 s) ago is `Receive::Repeat` and goes to the engine like a new message, at most once per `REPEAT_AFTER` per hash. Relays of one send arrive well within 5 s and stay duplicates. The engine checks the signature as for any message, finds it already held and changes nothing; a verified signature of another masternode sets `heard_at`, so the fence counts as under section 8 point 2.
- Nothing about what may be signed changes. The fence still needs `W` s of connected time with valid gossip and `FENCE_MIN_PEERS` peers; a repeat only carries a signature some open signer already made, so with every fence closed there is still nothing to hear (section 16 above is still the way out of that). Sightings still close the fence and restart `W`. The safety record still refuses a second digest for any kind and round; a resend reuses the record entry of the first copy (a same-digest retry), so it can never be a second signature.
- Mainnet and Apothem: a retry only happens in a round that already timed out once and did not advance, the liveness path. There it costs one timeout and at most one vote per peer per timeout period (60 s on mainnet); a geth peer drops the copy as known. A receiver verifies at most one repeat per hash per 5 s, so a peer replaying old messages costs no more than one sending new ones. A round that advances on time sends exactly what it sent before.

Test: `a_full_stop_restart_resumes_when_one_signer_opens_first` and `a_full_stop_restart_without_any_cold_start_still_waits` (producer unit tests: a model of 4 signers, a full stop and starts 60 s apart, built from the real gossip filter, fence and `fence_heard`; without the retry it never forms a TC, with 15 s left on the fenced signers), `a_retry_is_sent_again_and_repeated_once_per_window` (`crates/xone-net/src/bft_gossip.rs`).

Runbook (full stop of a private network): start every signer with `--miner.coldstart` (`xone network init` sets it in `config.toml`; the lab devnet script passes it). Start them in any order. The first fence to open signs; its retries open the others within a few timeout periods. `--miner.handover 0` is not needed; keep it for a planned key handover only.

### 16.2 A silence after gossip is a stalled network again

Evidence: on the 5052 devnet (2026-12-10) three xOneRS signers with `--miner.coldstart` and one xOneTS signer were stopped and started together after the hybrid switch, at block 3,514. xOneTS has no fence: it signed the timeout of round 2852 after 10 s and sent it once; its retries hit its own per-peer filter. The three xOneRS signers heard that one copy, so the cold start ended for good; they counted 5 s, then "no valid vote or timeout for 10 s" with 5 to 12 s of the window left. Nobody else could sign, so nothing more was heard: no TC, chain stalled at 3,514. Three restarts gave the same stall.

Decision [D]: with `--miner.coldstart`, connected time counts whenever no valid vote or timeout arrived in the last bridge (`fence_bridge`, one timeout period plus 5 s; section 16.3), not only before the first one (`fence_heard`).

- A live signer on our key that is connected to us sends a vote or a timeout at least once per timeout period (section 8). A silence longer than that is the same evidence as no gossip yet: every signer is fenced. Section 16 already accepts that evidence on a private network; this only stops one stray message from cancelling it.
- Within the bridge the rule of section 8 applies unchanged. Sightings still close the fence and restart `W`. The safety record still refuses a second digest for any kind and round and any vote below the highest voted round.
- Chain ids 50 and 51 and any node without the flag: unchanged.
- xOneTS and xOnePy now send a timeout retry to every peer again, as section 16.1 does here (`resendBft`, `resend_bft`).

Test: `a_full_stop_restart_resumes_when_a_peer_sends_one_timeout_and_goes_quiet` (producer unit test: the model of section 16.1 with one unfenced signer that sends once; before, no TC in 15 minutes), `a_cold_start_counts_silent_connected_time_on_a_private_v2_head_only`, and the 5052 devnet stopped and started at once, before and after the hybrid switch, with xOneRS only, with xOneTS and with xOnePy.

### 16.3 A timeout round is longer than one timeout period

Evidence: box smoke runs of lab chain 6961, 15 Dec 2026, with 4 validators and a 60 s timeout period. One validator
was stopped and restarted. The 160-bit leanXMSS profile was used, and the 144-bit run of the same day behaves the
same way. While the restarted signer is fenced, every fourth round is its own leader round, and that round times
out. The next valid message it hears is a timeout of another signer. That message comes one full period after the
round started, plus delivery and check time, so the gap since the last vote was just over 60 s. With a bridge of
exactly one period, the gap counted as silence, and only the 5 s tail of the last vote was credited. As a result:

- the 120 s window lost about 9 s per 62 s cycle;
- after 600 s, 5 to 10 s were still left;
- the restarted signer did not sign again within the 600 s test cap.

The 144-bit run signed again after 390 s only because a cold-start credit at the restart covered about 60 s.

Decision [D]: the bridge is one timeout period plus `FENCE_GOSSIP_FRESH` (5 s).

- A live network still has to send a valid vote or timeout within each bridge. The extra 5 s covers delivery and
  check time, not a missed period.
- Sightings, the safety record and the peer minimum are unchanged.
- The cold-start rule of section 16.2 waits 5 s longer before it treats a silence as "every signer is fenced".
- Mainnet and Apothem: 65 s instead of 60 s.

Test: `a_timeout_round_is_bridged_so_the_window_opens_in_wall_time` (producer unit test: three 2 s rounds and
one timeout round arriving one period plus 1 s later, for periods of 10 s and 60 s; the window of 120 s opens
within 140 s, and the old bridge is shown to be slower). The full-stop models of sections 16.1 and 16.2 still pass.

## Owner acceptance record

To accept, the owner replaces the Status line at the top with `Status: **Accepted**, <date>, <owner>` and fills this block. Until then the ADR is Proposed. Nobody but the owner changes the status line. If the owner refuses, this block names the issue that re-opens the decision.

| Item | Proposed value | Owner entry |
| --- | --- | --- |
| Open questions 1 to 8 of section 12 | answered in the PR that accepts | answers: ______ |
| Safety store form | two-slot file `datadir/xone/safety` | accept / reject: ______ |
| Signed | | name, date: ______ |
