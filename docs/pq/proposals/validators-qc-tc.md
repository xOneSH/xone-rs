# Proposal A2: PQ validator keys, votes, QC and TC

The PQ account, wallet and validator migration research issue, track B research. **Research only. No activation, no change to the network.** See [governance-activation.md](governance-activation.md) for the gate.

Pins: geth-XDC `6fc8e8c2088b7f18264f5663036669d04fa7becf`; xOne `main` of 2026-11-14. Rows `T..`, `P..` from [`../inventory.md`](../inventory.md); numbers from [`../bandwidth-model.md`](../bandwidth-model.md) (arithmetic on the lab sizes, not a network measurement).

## 1. What exists today

| Surface | Today | Row |
| --- | --- | --- |
| V1 seal (M1) and double validation (M2) | secp256k1 over the same digest; M1 and M2 differ only by assigned address | T09, T10 |
| V2 proposer signature | secp256k1 over the header hash with full `extraData` | T11 |
| V2 vote | secp256k1 over `keccak256(rlp(VoteForSign{ProposedBlockInfo, GapNumber}))`, 65 B | T12 |
| V2 timeout | secp256k1 over `keccak256(rlp(TimeoutForSign{Round, GapNumber}))` | T13 |
| QC and TC | a list of individual 65-byte signatures, no aggregation; threshold `count >= masternodes * 0.667`; peer intake cap 150 signatures | T14, T15 |
| Sign transaction to 0x89 | an ordinary ECDSA transaction | T17 |
| Key custody | one keystore-unlocked key signs T09-T13 and T17 | T22 |
| Masternode registry | contract 0x88 by `msg.sender` | T19 |

Observed domain gaps that a new format must not inherit (threat model section 7): timeouts carry no block hash and no chain id, so the same bytes are valid on every XDC network for the same round and gap; votes and timeouts have no explicit tag (separation is the RLP shape); M1 and M2 sign the same digest.

## 2. Assumptions

1. ML-DSA aggregation in leanVM is not measured at the lab pin ([record](../lab-results-2026-12-07-leanvm-mldsa.md)), and no aggregation exists for SLH-DSA. For those schemes, QC and TC stay lists of individual signatures (`bandwidth-model.md` A4). A hash-based scheme can be aggregated with a STARK proof: option A2-agg (section 3.6) is measured in [../lab-results-2026-11-27-leanvm.md](../lab-results-2026-11-27-leanvm.md).
2. 108 masternodes at most; 73 signatures is the quorum minimum at threshold 0.667; the Apothem sample reaches 78 and the median is 21 (`bandwidth-model.md` A1, A3; inventory section C).
3. Safety rests on at least two thirds of validators holding honest keys; a PQ change must not lower that.
4. A stateful scheme (SP 800-208) is considered only for infrastructure keys, never silently: it needs a durable one-time-state reservation that a datadir rollback never restores (`../../adr/ADR-010-signer-safety.md`; `xone-rs-pq-readiness` rule 6).

## 3. Proposal

### 3.1 Role keys and a registry

- **Separate keys per role**: seal (V1 and V2 proposer), vote, timeout, sign-tx. Today one key does all (T22). A leak of a vote key then does not give a seal key. Cost: four registrations per validator.
- **Registry**: an extension of 0x88 (T19) or a new system contract, mapping the validator address to `(role, alg_id, public_key, valid_from_epoch, valid_to_epoch)`. A new key becomes valid at an epoch boundary only, so every node sees the same set for a round (epoch-switch semantics, `spec/consensus/v2-epoch-switch-and-gap-snapshot.md`).
- **First registration is authorised by the candidate owner**: the 0x88 candidate owner (`getCandidateOwner`, T19) plus a proof of possession by the new PQ key. The candidate (ECDSA) key alone is refused. This is a design rule for the lab and devnet phase that the owner may override. The same rule is in `spec/consensus/pq-registry.md` section 7.
- **Rotation and revocation**: a revocation takes effect at the next epoch boundary. There is no dedicated emergency revocation path in the registry (decided for the lab and devnet phase on 7 Dec 2026, a delegated decision the owner may override). A role key is revoked only under the change authority rule below. If the PQ key is lost, stolen or its holder will not cooperate, the candidate owner uses the existing 0x88 `resign`; the candidate then drops out of the pool read at the next gap snapshot, and its keys stop counting from the first epoch switch whose validator list is derived from a snapshot that reflects the resignation (not when the snapshot is taken). Known limit: this removes the whole validator, not one role, and the validator comes back as a new candidate. Key-specific emergency revocation is revisited before any non-devnet fork row. On the devnet registry a stolen key is revoked by itself, one role at a time, with the candidate kept: section 3.1.1, "Devnet path".
- **Change authority (decided for the lab and devnet phase)**: after a validator's first PQ registration for a role, every change to that role (a rotation, a revocation or an algorithm change) needs a signature by the CURRENT registered PQ key for that role. While the validator is `hybrid`, the ECDSA key also signs; ECDSA alone is never enough. A rotation also needs a proof of possession by the new key; a revocation needs no new-key proof. This is the same rule as `../pq-tx-type.md` section 3.1 for accounts.
  - **First registration**: the owner plus the new-key proof (above). The owner may overwrite a first-registration record until `H` ([`../apothem-activation.md`](../apothem-activation.md)); after `H` the current-key rule applies and an owner overwrite is refused. Before `H` the overwrite is an explicit exception to the current-key rule: it replaces a pending or already counting first record, replaces a same-epoch pending entry instead of counting as a second change, restarts the challenge window, and affects only epochs whose gap snapshot includes the write. A first record stays pending for a challenge window of at least one epoch and counts only from the first epoch boundary after the window ends.
  - **Self-owned candidate (residual risk)**: when the owner address equals the candidate address, owner authority adds nothing over the ECDSA key. The plan is a dormant commitment stored as early as `R` allows. The residual risk is stated, not solved.
  - Shape taken from EIP-8483 (Draft, created 2 Nov 2026), owner registers, later requests overwrite earlier ones before the migration fork: their text, <https://eips.ethereum.org/EIPS/eip-8483>, read 7 Dec 2026, not verified by us.
  - **Revoked role**: a revoked role stays revoked. It never returns to first registration, and it does not become "no PQ key" in the section 3.3 table.
  - **Order**: at most one pending change per validator and role per epoch. The registry rejects a second change for the same epoch. The signed change binds the validator, the role, the hash of the current key, the new key (if any), the chain id and the target epoch.
  - **Lost key (known limit)**: if the current key is lost or its algorithm is retired, a normal rotation is blocked, and there is no ECDSA-only fallback. The validator leaves and comes back as a new candidate. `../pq-tx-type.md` section 3.2 writes the same limit for accounts.
- **Key lifetime (decided for the lab and devnet phase)**: role keys are long-lived and are rotated or revoked at epoch boundaries. There are no epoch-scoped Merkle key trees (one key per epoch, as Algorand State Proof keys do; Algorand statements are theirs, https://specs.algorand.co/keys/keys-state-proof, not verified by us), because the per-vote byte cost of such keys falls on the QC, which is already the largest cost. The signer deletes a rotated-out key once its `valid_to_epoch` has passed, and a restored backup must not bring the key back (the same never-lowered rule as the safety record, ADR-010 section 5). The erasure test is written with the registry work. This does not protect signatures already made with exposed ECDSA keys; that stays with the registry and checkpoint work.
- **Remote signer**: the fencing-token interface (`docs/ops/keys.md`, P05, ADR-010) is algorithm-agnostic; a PQ key behind it needs the same persist-before-send rule for the highest voted round.

- **Storage layout (devnet slice 1)**: the predeploy sits at `0x0000000000000000000000000000000000005051` (`xone_primitives::pq_registry`), in a devnet genesis only; no precompile row executes the address (`crates/xone-evm/tests/pq_address_reservations.rs`). Each `(validator, role)` has two records, so a rotation writes the next key while the current one stays valid until the boundary. Roles: seal 0, vote 1, timeout 2, sign-tx 3. Record `k` (0 or 1) starts at `base = keccak256(keccak256(validator_word || u256(role)) || u256(k))`:

  | Slot | Content |
  | --- | --- |
  | `base` | `alg_id << 128 \| valid_from_epoch << 64 \| valid_to_epoch`; zero means no record |
  | `base + 1 + i` | word `i` of the public key, the last word zero-padded on the right (61 words, 1,952 B, for ML-DSA-65) |

  A record is valid in epoch `e` when `valid_from_epoch <= e` and (`valid_to_epoch == 0` or `e < valid_to_epoch`); when both records are valid, the later `valid_from_epoch` wins. No valid record and one that has ended means revoked: no signature of that role counts. No record at all means no PQ key (section 3.3). An unknown `alg_id` reads as an empty key and fails closed. The pure reader `read(validator, role, epoch, sload)` is in `xone-primitives`; `xone-consensus` (feature `pq-devnet`, chain spec `pq_devnet` only) builds the hybrid key map from the post-state of the gap block (`v2::hybrid::registry_keys`). Tests there: V-B1, V-B8, V-B9 for the stale-state read (the two-client restart run waits for a devnet host), and no read on any named network. Register, rotate and revoke are the devnet contract `crates/xone-primitives/contracts/PqRoleRegistry.sol` (proof of possession through 0x0113), with its pinned solc 0.8.28 runtime embedded in `xone-primitives` and installed by the lab devnet genesis; V-B10 to V-B13 are in `crates/xone-evm/tests/pq_devnet_registry.rs` (feature `pq-devnet`).

#### 3.1.1 Key-specific emergency revocation: options (owner decision; not chosen)

This subsection writes down the options. It does not change the decision of 7 Dec 2026 above: for the lab and devnet phase there is no dedicated path, and the exit for a lost key is the 0x88 `resign`. The choice for any non-devnet fork row is open; open question 3 in section 7 tracks it.

**Devnet path.** The devnet contract `PqRoleRegistry.sol` already has a key-specific `revoke` under the change authority rule: the current key of the role signs and the validator's ECDSA key sends (option A1), and the key stops counting from the first epoch whose gap snapshot includes the write (option E1). The candidate and its other roles are unchanged. `xone pq revoke --role <seal|vote|timeout>` (pq-devnet build) sends it and reads the record back. This covers a stolen key, whose holder can still sign. It does not cover a lost key (A2 or A3), a round effect (E2) or re-registration of a revoked role; those stay owner decisions. The contract bytes are unchanged.

Why it is worth writing down. A stolen vote key keeps counting until a `resign` reaches an epoch switch. The window, as arithmetic only: up to 2 epochs x 900 blocks x 2 s = 3600 s ("arithmetic"). A `resign` also removes the whole candidate, so the set and the rewards change for an event about one key.

**Authority (who may sign the revocation).**

- Option A1: the current key of the role signs a self-revocation (this proves possession). While the validator is `hybrid`, the ECDSA key also signs, as the change authority rule above requires. This option needs no new rule, but it does not help when the key is lost, because the holder cannot sign.
- Option A2: the candidate owner key signs the revocation. This covers a lost key. Its cost is that the owner key is then the authority for the role, which weakens the separation of keys per role. While hybrid, the ECDSA co-sign is still required.
- Option A3: both A1 and A2 are accepted. A revocation by A2 is the break-glass case.
- In every option a revocation needs no new-key proof, because it adds no key. A rotation still needs it.

**Effective point (from when the key stops counting).**

- Option E1: the first epoch switch whose snapshot includes the write. A write made before the gap block of the current epoch takes effect at the next epoch start; a write after that gap block is absent from the snapshot for the next epoch and takes effect one epoch later, which widens the window by one epoch. A variant that re-reads the registry at the epoch start would avoid this and is an owner choice. The signer set stays stable inside an epoch and every node already reads the set per epoch (epoch-switch semantics). The exposure window is that of the arithmetic above, shortened only by the time to the next epoch start.
- Option E2: the next round. This closes the window sooner but changes the set inside an epoch. It needs a header-carried marker so that every node applies the revocation at the same height, and it needs a rule for a QC that is already in flight. It is a larger change to the consensus path.

**Determinism.** Every node must apply the revocation at the same height. The revocation is a registry write at a known height. The effective epoch is derived from the height of the write, and a node reads the key state from the snapshot for that epoch, not from the live registry. Inputs are ordered by (height, index in block), so the result does not depend on the order in which a node received them. With E2, the marker in the header is the source, not the local clock.

**QC rule.** A QC that carries a vote by a revoked key after the effective point is invalid as a whole. It is not only that vote that is dropped. Before the effective point the key counts as today.

**Candidate and role state.**

- The candidate stays a candidate. A key revocation does not touch the pool read at the gap snapshot.
- The revoked role stays revoked, as decided on 7 Dec 2026. Whether and how the role can be registered again is an explicit owner question. Choices to weigh: never (the validator must `resign` and come back); a new registration signed by the owner key with a delay; or a registration only through the rotation path from a new role entry created by the owner. The model in `labs/pq` refuses the first-registration path for a revoked role.

**Interaction with rotation and `resign`.**

- Rotation: a revocation and a rotation of the same validator and role are both changes. The rule of V-B13 (one change per validator and role per epoch) applies, so the second is refused. A rotation off a revoked key is refused.
- `resign`: the 0x88 `resign` stays the exit for the whole candidate and is unchanged. A key revocation never changes the pool. The revocation record stays after a `resign` and a later re-entry as a candidate (owner question above).
- Registry entry for the model: `(validator, role, alg_id, key, valid_from, valid_to, revoked_at)`. `revoked_at` is the first epoch in which the key no longer counts.

**Vectors (map to scenario S13 of the migration plan: rotation of a vote key and an emergency revocation of one key).** Lab model: `labs/pq/src/key_revocation.rs`, tests `labs/pq/tests/key_revocation.rs`. Epoch-start effect, current-key authority rule; the options above are not decided. On the pinned devnet contract: R-1, R-3, R-5 to R-8 and R-10 in `crates/xone-evm/tests/pq_devnet_registry.rs` (R-4 is V-B12 there); in consensus: `s13_a_revoked_vote_key_refuses_a_qc_from_its_epoch` in `crates/xone-consensus/src/v2/hybrid.rs`.

| Vector | Expect |
| --- | --- |
| R-1 the key before and after the effective epoch start | counts before it, never after it |
| R-2 the same inputs in every order | the same registry state and the same refusals |
| R-3 revocation of one role key | the candidate stays in the pool |
| R-4 first registration, or a rotation, for a revoked role (also after `resign` and re-entry) | refused; other roles of the validator are not affected |
| R-5 revocation without the current-key signature | refused |
| R-6 `hybrid` revocation without the ECDSA co-sign, or with a wrong one | refused |
| R-7 revocation without a new-key proof; rotation without one | revocation accepted; rotation refused |
| R-8 rotation then revocation in one epoch, and in a later epoch | the second in the same epoch is refused; later, the new key is revoked and the old key stays out |
| R-9 `resign` after a revocation | pool changes, revocation record stays |
| R-10 a revocation written after the gap block of the epoch | takes effect at the second next epoch start under E1 as written; not covered by the lab model, which treats every write as before the gap; covered on the devnet contract |
| S13 a QC carrying the revoked vote after the effective epoch | refused as a whole, also when the other votes reach the threshold; the other masternodes still form a QC (consensus unit test). The run on a devnet waits for a host |

### 3.2 Message domains

Every signed message gets an explicit domain and one length-framed preimage, defined once in [qc-format.md](../qc-format.md) section 1 (proposed: `u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || payload`). The 255-byte context of FIPS 204 can carry the tag [S2]. `crates/xone-primitives/src/crypto.rs` already has a `Domain` per use (`SealV1`, `Validator`, `VoteV2`, `TimeoutV2`, `SyncInfoV2`) and ignores it for secp256k1, so the signed bytes of today are unchanged. For timeouts the chain id and genesis hash close the cross-network gap of threat model section 7, item 1.

### 3.3 Hybrid rule and QC format

| Phase | A vote counts toward a QC if | QC contents |
| --- | --- | --- |
| Before activation | ECDSA verifies (today) | list of ECDSA signatures |
| Registration window (`hybrid`) | ECDSA **and** PQ verify, for validators with a registered PQ key; ECDSA only for the others | both signatures per counted vote; size adds (`bandwidth-model.md` A11) |
| After a per-validator cut-over epoch | PQ verifies; an ECDSA-only vote from that validator is invalid | PQ signatures only |

AND, not OR: a QC made partly of ECDSA votes is only as strong as its ECDSA part (threat model section 8). The rule that retires ECDSA for a validator after its PQ key is registered must be part of QC validity, not a node policy.

### 3.4 QC size: the real cost

A header carries the parent QC (T14). With ML-DSA-65 (3,309 B per signature) and no aggregation:

| Signatures in the QC | ECDSA per header | ML-DSA-65 per header | ML-DSA-65 growth per epoch (900 blocks) |
| --- | --- | --- | --- |
| 8 (net2040 median) | 520 B | 26.47 kB | 23.82 MB |
| 21 (Apothem median) | 1.36 kB | 69.49 kB | 62.54 MB |
| 73 (quorum minimum at 108) | 4.75 kB | 241.56 kB | (table 4) |
| 78 (Apothem maximum in the sample) | 5.07 kB | 258.10 kB | (table 4) |
| 108 | 7.02 kB | 357.37 kB | (table 4) |

Votes at 108 voters per 2 s round: ECDSA 13.93 kB per round; ML-DSA-65 364.28 kB per round, 182.14 kB/s (`bandwidth-model.md` table 3). Verification CPU for the QC of 78 and 108 votes per round at the lab p50: 7.37 ms per block and 10.20 ms per round for ML-DSA-65 against 11.96 ms and 16.56 ms for ECDSA `recover` (table 5). Verification is not the problem; bytes are. SLH-DSA is larger still (7,856 B at the smallest set); with SLH-DSA-128s the 78-signature QC takes 139.81 ms per block and 108 votes take 193.59 ms per round to verify (table 5, single core), so it is not a candidate for the vote path.

Ways to bound the size, each a research question and none a proposal:

1. **Sidecar QC**: the header carries a hash of the QC and the signatures travel and are stored separately. Changes the header format and the block hash input; needs a consensus change of its own.
2. **Per-epoch committee for certificates**: a subset signs. This changes the safety argument (assumption 3) and must not be adopted without a new analysis.
3. **Dropping individual signatures after finality** (prune old QCs): a history-and-light-client question, see [history-checkpoints.md](history-checkpoints.md).
4. **Aggregation** for a PQ scheme: none is standardised. Option A2-agg (section 3.6) is the measured candidate.

### 3.5 Timeouts, TC, SyncInfo

The TC is a list of timeout signatures (T15) and SyncInfo carries a QC and a TC (T16). They follow the QC rules above, with the chain id and genesis hash in the timeout domain. The intake cap of 150 signatures per peer message (T14) is in bytes about 150 x 3,309 B = 496 kB for ML-DSA-65 (arithmetic), so the cap needs a byte limit as well as a count.

### 3.6 Option A2-agg: leanXMSS votes and timeouts, one leanVM proof per QC and TC

This option follows pq-devnet-0, where validators sign with leanXMSS at a leaf derived from the slot, and a leanVM STARK proves many signatures at once. It is research only and is not part of the A2 proposal. It changes only the vote and timeout roles of section 3.1. The seal and sign-tx keys stay as in A2.

- **Keys.** The vote and timeout key of each masternode is a leanXMSS key at the pinned leanVM revision. Its public key is 32 B, so a registry entry for 108 masternodes is 3.46 kB. Registration follows section 3.1, and a change follows the change authority rule of section 3.1. The proof of possession is a leanXMSS signature at a reserved leaf. A change signed by a leanXMSS key uses another reserved leaf, separate from the proof-of-possession leaf and from the vote and timeout leaves.
- **Leaf = round.** `leaf = 2 × (round − r0) + t`, where `r0` is the round at which the key became valid (an epoch boundary) and `t` is 0 for a vote and 1 for a timeout. Rounds only increase, so leaves only increase. A timeout that is resent for the same round signs the same bytes at the same leaf, and leanXMSS signing is deterministic, so this is no reuse.
- **Key lifetime.** 2^32 leaves is 2^31 rounds, which is 136 years at 2 s rounds. A bottom tree holds 2^16 leaves, which is 32,768 rounds or 18.2 hours. Preparing the next bottom tree takes 4.8 s (measured), so the signer must prepare it before the current one runs out, never on the vote path.
- **QC and TC.** `QuorumCert { proposed_block_info, gap_number, signer_bitmap, proof }`. The proof is one leanVM proof that every set bit's registered key signed the vote digest of section 3.2 at the leaf of the QC's round. The threshold check counts bits. The aggregator is the node that forms the QC (the next proposer) and proves it once. A TC is the same over the timeout digest. The byte cap of section 3.5 becomes a cap on the proof size.
- **Measured** (8 vCPU, not validator hardware; [../lab-results-2026-11-27-leanvm.md](../lab-results-2026-11-27-leanvm.md)):

  | Signers | Proof | Proving (stable / experimental) | Verify | ML-DSA-65 list |
  | --- | --- | --- | --- | --- |
  | 8 | 151.9 kB | 0.074 s / 0.140 s | 9.3 ms | 26.47 kB |
  | 21 | 163.2 kB | 0.083 s / 0.060 s | 8.9 ms | 69.49 kB |
  | 73 | 173.4 kB | 0.169 s / 0.098 s | 8.9 ms | 241.56 kB |
  | 108 | 174.5 kB | 0.219 s / 0.152 s | 9.2 ms | 357.37 kB |

  Signing takes 225 ms at p50 and 1.5 s at p99 at this pin, and verifying one signature takes 63 µs. A single leanXMSS signature is 2,404 B, so 108 votes per round are 259.6 kB of signatures on the wire, against 357.4 kB for ML-DSA-65.
- **What it buys.** From about 50 signers up, the proof is smaller than an ML-DSA-65 list. At 108 signers it is about half the size (157 MB per epoch instead of 321.63 MB). Below about 50 signers, which covers the net2040 and Apothem medians, it is larger. It never comes near ECDSA: 174.5 kB against 7.02 kB at 108.
- **State-reuse risk (SP 800-208, [../standards.md](../standards.md) section 5).** Two different messages signed at the same leaf let an attacker forge signatures under that key. In XDPoS, equivocation is a vote for two blocks in one round, and it then becomes a key compromise, not only a safety fault. The signer must persist the highest signed round before it releases a signature, and a datadir rollback or restored backup must never restore an older round (assumption 4, ADR-010). The remote signer of section 3.1 is the place for this rule. leanXMSS is not SP 800-208 XMSS and is not a NIST scheme, so a software signer cannot claim SP 800-208 conformance.
- **Pinning.** A proof verifies only with the same leanVM revision. Every client would have to pin one revision per fork, as pq-devnet-0 does. This is a new consensus dependency that would need an audit.
- **Open.** The p99 sign time; prover hardware for the aggregator; a proof-size and proving-time trade-off at other `log-inv-rate` values; how the hybrid phase of section 3.3 works with a proof (an ECDSA list plus a proof); and the timeout and SyncInfo paths under load.

### 3.7 A dormant second-family backup vote key (design; devnet slice)

Design, with one devnet-only slice in code (see "Devnet slice" at the end of this section). No named network has the row, no activation is proposed, and no id is enabled outside a `pq-devnet` build. It answers one gap: section 3.1 holds one `(role, alg_id, public_key)` per role, so a break of the vote algorithm after the ECDSA half is gone leaves the honest re-keying path signed by the broken key. The lattice and the hash-based families rest on different assumptions, so a backup of the other family is the prepared answer. It is a candidate only: the prepared fallback of [../standards.md](../standards.md) section 11.3 names id `4` for accounts, and this section applies the same id to votes. No default changes and no id is added.

**Registry layout.** Per validator, the registry of section 3.1 keeps its records and adds one optional backup field on the vote record. The timeout role reuses that one backup key (one commitment, one reveal); the tags of section 3.2 keep a vote signature and a timeout signature apart. A separate timeout backup is the alternative, not proposed here:

```
primary: (validator, role, alg_id, key)
backup:  (alg_id_2 = 4, C = keccak256(alg_id_2 || pk_2))
```

The commitment rule is rule 1 of [dormant-backup.md](dormant-backup.md) section 3: `alg_id_2` is the two-byte big-endian xOne id ([../algorithm-ids.md](../algorithm-ids.md)) and `pk_2` is the full public key at its exact FIPS size (32 B for id 4, FIPS 205 Table 2). The backup record is 2 B of id plus 32 B of commitment, against a 32 B key plus the 7,856 B signature a vote of that id carries (arithmetic, FIPS 205 Table 2).

**Registration at R.** `R` is the height of a registration window that the activation spec would set; no value is proposed here.

1. The write is authorised like a first registration in section 3.1: the validator's ECDSA key and, after the first PQ registration of the vote role, the CURRENT registered vote key (change authority rule). A backup write also needs a proof of possession by `pk_2`, checked at registration, so that a commitment to a key nobody holds is refused.
2. `alg_id_2` must be `4`. Id `6` (stateful) is refused: a vote key that must never sign two messages at one leaf is not a dormant backup, and section 2 assumption 4 keeps stateful schemes out of this role unless decided otherwise. Any other id, and an id of the same family as the primary, is refused.
3. The write binds the chain id, the validator, the role, `alg_id_2`, `C`, and the target epoch, and takes effect at an epoch boundary like every registry change. At most one pending change per validator and role per epoch (section 3.1, Order).
4. The first backup write is final; a later write with another `C` is a change and needs the change authority of section 3.1. Rotation and revocation of a backup follow the primary rules.

**Reveal.** The backup key is revealed once the switch row is active (from height `S`, below), which is before the backup family counts. The validator submits `alg_id_2` and the full `pk_2` (registry write, or the first vote carrying it, as the activation spec would choose). The reveal is valid if `keccak256(alg_id_2 || pk_2) = C`, the key length is the exact size for the id, and a signature by `pk_2` verifies on the reveal message. A wrong `pk_2`, a different id, a wrong length, a reveal naming id `6`, and a reveal before height `S` are all invalid. A backup that is never revealed never counts.

**The backup never counts before the switch.** In every epoch before the switch takes effect, a vote counts only if the primary rule of section 3.3 holds for the primary key. A vote signed by `pk_2`, revealed or not, is not counted, is not an equivocation, and is not evidence against the validator. A registered commitment changes no QC, no TC, no threshold and no key map. After the switch, only a revealed backup key counts for a validator that has one; a validator with no backup, or whose backup is not revealed, has no counted vote in that epoch. Mixed counting inside one QC is judged per validator by the family that counts for it in the epoch of the QC (section 4).

**Switch rule (prepared, Unscheduled, owner decision).** Proposed, not decided, in prose only. A single switch row would say: from height `S` reveals are accepted, and from the first epoch start at or after `S + W` the family that counts for the vote and timeout roles is the backup family. No fork row goes into code or into a chain spec by this section, and none is added to the activation table; `S` is not set. The rule is an owner decision, taken only after the trigger rule of [../standards.md](../standards.md) section 11.2 starts the preparation and the owner says yes in writing.

- Every node derives the counted family from the epoch start of the block's epoch, never from the block's own height. The effective height is always an epoch start (the same epoch-switch semantics as section 3.1), so one epoch never mixes families.
- The switch is read from the post-state of the gap block, as the registry read of section 3.1, so every node sees the same family for a round.
- Reveals open at `S` and count from the first epoch start at or after `S + W`, where `W` is a reveal window the activation spec sets (not set here; the lab model uses one epoch). So a reveal is accepted before the epoch that counts it starts, and a validator that reveals after the window is absent from that epoch and counts from the next epoch start after its reveal is accepted.
- The switch is one way inside this design. A return to the primary family is a second owner decision and a second governed fork row.

**Caps for votes, timeouts, QC, TC and SyncInfo of id 4.** All numbers are arithmetic from FIPS 205 Table 2 (7,856 B signature, 32 B public key), `xone_primitives::pq_limits` and [../qc-size-decision.md](../qc-size-decision.md) (overheads of 75 B per vote and 100 B per certificate are that record's estimates, not a decided layout). None is measured.

| Limit | Hybrid SLH-DSA-128s, 73 signers | Hybrid SLH-DSA-128s, 108 signers | SLH-DSA-128s alone (no ECDSA half), 108 signers |
| --- | --- | --- | --- |
| One signature item (RLP) | 7,924 B | 7,924 B | 7,859 B |
| Vote and timeout cap | 8,192 B | 8,192 B | 8,192 B |
| QC or TC byte cap | 578,552 B | 855,892 B | 848,872 B |
| QC or TC item cap | 73 | 108 | 108 |
| SyncInfo cap | 1,157,120 B | 1,712,128 B | 1,697,792 B |

Sources: the first two columns are the SLH-DSA rows of the qc-size-decision rows table (FIPS 205 Table 2 plus the 65 B ECDSA half). The third column is the same formula with a 7,856 B item (`108 x 7,859 + 100`), checked in `labs/pq/tests/backup_vote_key.rs`; it applies after the PQ-only height, when there is no ECDSA half. The caps are checked while the list is decoded, before any signature is verified, as in the qc-size-decision rules. For comparison, the ML-DSA-65 hybrid caps at 108 are 4,096 B (vote), 364,816 B (QC or TC) and 730,112 B (SyncInfo) in the same record. The QC at the 108-row cap is 855,892 / 8,388,608 = 10.2% of the unchanged block cap (arithmetic). Verification time at 78 and 108 signatures is in section 3.4 (lab record, single core, not a performance claim); this section adds no timing.

**Lab status.** `labs/pq/tests/backup_vote_key.rs` is an in-memory model of the rules above. It pins three commitment vectors for id 4 (`keccak256(0x0004 || pk)` with `pk` from a fixed-seed SLH-DSA-SHA2-128s keyGen) and tests that: the backup is not counted before the switch, and after it a validator with no valid revealed backup has no counted key; a wrong public key, a wrong id, a wrong length and a same-family or non-4 registration are refused; the switch happens only at an epoch start; id `6` is refused at registration and at reveal; the first backup write stays final; and the caps above. It exercises no registry contract, no signature verification of a vote and no consensus code.

**Devnet slice.** Feature `pq-devnet` only; the default and release builds link no PQ crate and read no row.

- Chain spec row `pqBackupSwitchBlock` (`ChainSpec::pq_backup_switch_block`, `is_pq_backup_epoch`). Null or absent is never. A scheduled row must be a multiple of the epoch after `pqConsensusBlock`. It is refused on chain ids 50 and 51 (null too), on a genesis with Ethereum rules, and in a build without `pq-devnet`. No built-in network sets it, QNet 5051 included. The row is the first epoch start at or after `S + W`; this slice has no separate reveal window, because the reveal travels in the vote (below).
- Registry: record index 2 (`BACKUP_RECORD`) of the vote role holds the backup. The header word has the key-record layout (`alg_id << 128 | valid_from_epoch << 64 | valid_to_epoch`) and the next slot holds `C`. The reader `pq_registry::read_backup` returns `C` only for id 4 inside its window; id 6 and any other id read as no backup. `pq_registry::reveals` checks the id, the exact key length and `keccak256(alg_id || pk) == C`. The write path of the devnet contract (first registration authorised by the 0x88 owner, proof of possession through 0x0115) is not in this slice: a devnet genesis or a test writes the slots with `pq_registry::backup_writes`.
- Consensus (`v2::hybrid`): in an epoch at or after the row, `registry_keys` maps every validator of the vote and timeout roles to `0x0004 || C` (34 B), or to an empty value when it has no backup. The seal role keeps ML-DSA-65. A counted signature is `r || s || v` (65 B) || `pk_2` (32 B) || SLH-DSA-SHA2-128s (7,856 B), 7,953 B in all, over `M'` with PQ id 4 (`xone_evm::fees::hybrid_message_for`). So a signature of one family never verifies as the other. ECDSA-only and ML-DSA-65 signatures count for nothing in such an epoch. A QC or TC with any signature that does not count is refused as a whole. The byte cap is 108 x 7,953 = 858,924 B, checked before any verification. The 32 B reveal per item adds 3,456 B at 108 signers to the 855,892 B row of the caps table (arithmetic).
- Tests: `crates/xone-primitives/src/pq_registry.rs` (the three pinned commitment vectors of the lab, layout, window, id), `crates/xone-chainspec/tests/custom_genesis.rs` (row rules, every named network), `crates/xone-consensus/src/v2/hybrid.rs` module `kill_switch` (drill S19 in memory: ML-DSA-65 counts up to the switch epoch, the backup from it, for votes and timeouts; no backup means no counted vote; wrong key, id, domain or byte; byte cap).
- Not in this slice: producer signing with the backup key, which waits for a degraded backup mode (SLH-DSA-128s signs in about 2.1 s at p50 in the lab, above the 2 s slot). So a devnet that schedules the row stops forming QCs at the switch until that lands. Drill S19 here is the in-memory half: the epoch switches from ML-DSA-65 to the backup, and nothing switches back. The return row, the readiness count of backups in the PQ readiness gate at the hybrid epoch switch, and `S`, `W`, `R` for any non-devnet network are owner decisions.

**What this design does not establish.**

1. That id 4 votes are affordable. A 108-signer QC of 855,892 B in each header is arithmetic on a model; sidecar, committee and aggregation questions of section 3.4 stay open, and no aggregation exists for SLH-DSA.
2. That the 7,856 B signature and 8 KiB vote cap fit the real gossip, mempool and sync paths. No devnet run exists for them.
3. That a second family is safe. Id 4 has its own assumptions and its own implementation risk; being a different family is not a security result.
4. The reveal window `W`, the registration height `R`, the switch height `S`, and where the reveal is carried on the wire.
5. How a validator that holds no backup behaves at the switch beyond "has no counted vote", and what the threshold does when many validators miss the reveal.
6. The trigger and the evidence that would start the switch (the owner decides; [../standards.md](../standards.md) section 11.2 and [governance-activation.md](governance-activation.md) section 5a).
7. The hybrid phase: whether a backup write needs an ECDSA part after the PQ-only height, and how a QC of the old family is validated in a block that is re-read after the switch.
8. Timeouts: that one backup key serves both the vote and the timeout role (a deviation from the one-key-per-role rule of section 3.1, chosen to keep one reveal); the timeout domain carries the same chain id and genesis hash as votes (section 3.2); timeout and SyncInfo behaviour under load with 8 KiB messages is not tested.
9. Custody of the backup key, which must sit off the hot vote signer; the signer rules of ADR-010 are not extended here.
10. Any behaviour on a real network, any performance, and any security claim.

## 4. Downgrade protection

- The algorithm comes from the registry entry for the validator and role, never from the message.
- A QC with a mix of algorithms is judged per validator by that validator's mode and cut-over epoch.
- A peer cannot remove the PQ signature and ask a node to accept the ECDSA one once the validator is in `pq-only` mode.
- Version negotiation (`eth/100`, `eth/101`, `spec/net/eth-versions.md`) is the wire side of the same rule; see [transport-identity.md](transport-identity.md).

## 5. Mixed versions and rollback

- Activation is a fork block per network, `Unscheduled` until then. Nodes without the rules reject the first QC with a PQ signature and fork off; one client cannot activate it.
- During the registration window old and new nodes must agree on every QC; the AND rule makes a hybrid QC valid for an old node only if the old node ignores the extra signature. That is a header-format compatibility question for the activation spec, not solved here.
- Rollback past the activation is a second governed fork. The safety record (highest voted round, `ADR-010`) must never be restored from a backup that is behind it; the same applies to any PQ key state.

## 6. Devnet vector plan (no activation)

| Vector | Expect |
| --- | --- |
| V-B1 registration of a seal, vote and timeout key with both proofs | accepted at the next epoch boundary, not before |
| V-B2 vote with ECDSA only after cut-over | not counted |
| V-B3 QC with q-1 valid PQ votes and one invalid | below threshold, rejected |
| V-B4 QC mixing an ECDSA-only vote for a `pq-only` validator | that vote not counted |
| V-B5 timeout signed for chain A replayed on chain B | rejected (domain with chain id) |
| V-B6 vote digest replayed as a timeout, and as a transaction | rejected (tags) |
| V-B7 byte-limit test: QC larger than the byte cap | rejected before verification |
| V-B8 epoch switch with a key rotation | every node computes the same signer set |
| V-B9 two clients on the same chain through a rotation and a restart with a stale datadir | no double sign, identical roots |
| V-B10 rotation with ECDSA and a new-key proof, no current-key signature | rejected |
| V-B11 rotation with the current PQ key, ECDSA (`hybrid`) and a new-key proof | accepted at the next epoch boundary, not before |
| V-B12 registration with ECDSA and a new-key proof for a revoked role | rejected |
| V-B13 two changes for the same validator and role in one epoch | the second is rejected |
| V-B14 owner registers a first key with a new-key proof | pending for the challenge window, then effective from the first epoch boundary after it |
| V-B15 candidate key alone registers a first key | refused |
| V-B16 owner overwrites a first record before `H` (pending, counting, or in the same epoch as the first write) | accepted; replaces the record, window restarts |
| V-B17 owner overwrites a record after `H` | refused |

V-B14 to V-B17 are design vectors, not executable until the slice-2 ABI and contract exist.

## 7. Open questions

1. QC format: keep a list (size above), a sidecar, or one aggregated proof (section 3.6). Interim answer for the next devnet phase: keep the hybrid list with the byte cap and cost the sidecar first; the final pick waits for measured devnet numbers ([../qc-size-decision.md](../qc-size-decision.md)).
2. Whether a stateful scheme is allowed for any validator role.
3. Emergency revocation authority. Decided on 7 Dec 2026 for the lab and devnet phase, as a delegated decision the owner may override: no dedicated emergency path; the change authority rule of section 3.1 applies, the exit is the 0x88 `resign` (whole candidate), and a revoked role stays revoked. Key-specific emergency revocation is revisited before any non-devnet fork row. Options for it (authority A1 to A3, effective point E1 or E2, the re-registration question): section 3.1.1, owner decision; not chosen. The devnet registry has the A1 and E1 path of section 3.1.1 (`xone pq revoke`).
4. Registry home. Decided on 7 Dec 2026, as a delegated decision the owner may override: a new devnet-only system contract installed as a genesis predeploy, not a 0x88 extension.
5. Whether to record the chain id and genesis hash in the V1 seal and V2 proposer domains too (T09-T11). Decided on 7 Dec 2026 for the lab and devnet phase, as a delegated decision the owner may override: no. Today's domains are unchanged. Only the PQ-gate domains `VoteV2`, `TimeoutV2` and `SealV2` carry the tag, the chain id and the genesis hash (framing of section 3.2); the classical digests of a chain before the gate keep their bytes.

### 7.1 Decisions for the lab and devnet phase (7 Dec 2026)

Delegated decisions; the owner may override them in review.

| Question | Decision |
| --- | --- |
| Q1 gating of the hybrid consensus path | Lab only. No fork row on any chain and nothing in a shipping crate. A later default-off feature behind a flag no named network sets is the recorded follow-up route, decided when the registry read exists. |
| Q2 home of the ML-DSA-65 verify for consensus | `labs/pq`. Forwarding the already decided optional pin of the EVM crate is the recorded later route and needs the owner's explicit OK in its own change. |
| Q3 modes of the first phase | Classical and hybrid. pq-only waits for the registry and the transaction side. |
| Q4 domain of the new digests | Tags `VoteV2`, `TimeoutV2`, `SealV2` with chain id and genesis hash, from the PQ gate only; existing digests unchanged (answer to question 5). |
| Q5 sequencing | Lab vectors now; the shipping scheme waits for the registry read and the byte limits; V-B1 to V-B9 on 4- and 25-node devnets and round time wait for a host. |

Superseded in part on 7 Dec 2026 (second delegated decision on the hybrid-consensus issue, decision record `docs/plans/decisions/3852.md`): Q1 and Q2 now take the follow-up route. `xone-consensus` has the hybrid scheme (`v2/hybrid.rs`: `VoteV2`, `TimeoutV2`, `SealV2` digests with chain id and genesis hash, ECDSA recovery and low-S first, then the ML-DSA-65 part through xone-evm's devnet verify, the V-B7 byte cap of 108 hybrid signatures checked before any verification, the duplicate-signer rule and batch recovery as today) behind its default-off `pq-devnet` feature, which forwards `xone-evm/pq-devnet`. It runs only where the chain spec sets `pq_devnet` (genesis `config.pqDevnet`), which no named network does; `bin/xone` does not enable the feature. Q3 and Q4 stand. Tests there: V-B2, V-B3, V-B5, V-B6, V-B7, TC, seal, and unreachable on every named network; fuzz target `pq_qc_decode`.

### 7.3 Model check of the registry rules (lab)

`verify/tla/PqRegistry.tla` (run with `verify/tla/run.sh PqRegistry`) is a TLA+ model of the rules decided above: records with `valid_from_epoch` and `valid_to_epoch` that take effect at an epoch boundary only (section 3.1), register, rotate and revoke with at most one change per validator and role per epoch, a revoked role that stays revoked, the readiness rule at `H` (too few registered defers `H` by one epoch), and the hybrid AND count of section 3.3 with abstract classical and PQ signatures (no PQ library). TLC checks four invariants: a type invariant, at most one pending change, `SameCountedSet` (two nodes that read the registry at different times compute the same counted set for a round) and `NoRevokedOrUnregisteredInQC` (from the hybrid epoch, no counted vote comes from a validator that was unregistered or revoked in the round's epoch). A liveness property says a round with enough registered honest validators gets a QC, under stated fairness: every validator casts or abstains, every node computes, a round with a QC ends. `verify/tla/models.tsv` records the state counts, the host, the commit and the tool version; `verify/tla/mutants.tsv` has a mutant for each invariant (a key valid mid-epoch, a revoked key still counted, AND changed to OR, and two more).

What it does not establish: anything about the real code, the signature schemes or timing. It models one vote role, one faulty validator and small bounds (2 or 3 epochs, 1 to 4 registry changes in a run, a quorum of 1 to 3). It gives every node the same votes, so it says nothing about vote delivery, timeouts or the TC. It reads the AND rule strictly (from the hybrid epoch an unregistered validator does not count), where section 3.3 keeps ECDSA-only votes for validators with no registered PQ key. It omits proof of possession, the 0x88 `resign` path, the cut-over epoch and pq-only mode. A pass is a result for those bounds only.

### 7.2 Lab status of the vectors

In `labs/pq/src/qc.rs`, hybrid mode only (ECDSA and ML-DSA-65 both verify; secp256k1 signs `keccak256(M')`):
- V-B5: a timeout set for chain A is refused on chain B, and on the same chain id with another genesis hash.
- V-B6: a vote signature is refused as a timeout, as a seal and under the transaction domains of the hybrid verifier; a preimage never starts with a typed-transaction type byte or an RLP list byte. The real transaction signing paths are not exercised by this vector.
- TC: threshold, AND rule, byte cap, other round refused.
- Proposer seal: both parts, bound to chain, header and the `SealV2` domain.
- Duplicate signer: a masternode counts once per message, also with a second valid signature of different bytes; an index outside the set is ignored.
- Payloads are the RLP of the vote and timeout structs of the format document, pinned by a test.
- Dropping the chain id from the preimage, or the tag, makes these tests fail (mutation run, lab).
- Registry change model, in `labs/pq/src/role_registry.rs` (a lab model of the section 3.1 change authority, no contract): V-B2 (an ECDSA-only vote from a hybrid validator is not counted), V-B10 (a rotation without the current-key signature), V-B11 (accepted, in force from the next epoch boundary and not before), V-B12 (a revoked role cannot register again) and V-B13 (one change per validator and role per epoch). The signed change binds validator, role, current key hash, new key, chain id and target epoch; a change signed for another chain id, genesis or epoch is refused. Removing the current-key check, the epoch delay, the revoked rule, the per-epoch limit or the hybrid ECDSA-only rule makes the matching test fail (mutation run, lab).
- Not covered: V-B1, V-B4 for pq-only, V-B8, V-B9, V-B14 to V-B17 (registry wiring and epoch switch), devnet runs and any timing.
- Header verification (feature `pq-devnet`, chain spec `pq_devnet` only): when the caller gives the registered vote keys of the parent's epoch and the seal keys of the header's epoch, the QC and the proposer seal are checked with the hybrid scheme, including V-B2 (an ECDSA-only vote or seal of a keyed masternode is refused) and the V-B7 byte cap before any recovery; the node passes no keys yet, because it does not sign hybrid, so its devnets stay classical.
