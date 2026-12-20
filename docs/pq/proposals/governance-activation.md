# Proposal A3: governance and activation boundary for any PQ change

The PQ account, wallet and validator migration research issue, track B research. **Research only.** This document describes the conditions under which a PQ rule could be activated. It does not schedule, recommend or enable anything. **No production activation without network governance, independent audits and a multi-client devnet.**

Pins: geth-XDC `6fc8e8c2088b7f18264f5663036669d04fa7becf`; xOne `main` of 2026-11-14.

## 1. Why one client cannot do it

A PQ account or validator rule changes block validity. A node that does not implement it rejects the first block that uses it and forks off. XDC has several clients (geth-XDC as the oracle, and the clients in the fleet); the rebuild keeps the wire and consensus freeze of plan B10 (`../README.md`, no-activation rule 3). So activation is a network decision and a coordinated release, not a flag of one binary.

## 2. Gate Q (what must be true before activation)

From the no-activation rule in [`../README.md`](../README.md) and the `xone-rs-pq-readiness` skill. Each item is evidence, not a promise.

| # | Condition | Evidence required | State today |
| --- | --- | --- | --- |
| Q-1 | Written protocol specification | A spec in `spec/` with byte layouts, domains, fork rows, failure cases | none (this track is research) |
| Q-2 | Review by security and consensus owners | Signed review per proposal | not started |
| Q-3 | Independent audit | Report on the specification and on each client implementation | none; no library is audited (`../implementations.md`: "never independently audited") |
| Q-4 | Vectors that pass in at least two independent clients | Vector files from the oracle plus results in two clients, and the ACVP and KAT results for every enabled id, in each client. The ACVP vectors stay private (`../kat-sources.md`: the ACVP-Server repository has no licence file), so only the results are recorded. The client makes no FIPS 140-3 claim beyond what `../standards.md` section 7 already records | no vectors exist |
| Q-5 | Multi-client devnet run | Run record under `docs/perf.md` (blocks, restarts, rotation, mixed versions) | no devnet |
| Q-6 | Wallet and signer readiness | At least one wallet and one remote signer that can produce the signatures | none known (T24 unknown) |
| Q-7 | Cost lab under contract | Lab results on a host that meets `docs/perf.md` (`docs/pq/cost-lab-plan.md`) | one shared-host run only |
| Q-8 | Governance decision | A recorded decision by whatever body governs XDC (open question 1) | none |

## 3. Activation mechanics (if Q-1 to Q-8 pass)

1. **A fork row per network** in the generated fork table (`crates/xone-chainspec/generated/forks.json`, rendered in `docs/spec/fork-table.md`). The row exists as `Unscheduled` (the placeholder `99,999,999,999`, `spec/chainspec/unscheduled-sentinel.md`) from the day the code ships, so the code can be released before any height is set. Setting a real height is the activation act and a separate decision.
2. **Order of networks**: private devnet, then net2040 and the devnets (5551, 551), then Apothem (51), then mainnet (50). Each step needs the run record of the previous step. This follows the order the repository already uses for mint tests (`docs/ops/net2040-follow.md`, `docs/ops/apothem-follow.md`).
3. **Lead time**: a height set far enough ahead for every client to release and every operator to upgrade. No number is proposed; it is a governance parameter. NIST IR 8547 gives the outer dates for classical algorithms: ECDSA at 112 and 128 bits "Deprecated after 2030, Disallowed after 2035" (threat model section 2, [S5]).
4. **Mixed-version behaviour**: documented per surface (accounts, validators, transport). Nodes that have not upgraded fork off at the height; the release notes say so.
5. **No bypass**: no flag, feature or environment variable switches a PQ rule on or off in a production build (repository rule for every gate; the PQ lab is a separate non-shipping crate, `labs/pq/tests/no_ship.rs`).
6. **Rollback**: after activation, undoing it is a second governed fork. Before activation (while the row is `Unscheduled`) nothing needs undoing. The safety record of a validator (`../../adr/ADR-010-signer-safety.md`) is never restored from a backup that is behind it; the same holds for any registry or PQ key state a validator keeps locally.

## 4. Sequence of the proposals

| Order | Proposal | Why this order |
| --- | --- | --- |
| 1 (compatible, can start without the network) | Release and snapshot signing ([bridges-release-signing.md](bridges-release-signing.md)) | no consensus or wire change |
| 2 (wire only) | Transport hybrid key establishment ([transport-identity.md](transport-identity.md)) | no consensus change, but peers must be released together |
| 3 | Anchor and checkpoint authentication ([history-checkpoints.md](history-checkpoints.md)) | bootstrap trust must not depend on old ECDSA keys alone; part is compatible |
| 4 (consensus) | Validator keys and QC format ([validators-qc-tc.md](validators-qc-tc.md)) | changes header contents; needs the registry |
| 5 (consensus) | Accounts ([accounts-wallets.md](accounts-wallets.md)) | largest user impact; needs wallets |

## 5. Stop conditions

Any one of these stops a rehearsal or an activation and is filed as its own issue:

- two clients disagree on a state root or a QC verdict in a vector;
- a QC or a vote is accepted that has only a classical signature after the cut-over;
- a safety record or key state is found behind its last durable value after a restore;
- a library used in a client fails a NIST vector or a timing test (`docs/pq/cost-lab-plan.md` Q9, Q10).

## 5a. Emergency path (if ECDSA degrades early)

**Proposal, not a decision to activate.** Nothing here schedules, enables or recommends a fork. It exists so that the network-level response is written down before it is needed. A normal cycle (devnet, net2040 and the devnets, Apothem, mainnet, one run record each, section 3) is too slow if a practical break is announced early. Coinbase says it is preparing protections "in the event of a cryptographic degradation" (an internal memo shown on X by Brian Armstrong, 3 Dec 2026; not verified by us). The NSA advisory of 2 Dec 2026 gives no immediate threat but says later discoveries could shorten the timeline (from search results; our fetch of the page was refused, so not verified by us).

### Evidence that starts the emergency path

The trigger rule for a change of defaults is [`../standards.md`](../standards.md) section 11.2; it starts preparation only, and nothing is applied without the owner's written yes. An emergency needs written evidence, not a rumour: a public, reproducible attack or a statement by a standards body or national agency that ECDSA on secp256k1 is practically attackable earlier than the dates in section 3, item 3. **Delegated decision of 7 Dec 2026 (the owner may override it in review).** The evidence rule in this paragraph is approved as written; it starts preparation only. Authority is split. Qualifying evidence lets the team draft the change (standards.md section 11.2); the owner's written yes declares the client-side emergency path and authorises building and shipping a release with the rule behind an `Unscheduled` row. Activation on any network additionally needs a recorded decision of that network's own governance process. This document does not name that body (section 6, item 1) and authorises no activation. The inputs for the migration time are listed in [../timeline-inputs.md](../timeline-inputs.md).

### Graded response (proposed, not adopted; owner decision D-14 open)

This is the same three tiers as in [`../standards.md`](../standards.md) section 11.2 (see its table of tier, inputs, decider, actions and validity change). They are proposed, not in force, and not adopted. The evidence rule in the paragraph above is tier 2 and is unchanged. The precautionary tier sits below it.

- **Tier 0, watch.** The ECDSA watch item in standards.md section 11.2. Decider: none; the watcher logs it.
- **Tier 1, precautionary.** Starts on credible evidence of a weakness that has not been made public. Proposed entry rule (D-14 open): two independent inputs, at least one objective (a canary below, or a public cryptanalysis result); (a) and (b) are subjective and cannot start tier 1 alone. Named inputs: an agency statement that confirms a weakness without naming the scheme (for example the ONCD, NSA and CISA joint statement of 2 Dec 2026, "discoveries that impact the security of some cryptography currently in use", quoted as theirs, not verified by us), and a statement by protocol researchers of a major chain (for example Justin Drake and Vitalik Buterin, 3 and 6 Dec 2026, posts on X, not verified by us, and they say their figures are speculation). The NSA press release of 2 Dec 2026 is unverified and is not an input. Proposed objective inputs, not in the list until the owner accepts them: the key-compromise canaries of [`../apothem-activation.md`](../apothem-activation.md) section 8.1 (vote equivocations, counted and not penalised; unexpected PQ registry writes; 0x88 `resign`, `withdraw`, `unvote` and owner-change events above an owner-set value; any spend from the NUMS tripwire account, funding D-17). A canary is one input to review; it does not declare tier 1 by itself. Actions: plan K, R and H earlier and draft interim advice. Proposed planning artifacts: a release branch with `Unscheduled` rows (backup switch, 0x88 withdrawal pause) and no height set, approved advisory text, and an operator runbook; building and signing stays with the owner. Proposed exit: the inputs are explained, or the decider ends or renews tier 1 in writing at a fixed review date set on entry. Each entry and exit is written to the convergence log (docs/plans/pq-convergence-log.md). The advice is published only after the owner's written yes. **Tier 1 never changes which transactions are valid.** It has no freeze and no fork row. Each input gets a dated row in standards.md 11.1 that records the tier.
- **Tier 2, emergency.** The evidence rule above, unchanged.

Proposed deciders (the owner picks; none is chosen here, D-14 stays open): for tier 0, the watcher records and nobody declares. For tier 1, option A: the owner declares in writing. Option B: the owner and a named second reviewer declare together. Option C: the owner delegates the declaration to a named person in writing; the watcher lane and agents never declare tier 1. For tier 2, the existing split in the paragraph above (the owner for the client-side path, the network's own governance for any activation). Tier 1 has no effect on the network, so it needs no network decision.

### Design position

- **Forward only.** No block that carries a quorum certificate is reverted. A key break lets an attacker spend from exposed accounts, but the chain history stays what was committed. The response changes which transactions are valid after a height `H`, never which blocks are final before it.
- **Halt and restart is the last resort.** If a forged transaction is already inside a committed block, or validators' vote keys are forged (a vote key is a secp256k1 key today, [validators-qc-tc.md](validators-qc-tc.md)), operators may have to stop the network at an agreed height and restart on the new rule. This needs a recorded governance decision, the same release for every client, and a restart order of masternodes. It is accepted only as a last resort (delegated decision of 7 Dec 2026, the owner may override it): forward operation must be unable to continue safely, and the halt needs a recorded network governance decision.
- **Candidate rule: P2 (freeze) with an escape.** After height `H`, a legacy transaction (types `0x00` to `0x04`) from an exposed account is invalid, with no exception for a registration or a commitment: a legacy transaction proves only knowledge of a key that a forger can also derive. The escape is a type `0x50` path only: a registered account sends hybrid or pq-only transactions ([../pq-tx-type.md](../pq-tx-type.md) section 3, which already bars its legacy transactions), and an account with a dormant backup commitment made before the cutoff sends the `mode 0` reveal ([dormant-backup.md](dormant-backup.md) section 3, Reveal). P1 (time-locked claim) is slower to build and cannot protect contract-held funds (accounts-wallets.md section 4), so it is the fallback if the owner rejects a freeze.
- **What happens at `H` to accounts with no registration.** Every account whose key is exposed, or may be exposed, cannot spend by a legacy transaction after `H` unless it first takes the type `0x50` path above. This includes an account that has never signed a transaction on this chain: its key is not observed here but is not safe ([../threat-model.md](../threat-model.md) class (b)), because the same key may have signed on another EVM chain, a `personal_sign`, an EIP-712 message or a permit. So the rule does not treat a nonce-0 account as unexposed, and an owner who has not prepared cannot make a first legacy transaction after `H`; a first transaction that would also expose the key to the mempool could be front-run by a forger. The cost is that unprepared owners are frozen, not moved or burned, until a recovery path exists ([emergency-recovery.md](emergency-recovery.md) describes one and why it is not ready). This is the cost of P2 and it is stated, not hidden.

### Fork row and drill

A devnet-only `Unscheduled` row (section 3, item 1) named for the degradation case, and a drill that runs the rule on a private devnet, are **not built**. The rule itself exists as the devnet-only rules flag `XdcRules::ecdsa_freeze` (default off, no row sets it; `docs/plans/decisions/4225.md`). The row and the drill wait for the type `0x50` implementation, for the issue that tracks the fork-row rule, and for the owner, since a fork row is owner-only. No fork row is added by this document.

### Network order and lead time

Order for an emergency: private devnet, then net2040 and the devnets, then mainnet. Apothem stays in the order if the evidence allows; the owner may drop it. Each step keeps a run record, but the records of the earlier steps may be one combined run.

**Readiness rule (delegated decision of 7 Dec 2026, the owner may override it):** the height `H` is set only after operators at least equal to the QC threshold (0.667 of the masternodes, [validators-qc-tc.md](validators-qc-tc.md)) have confirmed in writing that they run the release, and only after the network decision above. Operator readiness is a prerequisite for choosing `H`, not a substitute for leaving account owners time to register a PQ key or a commitment before it (operator step 4). No fixed number of days or blocks is set.

### Operator steps

1. Read the signed release note and verify the release signature ([bridges-release-signing.md](bridges-release-signing.md)).
2. Upgrade the client, check the version and the new fork row on the node, and confirm to the coordinator.
3. Do not restore a validator safety record from a backup that is behind it (section 3, item 6).
4. Before `H`, owners of exposed accounts register a PQ key or a dormant commitment.
5. After `H`, check that the node follows the chain; a node that stopped at `H` has not upgraded.

### Non-upgraded nodes

They reject the first block with the new rule and fork off at `H` (section 3, item 4). The release note says so, and a node that is still on the old rule must not be used to read balances or to submit transactions after `H`.

### Special cases

- **EIP-7702.** After `H`, an authorization tuple signed only with secp256k1 from an exposed account is invalid, as for a registered account ([../pq-tx-type.md](../pq-tx-type.md) section 5). Otherwise a delegation would bypass the freeze. A delegation installed before `H` to code that authorises by `ecrecover` (a smart wallet) is not cleared by this rule: a forger can call it and move the EOA's own balance. This is unprotected, like contract-held funds. A rule that clears or blocks such delegations at `H` is a possible addition and is left to the owner.
- **Precompile 0x01 (`ecrecover`).** Unchanged (T32). Contracts that authorise by `ecrecover` are outside the client; the ecrecover-dependency census and builder checklist ([`../builders.md`](../builders.md)) name them. A contract-held fund is not protected by P2.
- **Masternode keys.** A masternode's vote key and its owner key are secp256k1. The vote key signs QCs and the account key moves funds; after a break both can be forged. The emergency path covers the account key through the same account rule. The vote key is covered only by the validator proposal and needs the halt-and-restart route if forged votes are seen.
- **Unprotected list.** Not protected by this path: contract-held funds that use `ecrecover` or multisigs; EOAs delegated before `H` to `ecrecover`-based code; accounts without a registration or a pre-cutoff commitment (frozen under P2, including nonce-0 accounts whose key is exposed elsewhere); an account whose first record a forger wrote before the cutoff, when its owner has no seed for an S1 proof ([dormant-backup.md](dormant-backup.md) section 3, Forged first record); an attacker who acts before the evidence is public; and off-chain systems (bridges, custody, release signing).

## 6. What this document leaves to the owner

1. **Who governs.** The inputs do not name the body that decides a network rule change for XDC (masternode vote, foundation, a client-team process). The owner names it.
2. **Whether to take any proposal to governance**, and when. The issues say activation is outside this backlog.
3. **The Q-3 audit scope and who pays for it.**
4. **Which clients count as "independent" for Q-4** (the oracle line and its ports share semantics; ADR-002 lists the shared failure domains).
5. **Emergency path (section 5a).** Decided on 7 Dec 2026 as a delegated decision that the owner may override: the split trigger authority, the evidence rule, halt as a last resort, and the readiness rule (record: `docs/plans/decisions/4225.md`). Still open: naming the network governance body (item 1), and a fixed lead time if one is ever wanted. The devnet-only `Unscheduled` row and the drill stay blocked on the fork-row rule and the owner; the rule is built as the default-off flag `XdcRules::ecdsa_freeze` (`docs/plans/decisions/4225.md`).
6. **D-14, graded response (section 5a).** Open owner item: whether to adopt the precautionary tier below the emergency tier, and who declares each tier. Deciders are proposed in section 5a (options A, B and C); none is chosen. Until the owner decides, the evidence rule alone applies and tier 1 does not exist.
