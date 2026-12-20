# Proposal: PQ sync, QC sidecar store, anchor sync and snapshot format

Specification note, 8 Dec 2026. **Nothing here is implemented, scheduled or activated.** It adds no code, no fork row and no network change. Every test row in section 5 is **not implemented**. The note makes no performance, security or quantum-resistance claim.

Pins: xOne `main` of 8 Dec 2026; geth-XDC `XinFinOrg/XDPoSChain` at `03a7b9fcc2f1` (as in [qc-sidecar-pruning.md](qc-sidecar-pruning.md)).

A read-only scan of `crates/` on 8 Dec 2026 found no PQ code in `xone-sync`, `xone-snap`, `xone-state` or `xone-db`. This note says where the pieces would go, so that the sync owners can review a design before any code exists. The code hold stays on.

**Numbers.** Every number is **arithmetic** and comes from [qc-sidecar-pruning.md](qc-sidecar-pruning.md) section 3, [history-checkpoints.md](history-checkpoints.md), [`spec/consensus/pq-registry.md`](../../../spec/consensus/pq-registry.md) section 3 or [`spec/bootstrap/snapshot-format.md`](../../../spec/bootstrap/snapshot-format.md). This note does not re-derive the sidecar arithmetic. It adds one line of arithmetic, marked, in section 1.3. Nothing is measured.

## 0. Owner decisions (not chosen here)

| Decision | Why it is open | Where it bites |
| --- | --- | --- |
| Window length of the QC sidecar store | owner parameter; one day (43,200 blocks) is only the value the costing note uses | sections 1 and 2 |
| Sidecar encoding (and which bytes `qc_hash` covers) | not decided in the sidecar note, section 1 | sections 1 and 3 |
| D-30: pruning of signatures after finality | not chosen; this note adds no rule for it | sections 1 and 2 |
| Release signature scheme | owner decision; see [bridges-release-signing.md](bridges-release-signing.md) section 3.1 and the migration plan decision D-24 (internal plan, not published) | section 2, step 1 |
| Sidecar and pruning consensus change, fork row, height `H` | needs its own consensus change and a row set by the owner (D-21) | all |

Where a section needs a value for one of these, it uses a named symbol (`WINDOW`, `ENC`, `RELSIG`) and says so.

## 1. Proposed store spec

### 1.1 Layers

```mermaid
flowchart LR
  R[release with anchor pin] --> A[anchor block]
  A --> S[sync forward with QC sidecars]
  S --> P[prune after window]
```

| Crate | Owns | Does not own |
| --- | --- | --- |
| `xone-db` | the MDBX tables of `chain.mdbx` (`xone_db::mdbx::T`, described row by row in `crates/xone-sync/src/mdbx/tables.rs`) and the static-file segments (100,000 blocks a file) | what a row means; no QC logic |
| `xone-state` | state rows and trie; the registry is ordinary contract storage, so nothing new is stored here | sidecars, anchors |
| `xone-snap` | snap/1 ranges and proofs for state; serves the registry account like any other account | sidecars (they are not state) |
| `xone-sync` | the sidecar store logic, the anchor check (`bootstrap::verify_anchor`), the snapshot container (`bootstrap::format`), the pruning job | the QC rule itself, which stays in `xone-consensus` |

### 1.2 Mapping onto tables

The sidecar is not state and has no state root, so it does not belong in `xone-state` or in a snap/1 range. It is chain data keyed by block, like headers and bodies.

| Proposed store | Where | Key and value (proposed) | Existing neighbour |
| --- | --- | --- | --- |
| QC sidecar | new `xone-db` table, for example `QcSidecars` | key block `u64` BE; value the sidecar bytes in encoding `ENC` (3,374 B per hybrid vote, signatures only) | `StagedBodies`, `Rewards` (block-keyed rows) |
| Commit-proof marker | new table `QcProofs`, or one flag on the epoch row | key epoch-switch block `u64` BE; value the block numbers of the 3-chain that commits it | `ConsensusEpoch` (key epoch switch block) |
| Epoch-switch headers | existing header store, not pruned | all kept, to genesis | `CanonicalHeaders`, header segments |
| Sidecar floor | one `Meta` row, for example `qc_floor` | lowest block for which the node serves sidecars outside proofs | `Meta` ascii-name rows |
| Registry state | existing `HashedStorages` / `PlainStorage` rows of the registry account | no new rows; covered by the state root | `spec/consensus/pq-registry.md` |

Notes for the implementer:

- A new table must be added to `T::ALL` and to `TABLES`. The test `the_list_has_every_table_once_and_matches_the_database` fails otherwise.
- Segments are append-only and are cut at the tail (see `spec/bootstrap/snap-install.md`, the segment manifest `first_block`). A pruning rule that keeps scattered proof blocks does not fit a tail cut. That is the reason for an MDBX table here. The sync owners may choose segments plus a small proof table instead. This note does not decide it.
- A prune is one write transaction: delete the rows below `head - WINDOW` that are not in `QcProofs`, then advance `qc_floor`. A crash leaves the old floor, never a floor above a missing row.
- A QC in the window and in a proof is stored once (the sidecar note, section 2).

```mermaid
flowchart TD
  A[QC sidecar arrives] --> B[QcSidecars]
  B --> C{in QcProofs?}
  C -->|yes| K[keep]
  C -->|no| W[delete below head minus WINDOW, then move qc_floor]
```

### 1.3 Store, content, retention, size per year

All sizes are arithmetic from the cited note, QC signature bytes only, at 73 and 108 signers. Counts: 15,768,000 blocks, 17,520 epochs and 52,560 proof QCs a year.

| store | content | retention | size per year (73 signers; 108 signers) |
| --- | --- | --- | --- |
| `QcSidecars`, archive node | every QC | forever | 3.88 TB; 5.75 TB (sidecar note, section 3, row "every QC") |
| `QcSidecars`, window part, non-archive | QCs of the last `WINDOW` blocks | rolling, `WINDOW` is an owner parameter | constant, not yearly: 10.6 GB; 15.7 GB held at any time at a one-day window (sidecar note, section 3) |
| `QcSidecars` rows kept by `QcProofs` | 3 QCs per epoch | forever | 12.9 GB; 19.2 GB (sidecar note, section 3, row "commit proof") |
| `QcProofs` | 3 block numbers per epoch | forever | 17,520 rows a year; bytes not counted (encoding open) |
| epoch-switch headers | validator list of each epoch | forever | 17,520 headers; header bytes not counted (sidecar note, section 3) |
| registry state (`xone-state` rows) | role-key records of the registry account | state, as any contract | not a yearly growth; see the arithmetic below |
| `qc_floor` | one `Meta` row | n/a | n/a |

Registry arithmetic (one added line): a record of an ML-DSA-65 key is 62 slots (`pq-registry.md` section 3). If 108 validators each had 4 roles and 2 records per role (the layout of that section), the upper bound is 108 x 4 x 2 x 62 = 53,568 slots, 1,714,176 B of 32-byte values, keys not counted. No such set is registered anywhere; the figure bounds the extra rows of a snapshot (section 3).

Not counted, as in the sidecar note: transaction bodies, state, headers other than the QC, indexes.

## 2. Anchor sync procedure for `xone-sync`

Inputs are the existing anchor ([`spec/bootstrap-anchor.md`](../../../spec/bootstrap-anchor.md): `Anchor`, `verify_anchor`, `Context.pins`, `max_age_cap`) and the plan to pin the anchor in a PQ-signed release (migration plan section 5.8, internal plan; the manifest-signature idea is in [history-checkpoints.md](history-checkpoints.md) section 3.1). The release signature scheme is `RELSIG`, an owner decision. The order below is proposed.

```mermaid
stateDiagram-v2
  [*] --> Pinned: release signature verified
  Pinned --> Anchored: manifest verified, state installed
  Anchored --> Syncing: QC sidecars verified forward
  Syncing --> Head
  Head --> Pruned: window passed
  Pinned --> [*]: refuse
  Anchored --> [*]: refuse
```

### 2.1 Steps

1. **Release.** Verify the detached release signature with `RELSIG` (offline, no network). Read the anchor pin from the signed release: the checkpoint `(number, hash)` or the provenance `(switch_number, switch_hash)`. Put it in `Context.pins`. If the signature does not verify, stop: no pin, no sync. A pin that did not come from a verified release is only allowed by an explicit operator flag, as today's `--pins` file.
2. **Manifest.** Get the anchor manifest (a snapshot file, or headers from peers). Run an anchor verifier. Before `H` that is `verify_anchor` as it is. From `H` the headers carry `qc_hash`, not the QC, so the existing verifier cannot check the proof. A version-aware verifier is needed (design open, not written): it takes the sidecars of the proof headers, rebuilds each, checks it against `qc_hash`, checks the signatures against the validator set and the hybrid rule, and checks the 3-chain, all before any state is installed. A hash check alone does not establish the hybrid rules. The first failure is the error, in the order of the anchor spec (`UnsupportedFormat`, `WrongChain`, `WrongGenesis`, `FromFuture`, `Stale`, `NotPinned`, binding errors, proof errors).
3. **State.** Install the state of the anchor (snapshot file, or snap/1 ranges), rebuild the state root and compare it with the checkpoint header. Nothing is written until the whole download has passed (`spec/bootstrap/snap-install.md`, write order).
4. **Registry.** The key map of an epoch is fixed at the post-state of that epoch's gap block (`pq-registry.md` section 6), not at the checkpoint. Read the registry at the gap block of the anchor's epoch, and for the next epoch at its gap block. If a gap block is below the anchor, its registry data must come authenticated (state proofs against a header whose hash is verified, or a field of the anchor), because a record written between the gap block and the checkpoint would otherwise select a different key than an online node uses. How that data travels is open. It is never taken from a peer's claim.
5. **Forward.** Before `H` blocks have no `qc_hash` and are verified by the legacy path as today; the sidecar path starts at the first block of `H` and above. For each such block above the anchor, fetch the header and its sidecar. Rebuild the exact byte string the producer hashed and check it against the header's `qc_hash` (sidecar note, section 1). Verify the QC against the registry of its epoch, with the hybrid rule of the validators proposal. At each epoch switch, check the validator-set transition as in the sidecar note, section 4.3. Execute the block. Write the sidecar row.
6. **Head.** When the node has no block above its head to fetch, it is in normal operation and keeps writing sidecars as blocks arrive.
7. **Prune.** A non-archive node runs the prune of section 1.2 each time the head passes the window. An archive node does not prune.

D-30 (pruning signatures after finality) is not chosen. This procedure keeps the sidecar of every block in the window, so it does not depend on D-30. If D-30 is adopted, a step is added between 6 and 7. This note does not define it.

### 2.2 Failure handling

| Failure | Detected at | Action | Never |
| --- | --- | --- | --- |
| Release signature missing, half missing or wrong | step 1 | stop, no pin, datadir empty | accept a pin from an unsigned source without the explicit operator flag |
| Anchor mismatch: manifest not equal to the pinned checkpoint or provenance (`NotPinned`, `CheckpointHash`, `RootMismatch`) | step 2 | refuse the source, try another manifest source, keep the pin; stop after the retry limit | fall back to an unpinned anchor or to the nearest checkpoint |
| Anchor too old (`Stale`) or dated in the future | step 2 | refuse; a newer signed release is needed | extend `max_age` from the manifest |
| State root does not match the checkpoint header | step 3 | write nothing, retry another peer | install partial state |
| Missing sidecar: the peer answers "history not available" with the lowest block it serves (sidecar note, section 4.1) | step 5 | ask another peer; prefer an archive peer for a block below the peer's floor; wait and retry | read the answer as an empty QC, a zero count or a default; skip the block |
| Sidecar does not hash to `qc_hash` | step 5 | refuse the data, score the peer down, ask another | execute the block |
| QC signature or hybrid rule fails | step 5 | refuse the block and its peer, as for any invalid block | accept a classical-only QC where the registry says the signer is `Active` |
| No archive peer: genesis sync, or an anchor inside an epoch and older than every peer's window | step 5 | stop with a typed error that names the block and the lowest floor seen; resume when a peer appears. A sync from a pinned anchor continues without an archive peer only if every QC from the first block above the anchor to the head is held by some peer: the commit proof of an epoch-switch anchor is kept, but a proof that ends below the serving floor leaves the blocks after it uncovered (sidecar note, section 4.2) | verify less than every QC after the anchor |
| Crash during sync | any | restart from the last stage checkpoint; sidecar rows are written with their block | |

## 3. Snapshot format extension for `xone-snap`

Today the container is `XSNP`, version 1, with kinds 1 to 10 and a trailer; a reader refuses another version before it reads a chunk (`spec/bootstrap/snapshot-format.md`, `UnsupportedFormat`). The registry rows are already in kind 3 (storage of the registry account) when the chain has the registry, and the state root covers them. What a PQ chain adds is the sidecar proof of the anchor and a declaration of what the file holds.

Proposed **version 2**:

| item | content | rule |
| --- | --- | --- |
| `version` | 2 in the container and in the manifest | read first. A version-1 reader refuses the file as `UnsupportedFormat` before any chunk, so an old reader cannot install a snapshot it cannot check |
| manifest fields | the version-1 fields plus `registry_epoch` (the epoch whose registry state the file holds), `registry_present`, and `qc_floor` (first block of the contiguous range of sidecars in the file; unset when the file holds only proof sidecars) | bound by the anchor like the other fields; encoding open (`ENC`) |
| kind 11, registry view | the decoded records of the registry account for `registry_epoch`: `[validator, role, k, head word, key words]`, sorted | the importer rebuilds the same records from kind 3 and refuses the file if they differ. The view is a cross-check, not a second source of truth |
| kind 12, QC sidecars | the sidecars of the anchor's commit proof, and of the window headers when `qc_floor` is set | each one rebuilt and hashed against its header's `qc_hash` before use. The importer checks that the file holds every sidecar from `qc_floor` to the anchor, with no gap, and refuses the file otherwise |
| trailer | lists kinds 11 and 12 like the others | unchanged rule: a byte after the trailer is an error |

Rules:

1. A version-2 reader reads version 1. It must refuse a version-1 file for a chain whose spec has the registry, because the file has no sidecars to check the first blocks above the anchor.
2. A version-2 file for a chain with no registry is allowed, with kinds 11 and 12 empty and `registry_present` false.
3. The importer refuses a file whose kind 3 rows for the registry account give a different record than kind 11 (`RegistryMismatch`, a new typed error, name provisional).
4. Registry rows add at most 1,714,176 B of values in the worst case of section 1.3, before compression, plus keys.
5. The format does not carry anything for D-30 and does not choose `ENC`.

Writing the file stays the exporter's job (`bootstrap::export`); this note changes none of it.

## 4. What a pruned peer and a snapshot exporter must say

- A pruned peer says it is not an archive node and what its `qc_floor` is (sidecar note, section 4.1). The wire field is not designed here.
- An exporter on a pruned node refuses (`NotRetained`) to write a snapshot whose `qc_floor` it cannot fill from its own store, as it refuses today for headers (`spec/bootstrap/snapshot-format.md`).

## 5. Test rows

All rows are **not implemented**. "H" is the activation height, which is not set. There is no activation and no fork row; a row that needs a PQ chain runs on a devnet genesis with `pq_devnet` only, as in `pq-registry.md`.

| Id | Case | Start | Expect | Status |
| --- | --- | --- | --- | --- |
| S1 | sync from genesis across H | genesis, archive peer | every block verified: classical before H, hybrid after; same head hash and state root as a node that was online | not implemented |
| S2 | sync from the anchor | verified release pin, anchor at an epoch-switch block, its proof inside the serving window | forward sync verified to head; sidecar rows present for the window and for each proof; no archive peer needed | not implemented |
| S2b | sync from the anchor, proof below the serving floor | as S2, but the proof ends below every peer's floor | typed stop on the first uncovered block unless an archive peer exists | not implemented |
| S3 | sync from a snapshot | version-2 file | state root matches, registry rows equal kind 11, first block above the anchor verified with its sidecar | not implemented |
| N1 | release signature half missing or corrupted | release | refused at step 1, datadir empty | not implemented |
| N1b | post-`H` anchor whose sidecars hash correctly but carry a QC that fails the hybrid rule | manifest and sidecars | refused before any state is written | not implemented |
| N2 | manifest valid but not the pinned checkpoint | manifest | `NotPinned`, no write | not implemented |
| N3 | stale anchor | manifest older than the cap | `Stale`, newer release needed | not implemented |
| N4 | missing sidecar | pruned peer | typed "history not available" with the floor; sync tries another peer; not read as empty | not implemented |
| N5 | sidecar does not hash to `qc_hash` | peer serves altered bytes | data refused, peer scored down, block not executed | not implemented |
| N6 | no archive peer for a genesis sync | pruned peers only | typed stop that names the block and floor; no skipped QC | not implemented |
| N7 | anchor inside an epoch and older than every window | pruned peers only | stop unless the proof travels with the anchor | not implemented |
| N8 | version-2 snapshot given to a version-1 reader | file | `UnsupportedFormat` before any chunk | not implemented |
| N9 | version-1 snapshot on a chain with the registry | file | refused (rule 1 of section 3) | not implemented |
| N10 | kind 11 differs from kind 3 registry rows | file | refused (`RegistryMismatch`) | not implemented |
| N11 | classical-only QC for a signer whose role is `Active` | block above the anchor | block refused | not implemented |
| P1 | prune after the window | node at head | rows below `head - WINDOW` gone except `QcProofs` rows; epoch-switch headers all present; floor moved in the same transaction | not implemented |
| P2 | crash during prune | fault injection | floor never above a missing row | not implemented |
| P3 | archive node | node at head | no row deleted | not implemented |

## 6. What this note does not establish

- It does not choose `WINDOW`, `ENC`, D-30 or `RELSIG`, and it sets no height `H`.
- It does not show that history verification after pruning is complete (sidecar note, section 4.3 lists one open point).
- It does not design the wire status of a pruned peer, the `RegistryMismatch` error text, or the new table names. The names here are placeholders.
- The byte figures are arithmetic and cover QC signature bytes and registry values only. No measurement exists.
- Nothing is activated. A consensus change and a fork row are required first. geth-XDC would need the same change at the same height ([geth-xdc-second-client.md](geth-xdc-second-client.md)).

Re-check when the sidecar encoding, the anchor design or the release scheme is decided.
