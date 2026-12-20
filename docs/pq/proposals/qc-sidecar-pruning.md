# Proposal: sidecar QC and a QC pruning rule for non-archive nodes

Research and costing note, 8 Dec 2026. **Nothing here is implemented, scheduled or activated.** It changes no network, adds no code and adds no fork row. Decision D-21 (sidecar QC and pruning) is **owner decision; not chosen.** This design needs its own consensus change and its own fork row, set by the owner. The note makes no performance, security or quantum-resistance claim.

Pins: xOne `main` of 8 Dec 2026; geth-XDC `XinFinOrg/XDPoSChain` at `03a7b9fcc2f1`.

Every number is **arithmetic**, from the sizes and block counts named in section 3. Nothing is measured.

## 1. Sidecar layout

Today a hybrid ML-DSA-65 QC sits in the header `extra`, so it is part of the block-hash preimage and cannot be dropped ([qc-size-decision.md](../qc-size-decision.md), "Limits as a function of the scheme", rule 5). The decision record says to cost the sidecar first ([qc-size-decision.md](../qc-size-decision.md), decision 2). This note does that for storage and sync. For header bytes and the block-hash change it relies on the sidecar row and the limits table of that record, and does not repeat them.

Layout:

- The header carries `qc_hash`, a 32-byte hash over the QC. The QC fields that today sit in `extra` other than the signature list (block info, round, gap number) stay in the header, so a header is still self-describing. Which bytes `qc_hash` covers is not decided; the rule below holds for either choice: a receiver rebuilds the exact byte string the producer hashed, from the header fields plus the sidecar if the hash covers the whole QC, or from the sidecar alone if it covers only the signature list.
- The sidecar carries the signature list of that QC (3,374 B per hybrid vote, `qc-format.md`).
- The block hash commits to `qc_hash`, so it commits to the signatures. A peer that serves a sidecar for which the rebuilt byte string does not hash to `qc_hash` is serving bad data, and the receiver refuses it.
- The header-size and block-hash cost of this change is in [qc-size-decision.md](../qc-size-decision.md). It needs a consensus change (new header format, new block-hash input) and a fork row; both belong to the owner.

```mermaid
flowchart LR
  H[header: qc_hash] --> S[QC sidecar]
  S -->|after window| P[pruned except epoch proofs]
```

## 2. Pruning rule for non-archive nodes

A non-archive node keeps:

1. **Each epoch's commit proof.** The proof is the 3 consecutive QCs of the 3-chain above the epoch-switch block: the QCs in the three headers directly above the switch block when their rounds are consecutive. The 3-chain rule also needs consecutive rounds, so after a timeout in that span the three headers do not commit the switch block. The rule then keeps the QCs of the first 3-chain that does commit it, and the headers that link that 3-chain back to the switch block. Which headers those are is part of the open design. The 3-chain rule is `crates/xone-consensus/src/v2/commit.rs` (`commit_blocks`); the proof shape (ends three blocks above the checkpoint, each header's QC certifies the previous header, the 3-chain commits exactly the checkpoint) is in `spec/bootstrap-anchor.md`.
2. **Every epoch-switch header.** It lists the validators of its epoch, so each validator-set transition stays checkable.
3. **A rolling window of recent QCs.** The window length is an **owner parameter**. This note does not choose it. Section 3 uses one day (43,200 blocks) only because the issue's 10.6 GB figure does.

An **archive node keeps every QC.**

A QC that is both in the window and in a commit proof is stored once.

```mermaid
stateDiagram-v2
  [*] --> Stored
  Stored --> Pruned: window passed, not epoch proof
  Stored --> Kept: epoch proof
```

```mermaid
flowchart TD
  A[QC arrives] --> B[sidecar store]
  B --> C{epoch proof?}
  C -->|yes| K[keep]
  C -->|no| W[drop after window]
```

## 3. Byte table

Inputs, all from repo docs:

- Vote size 3,374 B = 3,309 B ML-DSA-65 signature (FIPS 204) + 65 B ECDSA half (`qc-format.md`, `qc-size-decision.md`). QC bytes count signatures only (no bitmap, no RLP overhead), as in `bandwidth-model.md`.
- 900 blocks per epoch, 43,200 blocks and 48 epochs a day, a year is 365 days (`bandwidth-model.md` A2, A12).

Derived counts (arithmetic): 43,200 x 365 = 15,768,000 blocks a year; 48 x 365 = 17,520 epochs a year; 3 x 17,520 = 52,560 proof QCs a year (300 times fewer QCs than blocks).

QC size: 73 x 3,374 = 246,302 B; 108 x 3,374 = 364,392 B.

| item | kept by full node | kept by archive | bytes per year at 73 signers | bytes per year at 108 signers |
| --- | --- | --- | --- | --- |
| every QC (no pruning, today's layout) | no | yes | 3,883,689,936,000 B = 3.88 TB (arithmetic) | 5,745,733,056,000 B = 5.75 TB (arithmetic) |
| commit proof, 3 QCs per epoch | yes, every epoch | yes (inside every QC) | 52,560 x QC = 12,945,633,120 B = 12.9 GB (arithmetic) | 19,152,443,520 B = 19.2 GB (arithmetic) |
| rolling window, 43,200 blocks (one day; owner parameter) | yes, constant size, not a yearly growth | yes (inside every QC) | 10,640,246,400 B = 10.6 GB held at any time (arithmetic) | 15,741,734,400 B = 15.7 GB held at any time (arithmetic) |
| epoch-switch header | yes, every one | yes | 17,520 headers; header bytes not counted here | same |
| QCs in both the window and a proof | stored once | n/a | at most 3 x 48 = 144 QCs = 35,467,488 B (arithmetic), subtract once | 52,472,448 B (arithmetic), subtract once |

Re-derivation of the issue's figures:

- 3.88 TB at 73 signers: reproduced (3.884 TB).
- 5.75 TB at 108 signers: reproduced (5.746 TB).
- 12.9 GB: reproduced (12.95 GB at 73 signers). It is the yearly growth of the commit proofs. At 108 signers it is 19.2 GB.
- 10.6 GB: this is a **window inventory, not a yearly figure**. It matches one day of QCs at 73 signers (43,200 x 246,302 B = 10.64 GB), so no mismatch. At 108 signers one day is 15.7 GB. A different window length scales it in proportion.

The yearly growth of a pruned node is the proof line (12.9 GB at 73, 19.2 GB at 108), plus the epoch-switch headers. The window is a constant on top. A node that has run for more than the window holds, for QCs: proofs of all epochs older than the window, plus the window. With a one-day window that is 10,604,778,912 B (window minus 144 overlapping QCs) plus 12.9 GB for each year of history at 73 signers.

Not counted: header fields other than the QC, transaction bodies, state, the validator-set data of epoch-switch headers, and any index. The epoch-switch header size is left out because the sidecar header encoding is not decided.

## 4. Sync, serving and light clients

### 4.1 What a pruned peer serves

- Headers and epoch-switch headers: all, to genesis.
- Sidecars: only inside its window, and for each epoch's commit proof.
- For a QC it no longer has, it answers with an explicit "history not available" status that names the block and the lowest block for which it still serves sidecars. It never answers with an empty list, a zero count or a default. This follows the rule of `spec/retention.md` (`Missing::UnsupportedHistory { class, block, floor, pivot }`). The wire form of the status is not designed here.
- A pruned peer says in its status message that it is not an archive node and what its window is, so a requester can pick an archive peer first. The field is not designed here.

### 4.2 When a sync needs an archive peer

- A sync from genesis that verifies every QC needs an archive peer, because pruned peers do not hold the QCs between proofs.
- A sync that starts from the pinned bootstrap anchor, or from a snap-sync pivot, and verifies from there on, does not need one for older history, if the anchor checkpoint is an epoch-switch block (its proof is kept) or lies inside the window of the serving peer. An anchor checkpoint that is inside an epoch, older than the window, has no kept proof on a pruned peer: its proof must travel with the anchor, or the sync needs an archive peer.
- Serving an old QC to anyone else (forensics, a node that audits history) needs an archive peer.

### 4.3 Snap sync and the bootstrap anchor after pruning

The verifier starts from the pin that the anchor requires (`spec/bootstrap-anchor.md`, "What is still trusted"). From the pin it:

1. checks the contiguous headers of the commit proof (the three headers above the epoch-switch block) and their sidecars: each sidecar, rebuilt as in section 1, hashes to its header's `qc_hash`, each QC certifies the previous header, the signatures verify against the epoch's validator set, and the 3-chain commits exactly the checkpoint;
2. checks each validator-set transition between proofs: the validator list of the next epoch-switch header comes from the chain whose last commit proof was checked.

A list of epoch-switch headers alone does not give parent-hash links: those headers are 900 blocks apart, so nothing ties one to the next. Contiguity comes from the commit-proof headers, which are consecutive blocks whose parent hashes link. How the chain between two proofs is covered (by the stored headers, which are kept, or by a fresh sync of that range) is part of the design that the owner decides. This note does not claim the checks above are complete.

### 4.4 Light clients

A light client can check epoch-switch headers plus each epoch's commit proof. The proof shows that keys in the listed set signed. It does not show that the next list was elected, and a proof checked only against the list in its own switch header does not prove authorisation. Authenticating each validator-set transition needs a separate mechanism that this note does not provide; until then the light-client claim is conditional on it. A client also needs one input from outside the chain, as `spec/bootstrap-anchor.md` says. For the PQ attestation of such a checkpoint see [history-checkpoints.md](history-checkpoints.md).

## 5. geth-XDC parity notes

Read-only, at `XinFinOrg/XDPoSChain` `03a7b9fcc2f1`. These describe behaviour and no code is copied. Line numbers are at that pin.

- The V2 QC travels in the header: `getExtraFields` decodes the `QuorumCert` out of `header.Extra` (`consensus/XDPoS/engines/engine_v2/utils.go:264`), and `verifyHeader` verifies it (`verifyHeader.go:75`, `:95`, `verifyQC` at `engine.go:1000`). So there is no sidecar today: the QC is in the block hash input.
- The 3-chain commit is `processQC` (`engine.go:1085`) calling `commitBlocks` (`engine.go:1160`): the parent and grandparent must have rounds one and two below the proposed block. This is the rule the commit proof relies on; the xOne version is `v2/commit.rs`.
- Epoch-switch detection is `IsEpochSwitch` (`epochSwitch.go:165`) and the validator list is read from the epoch-switch header.
- Snap sync: `spec/bootstrap-anchor.md` cites a QC-verified pivot (`snap_pivot.go`) and `inCheckpointCatchup`. Neither file is under `engine_v2` at this pin, so those line numbers belong to the pin that spec names and are not re-checked here.
- No QC pruning rule was found in the files above. This note did not search the whole tree, so "none exists" is not claimed.
- A sidecar and a pruning rule are a header and block-hash change. A second client must make the same change at the same height, so the change needs geth-XDC parity ([geth-xdc-second-client.md](geth-xdc-second-client.md)).

## 6. Rules

1. The sidecar design must state how the header commits to the QC. (It does: `qc_hash`, section 1.)
2. The pruning rule must keep each epoch's commit proof. (Section 2, item 1.)
3. The pruning rule must keep every epoch-switch header. (Section 2, item 2.)
4. Archive nodes must keep every QC. (Section 2.)

## 7. What this note does not establish

- D-21 is not chosen and is the owner's decision.
- It does not choose the window length, the sidecar encoding, the wire status for pruned history, or the fork height.
- It does not show that history verification after pruning is complete; section 4.3 lists the checks and one open point.
- The byte figures are arithmetic and cover QC signature bytes only. No devnet number exists.
- Nothing is activated. A consensus change and a fork row are required first.

Re-check when the QC format or the signer count changes.

See also: [pq-sync-storage.md](pq-sync-storage.md) for the store mapping, anchor sync procedure, snapshot format and test rows.
