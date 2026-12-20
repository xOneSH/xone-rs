# QC size: interim decision for the next devnet phase

Decision record, 7 Dec 2026. Lab and devnet only. Nothing here activates on XDC mainnet, Apothem or Ethereum, and nothing here claims quantum resistance. The list, sidecar and proof options are described in [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md) sections 3.3 to 3.6.

## Problem

No aggregation exists for ML-DSA. A hybrid QC is a list of signatures in the header, so it counts against the block cap and against sync. Arithmetic at 73 signers (the quorum minimum at 108), 3,374 B per hybrid ML-DSA-65 vote (3,309 B signature plus the 65 B ECDSA half): about 247 kB per header, so about 10.7 GB per day of header history at 2 s blocks (43,200 blocks per day). The same QC with ECDSA only is 4.75 kB (`bandwidth-model.md`).

## Options

| Option | Bytes at 73 / 108 signers | Status of the numbers | Verdict for the next devnet phase |
| --- | --- | --- | --- |
| Hybrid list in the header, with the block cap | 246.3 kB / 364.4 kB (3,374 B hybrid vote x 73 / 108; the ML-DSA-65 part alone is 241.56 kB / 357.37 kB in `bandwidth-model.md`) | arithmetic from FIPS sizes; verify CPU is lab | **Chosen as the interim format.** The only option with a format and a verifier. |
| Sidecar QC: header carries a hash, signatures travel and are stored apart | header QC 133 B at any signer count; sidecar 246.5 kB / 364.7 kB per block (arithmetic, see "Sidecar QC costing") | arithmetic, costed below | **Cost first.** Changes the header and block hash input, so it needs its own consensus change. |
| One leanXMSS plus leanVM proof per QC | 173.4 kB / 174.5 kB (lab, [lab-results-2026-11-27-leanvm.md](lab-results-2026-11-27-leanvm.md), 8 vCPU) | lab, stale pq-devnet-0 pin (leanVM c5ee9d23) | Research. Smaller than a list only above about 50 signers; stateful-key risk; needs a pin refresh first. |
| ML-DSA-65 plus leanVM proof | not measured | none: no ML-DSA guest exists at the leanVM pin used by the lab (351f7ae4), see [lab-results-2026-12-07-leanvm-mldsa.md](lab-results-2026-12-07-leanvm-mldsa.md) | Research. Not measured, so no figure and no verdict; the record lists what a guest would need. |
| Committee subsets (17 to 32 signers) | 58 kB to 108 kB (arithmetic) | arithmetic | **Rejected.** It changes the safety argument (assumption 3 of the QC proposal). |
| Falcon-512 votes | 731 B hybrid vote, 53.4 kB at 73 signers, 78.9 kB at 108 (arithmetic; 666 B signature from [precompile-lab.md](precompile-lab.md)) | arithmetic | Research. NIST category 1 against category 3 for ML-DSA-65, so not like for like; signing cost and implementation risk are not measured. |
| No QC in the header; followers rely on a checkpoint attestation | not applicable | none | Research. A follower or light client would verify without a QC; whether header-only verification survives is open ([proposals/history-checkpoints.md](proposals/history-checkpoints.md)). |
| Transient keys: a fresh pre-quantum key bound to a long-term PQ identity per window | classical-size votes (outside claim) | outside source, not reviewed by us | Research. Its bounded-window model may not fit finality that is read later. Source: eprint.iacr.org/2026/1660, not verified by us. |
| SNARK wrapping | unknown | none | Research. Cost unknown. |

Solana and Anza describe a related design (certificates kept locally, one-time keys cached ahead). Those statements are theirs, not verified by us.

## Decision

1. Keep the plain hybrid list, with the block-cap rule of the bandwidth model, for the next devnet phase.
2. Cost the sidecar first: header bytes, storage and sync traffic, and the block-hash change.
3. Reject committee subsets.
4. Leave leanVM proofs, Falcon votes, no-QC-in-header and transient keys as research.
5. Make the final pick from measured devnet numbers, not from this table.

## Why

Nothing has been measured on a devnet yet. The list is the only option with a format and a verifier. This interim call is reversible and touches no public network.

## What this record does not establish

- No devnet number exists. Every byte figure above is arithmetic or a lab number from a stated host. Small devnets (4 and 25 signers) understate the cost; the 108-signer case must be measured, or the run record must say it was not.
- Votes travel over TCP on devp2p, so a "one packet" limit is not a rule for us. A per-vote byte budget is still a useful acceptance number.
- The decision is open until the devnet run record exists.

## Limits as a function of the scheme

Decision record, 7 Dec 2026. The function is `xone_primitives::pq_limits` (re-exported by `labs/pq/src/limits.rs`, tested in `labs/pq/tests/limits.rs`). Only a build with the default-off `pq-devnet` feature, on a custom genesis that sets `pq_devnet`, activates it (the fork-row gated PQ limits for votes, timeouts, SyncInfo, header fetch, block size and RLP); nothing here activates on any public network, and every classical limit is unchanged. Every number below is arithmetic from FIPS 204 and FIPS 205 signature sizes (3,309 B and 7,856 B) plus a 65 B ECDSA half; none is measured.

### The rules

1. **Block cap (Q1).** The QC stays in the header and counts against the unchanged 8,388,608 B block cap. This is today's rule: the block size already includes the encoded header, so production behaviour does not change. The QC takes 246.3 kB at 73 signers and 364.4 kB at 108 (3,374 B x signers), 2.9% and 4.3% of the cap. A sidecar QC stays the first alternative to cost; this rule is reversible and is decided again from the devnet numbers.
2. **Floors.** Each limit is the larger of today's pinned value and what one certificate of the scheme needs, rounded up to 1 KiB. A scheme never lowers a limit, so classical inputs return exactly the pinned values.
3. **Item and byte caps.** A QC or TC carries at most as many items as there are masternodes (108) and at most `items x RLP size of one signature + 100 B` bytes. Both are checked while the list is decoded, before any signature is verified. The 100 B and the 75 B per vote below are estimates for the encoding (block info, round, gap number, list headers); the certificate layout is not decided, so they are parameters.
4. **Header responses.** The count of headers in one response is the 192 fetch, lowered to `(MAX_MESSAGE - 1 KiB) / header bytes`, where header bytes include a 3 KiB allowance for fixed fields and an epoch-block validator list. The count is taken from the largest admissible header (all 108 signers), so the 73-signer figure in the table is an estimate for quorum-size headers and is not a safe serving count. The count is chosen from the byte budget, and every response is at most `MAX_MESSAGE` (10 MiB), which the test checks for each scheme.
5. **Extra field.** `MAX_V2_EXTRA_SIZE` (20 KiB) holds a classical QC (about 7.4 kB at 108 signers). A hybrid ML-DSA-65 QC in `extra` does not fit: it needs 241 KiB at 73 signers and 357 KiB at 108. A header with a hybrid QC is refused by the current limit, so the limit must follow the scheme, or the QC must leave `extra` (the sidecar option).

### Rows (arithmetic)

Per limit, at 73 signers (the smallest valid QC of 108 masternodes) and 108 (all of them). Sizes in bytes.

| Limit | Classical (today) | Hybrid ML-DSA-65, 73 | Hybrid ML-DSA-65, 108 | Hybrid SLH-DSA-128s, 73 | Hybrid SLH-DSA-128s, 108 |
| --- | --- | --- | --- | --- | --- |
| Vote and timeout cap | 1,024 | 4,096 | 4,096 | 8,192 | 8,192 |
| QC or TC byte cap | 7,336 (108) | 246,621 | 364,816 | 578,552 | 855,892 |
| SyncInfo cap | 32,768 | 493,568 | 730,112 | 1,157,120 | 1,712,128 |
| Header with QC | 10,424 (108) | 249,711 | 367,906 | 581,642 | 858,982 |
| Headers per response | 192 | 41 | 28 | 18 | 12 |
| Block space left after the QC | 8,378,184 | 8,138,897 | 8,020,702 | 7,806,966 | 7,529,626 |
| `MAX_V2_EXTRA_SIZE` needed | 20,480 | 246,784 | 365,568 | 579,584 | 856,064 |
| Hash cache of one peer | 102,400 | 102,400 | 102,400 | 102,400 | 102,400 |
| Worst case if a peer cache kept whole votes | 1,048,576 | 4,194,304 | 4,194,304 | 8,388,608 | 8,388,608 |

The 41 headers per response differs from the 42 in the issue's table because that figure used a 247.9 kB header with no allowance; with a 1,600 B fixed part and no envelope the model gives 42 (tested). The 18 for SLH-DSA-128s at 73 signers matches.

### DoS reasoning

- A byte cap that is too low drops honest certificates: with 3,374 B per vote the 1,024 B vote cap refuses every hybrid vote, and the 32 KiB SyncInfo cap refuses every SyncInfo. A cap that is too high lets a peer make a node buffer and decode data that no valid message needs. The cap is therefore the size of the largest valid message of the scheme, not a round number.
- The caps are checked before verification. A verifier spends CPU per signature, so the item count must be bounded by the masternode set first; otherwise one message with a long `Vec<Bytes>` makes the node verify or allocate without limit. Counting items against 108 and bytes against the cap above bounds both.
- Known-hash caches hold 32 B hashes and do not grow with the scheme. What grows is any cache or pool that holds whole messages: a peer cache of 1,024 whole hybrid votes is 4 MiB, against 1 MiB classical, and a pool of three rounds of votes and timeouts at 108 signers is 2.2 MB, against 92 kB. Peer count multiplies the first figure, so such a cache must be budgeted in bytes.
- Headers per response is a byte budget. With a fixed count of 192, a hybrid response of 192 headers is about 47 MB at 73 signers, which is over `MAX_MESSAGE`; a peer that asks for 192 headers then makes a node build a message its own limit rejects. A byte-budgeted count keeps every response valid.
- A QC in `extra` over the 20 KiB limit is rejected, so a PQ devnet header cannot be accepted before that limit or the layout changes.

### What this establishes and what it does not

- It computes the limits from the scheme sizes and the signer count and shows that classical inputs reproduce the pinned values. A test reads the pinned constants from the shipping sources, so a changed constant fails it.
- It does not set any limit in a shipping crate, add a fork row, or run a devnet. A 108-signer hybrid QC, TC and SyncInfo passing end to end with an oversize one refused before verification needs a devnet row (owner) and the layout decision. Header sync from genesis on a PQ devnet within `MAX_MESSAGE` needs the devnet run (host).
- The 75 B and 100 B encoding overheads and the 3 KiB header allowance are estimates until the layout is decided.

### Height-gated extra cap (proposed, lab)

Proposed, lab only. The model is `extra_cap` in `labs/pq/src/limits.rs`, tested in `labs/pq/tests/extra_cap.rs`. It is not wired into any shipping crate or fork row: `MAX_V2_EXTRA_SIZE` and `decode_extra` are unchanged, and no fork row or height is set. Every number below is arithmetic; the signature bytes in the tests are dummy.

Rule: below the PQ hybrid height, and on every network without a PQ row, the extra cap is the classical 20 KiB (20,480 B). From the height it is the PQ cap. The PQ cap in the model is the `MAX_V2_EXTRA_SIZE needed` row for hybrid ML-DSA-65 at 108 signers, 365,568 B (arithmetic). The length is checked against the cap for the header height first, and the signature list is decoded only after that.

| Masternodes | Quorum | QC bytes, 3,377 B per item plus 100 B (arithmetic) | Within 20 KiB (arithmetic) |
| --- | --- | --- | --- |
| 5 | 4 | about 13.6 kB | yes |
| 8 | 6 | about 20.3 kB | borderline: within 300 B of 20,480 B |
| 21 | 15 | about 50.7 kB | no |
| 108 | 73 | about 246.6 kB | no |

With 3 B of RLP prefix, one hybrid ML-DSA-65 item is 3,377 B, so 20 KiB holds at most 6 of them (arithmetic). The 15-signer row (21 masternodes) is 50,655 B of items plus the estimated overhead, above 20 KiB and below the PQ cap, so it is refused below the height and accepted from it (arithmetic, lab test).

What this does not establish: the extra layout, the height, the cap source in the chainspec, the shipping change in `decode_extra`, and a 21-node devnet run are all left open.

## Sidecar QC costing

Decision step 2, costed. Lab only: no shipping crate reads this, no fork row selects it, nothing here activates on any public network, and no option is picked by this section. The model is `sidecar` in `labs/pq/src/limits.rs`, and `labs/pq/tests/limits.rs` fails if a figure in the table below differs from the function output. Every figure is arithmetic; none is measured, and none is a performance claim.

### Assumptions

- **Hash size.** The header carries a 32-byte hash of the signature list, encoded as an RLP string (33 B).
- **Fixed fields.** The header QC also keeps the fixed QC fields of the list option: block info, gap number and list headers, estimated at 100 B (`Overheads::cert`). So the header QC is 33 + 100 = 133 B, whatever the scheme or signer count. The layout is not decided, so this is an estimate.
- **Signature size.** 65 B ECDSA for the classical row; 3,309 B + 65 B for hybrid ML-DSA-65 and 7,856 B + 65 B for hybrid SLH-DSA-128s, each as an RLP string (67 B, 3,377 B, 7,923 B per item).
- **Sidecar bytes per block.** `signers` items plus the RLP list head (3 or 4 B). The sidecar holds only the signature list; its hash is the one in the header.
- **Blocks per day.** 43,200 (86,400 s at 2 s blocks). Bytes per day are bytes per block times 43,200, for one copy of the sidecars of one day, counting neither retransmission, peers, nor compression.
- **Response caps.** Headers per response is `min(192, (MAX_MESSAGE - 1 KiB) / header bytes)` with `MAX_HEADERS_FETCH` = 192, `MAX_MESSAGE` = 10 MiB, a 1 KiB response envelope and the 3 KiB fixed-field allowance of the limits section above. Signers are 73 (the quorum of 108) and 108.

### Table (arithmetic)

Bytes unless stated. "List" is the hybrid list option already in this record; its QC bytes are the QC byte cap of the limits table.

| Scheme | Signers | Header QC, sidecar | Header QC, list | Sidecar per block | Sidecar per day | Headers per response, sidecar | Headers per response, list |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ECDSA (classical) | 73 | 133 | 4,991 | 4,894 | 211,420,800 | 192 | 192 |
| ECDSA (classical) | 108 | 133 | 7,336 | 7,239 | 312,724,800 | 192 | 192 |
| hybrid ML-DSA-65 | 73 | 133 | 246,621 | 246,525 | 10,649,880,000 | 192 | 41 |
| hybrid ML-DSA-65 | 108 | 133 | 364,816 | 364,720 | 15,755,904,000 | 192 | 28 |
| hybrid SLH-DSA-128s | 73 | 133 | 578,552 | 578,456 | 24,989,299,200 | 192 | 18 |
| hybrid SLH-DSA-128s | 108 | 133 | 855,892 | 855,796 | 36,970,387,200 | 192 | 12 |

Reading it, arithmetic: the header stops growing with the scheme (the 192 fetch binds again, and a header with a sidecar QC fits the 20 KiB `MAX_V2_EXTRA_SIZE`), while the signature bytes move to the sidecar and do not shrink. The sidecar is 246.5 kB per block for hybrid ML-DSA-65 at 73 signers, about 10.6 GB per day; at 108 signers 364.7 kB per block, about 15.8 GB per day. The bytes per day are the same order as the list option (247 kB header at 73 signers); the sidecar moves them out of the header and the block cap, it does not remove them. The existing list figures (246.3 kB and 364.4 kB of signatures, 2.9% and 4.3% of the block cap, 241 KiB and 357 KiB of `extra`) are unchanged.

### What changes

- **Header fields.** The QC inside `extra` (`ExtraFieldsV2 { round, quorum_cert }`) no longer holds the signature list. It holds a 32-byte hash of that list in its place; round, block info and gap number stay. Nothing else in the header changes.
- **Block-hash input.** The block hash covers the header, so it would cover the sidecar hash and no longer the signatures themselves. Two different signature lists for the same block info give two sidecar hashes, so which list a header commits to is fixed by the hash; the signatures are bound only through that hash.
- **Needs its own change.** The header and the block-hash input change, so the sidecar needs its own consensus change and its own fork row, owned by the owner. Nothing here adds one.

### A follower that skips the sidecar

- **Can verify:** the header chain by parent hash and proposer rules that read only header fields; that each header commits to a sidecar hash; any sidecar it does fetch, by hashing it and comparing with the header.
- **Cannot verify:** that a quorum of the masternode set signed the parent. Without the signature list it cannot check the 73-of-108 threshold or any signature. It therefore trusts the peers that served the headers for finality, and a header chain from a malicious peer with arbitrary sidecar hashes passes the header-only checks. Header-only verification of a QC does not survive without the sidecar; whether a checkpoint attestation can replace it is the separate open question in [proposals/history-checkpoints.md](proposals/history-checkpoints.md).
- **Unknown here:** how long sidecars must be kept, who serves them, and whether a follower that fetches them late is slowed. These need the layout decision and a run.

### What this section does not establish

- No devnet number exists. The final pick needs the measured devnet run record of the measured-numbers issue and a byte budget set by the owner. This section picks nothing.
- The interim decision is unchanged: the hybrid list with the block-cap rule stays for the next devnet phase. The Q1 rule is unchanged.
- The 108-node simulation for each option and the sidecar storage, serving and sync protocol are not costed here.

