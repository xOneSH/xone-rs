# QNet 5051 run record

XDC QNet (chain 5051) is a hybrid post-quantum XDPoS devnet. This page is its operating record:
when it started, which epochs passed, every change to the masternode set, every halt or degraded
period, and every key rotation or revocation test. Update it at least once a week. All times are IST.
It makes no mainnet and no performance claim.

## Start

| Item | Value | Source |
|---|---|---|
| Block 0 timestamp | 2025-12-08 01:33:03 | `eth_getBlockByNumber 0x0` |
| Block 1 | 2026-12-08 23:43:02 | `eth_getBlockByNumber 0x1` |
| First hybrid seal (`pqConsensusBlock`) | block 2,700 at 2026-12-09 01:13:39 | `eth_getBlockByNumber 0xa8c` |
| Epoch length | 900 rounds | genesis `xdpos.epoch` |

Block 0's timestamp is one year before block 1. The genesis file was made with that timestamp; the
chain did not run in that year. No block exists between them.

## Weekly status

| Date | Head | Epoch | Masternodes | QC signatures | Halts since last row | Notes |
|---|---|---|---|---|---|---|
| 2026-12-10 16:15 | 68,112 | 76 | 9 | 7 of 9 (23,691 B QCs) | 0 halts; 4 degraded periods (below) | 2 s blocks, roots equal on the validators |

## Masternode set changes

Each new masternode registered its ML-DSA-65 role keys (seal, vote, timeout) in the `0x…5051`
registry and was proposed with stake in the validator contract. It joins at the first epoch switch
whose gap block is after the proposal.

| When | Set | Change |
|---|---|---|
| 2026-12-08 23:43 (block 1) | 4 | four xOne validators from genesis |
| 2026-12-09 night | 5 | a GP5 validator joins; first canonical block 48,630 at 04:50 on 10 Dec |
| 2026-12-10, epoch 67 | 6 | an xOnePy validator joins |
| 2026-12-10 13:30:45, epoch 72 | 7 | an xOneC validator joins |
| 2026-12-10 14:30:47, epoch 74 | 8 | a legacy XDPoSChain (`pq5051`) validator joins |
| 2026-12-10, epoch 75 | 9 | an xOneTS validator joins |

## Halts and degraded periods

No full halt so far. Degraded means blocks kept coming and roots stayed equal, but some rounds timed out.

| When | Severity | What happened | Cause | Fixed by |
|---|---|---|---|---|
| 2026-12-09 night to 10 Dec 04:50 | SEV3 | every 5th round timed out | the 5th masternode was in the set before its node sealed | the node started sealing |
| 2026-12-10 06:35 to 07:02 | SEV3 | the GP5 masternode stopped proposing | the node lost its peer links | the peers came back |
| 2026-12-10 14:34 to the epoch 75 switch (about 15:15) | SEV3 | the XDPoSChain masternode stopped at block 65,655 (8 masternodes, 7 voting: one seat of margin) | it computed a different receipt `cumulativeGasUsed` after a storage refund and rejected block 65,656 | the client was put on standby on purpose, then rejoined |
| 2026-12-10 15:44 and 15:53 to 15:56 | SEV3 | proposer turns skipped after the epoch 76 switch (max gap 33 s) | disk and CPU saturation on the host shared by five validators | the load ended |

## Key rotation and revocation tests

None yet. A masternode's ML-DSA-65 key has not been rotated or revoked on QNet. Add a row here for
each test: the date, the masternode, the registry transaction, the block where the new key started
to verify, and the result.

## What counts as an operating record

Pass when this page shows at least four weeks of weekly rows and at least one rotation and one
revocation test with their results.
