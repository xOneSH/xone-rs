# Rung-2 run record: template and local rehearsal

Rung 2 of the [mainnet signing ladder](mainnet-signing-ladder.md) is a 14-day Apothem masternode seat with
the same metrics as rung 1. This page holds the record template, the collector that fills it, and a
rehearsal of the collector on a local devnet. **No Apothem run has happened.** Apothem stays embargoed until
16 Dec 2026 00:05 IST. The owner must approve the run, the candidate registration and staking, and the pinned
release. The support-matrix cell changes only on the owner's decision.

## Collector

`ops/devnet/rung2_collect.py WORK RPC_URL METRICS_URL DATADIR VALIDATOR FROM_BLOCK EPOCH [LABEL]` is read-only. It
appends one JSON line to `WORK/rung2.jsonl`: time, head, `xone_built_blocks_total`,
`xone_missed_eligible_turns_total`, `xone_timeouts_total`, `xone_forensics_proofs_total`, the newest safety
record (`ops/devnet/record.py`), and the chain-only turn table from FROM_BLOCK to the head
(`ops/devnet/turns.py`): eligible turns, seals, misses, and the timeouts of every leader. EPOCH is the V2 epoch length in rounds:
**900 on Apothem and mainnet**, 30 on the Gate D devnet. A wrong value gives wrong turn counts without an error.
Each sample rescans every block from FROM_BLOCK to the head (2 RPC calls per block, about 1.2M loopback calls on
day 14 of an Apothem run); pass the first block of the run, not genesis. It dials only the two
URLs given. Run it once a day, and before and after every restart with a LABEL (`pre-kill9`, `post-kill9`,
`pre-update`, `post-update`).

## Template

Fill one row per day from `rung2.jsonl` (turn counts are differences of the cumulative table).

| day | date (UTC) | head | seals | eligible turns | missed turns | timeouts | `xone_forensics_proofs_total` | safety `highest_voted_round` | other masternodes: median missed-turn rate |
|---|---|---|---|---|---|---|---|---|---|
| 1 | | | | | | | 0 | | |
| ... | | | | | | | | | |
| 14 | | | | | | | 0 | | |

Restarts (each with the first seal after it, and the safety watermark before and after):

| event | time (UTC) | watermark before | watermark after | first seal after | missed turns while down |
|---|---|---|---|---|---|
| `kill -9` | | | | | |
| binary upgrade mid-epoch (installer `update`) | | | | | |

The run must use the installer's own start, update and restart paths.

Pass: 0 double-signs, and a missed-turn rate no higher than the median masternode of the same epochs.
The missed-turn rate of the other masternodes comes from `timeouts_by_leader` and the per-epoch rows of
`turns.py`.

## Rehearsal, local devnet, 2026-12-07

`ops/devnet/rung2-rehearse.sh WORK XONE GETH` runs the collector on the Gate D devnet
(`ops/devnet/gate-d.sh`; three geth-XDC validators and xone as masternode 0, because the producer fence needs
3 peers). Loopback only, throwaway keys, release build of 6 Dec 2026 (v0.2.13),
geth-XDC 1.17.10-xdc.21. Four samples around a `kill -9` and a clean restart of xone, chain from block 31:

| sample | head | eligible | sealed | missed | safety `highest_voted_round` | forensics proofs |
|---|---|---|---|---|---|---|
| pre-kill9 | 40 | 2 | 2 | 0 | 10 | 0 |
| post-kill9 | 47 | 4 | 2 | 2 | 10 | 0 |
| pre-restart | 47 | 4 | 2 | 2 | 10 | 0 |
| post-restart | 54 | 7 | 2 | 5 | 10 | 0 |

What it shows and what it does not:

- The collector produced the four rows with no error, and the timeouts of the other three masternodes were 0.
- After each restart xone missed its turns while its signer fence was closed (the quiet window, ADR-010), so
  the missed count grew by the restart gap. The watermark did not move, which is the expected result of a
  restart, but no double sign was possible to observe in 54 blocks.
- `xone_built_blocks_total` read 0 in every sample while the chain shows 2 blocks sealed by xone. The counter
  and the chain disagree, so the seal column of the real run must come from the chain table, not this counter.
  Tracked as an open issue.
- This is a rehearsal of the tool, not evidence for the support matrix.
