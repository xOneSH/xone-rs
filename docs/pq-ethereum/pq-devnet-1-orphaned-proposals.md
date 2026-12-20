# Orphaned xOne proposals on pq-devnet-1

Read on 4 December 2026 from the public Dora explorer API of pq-devnet-1 (`/api/v1/slot/<n>` and
`/api/v1/slots`). Read-only. No node log was read: the producer hosts are out of scope for this
note, so the slot-start-to-gossip time of each block is not measured here.

## The three orphans

Dora reports `attestationscount` as the attestations a block carries in its body, not the votes
it received. The "0 attestations" of the three blocks therefore means each block packed none.

| slot | proposer | tx | gas used | parent | next slot's parent |
|---|---|---|---|---|---|
| 38,592 | 10280 | 0 | 0 | 0xab9772e4 (slot 38,591) | 0xab9772e4 (slot 38,593, Teku proposer) |
| 38,752 | 10346 | 0 | 0 | 0x2c58c2a5 (slot 38,751) | 0x2c58c2a5 (slot 38,753, Lodestar proposer) |
| 40,402 | 10170 | 117 | 12.5 M | 0xb2258263 (slot 40,401) | 0xb2258263 (slot 40,403, Lodestar proposer) |

In all three the next proposer built on the orphan's parent. The three xOne blocks were valid
siblings that the next proposer did not choose as its head. That happens when the block reaches
the next proposer late, or when the next proposer's fork choice re-orgs a late block. The
page cannot say which. Neighbouring canonical blocks carry 100 to 330 transactions each, so the
two empty xOne blocks were also built without any pool transaction.

## Rate of the blocks on the page

Last 1,000 slots (slots 50,005 to 51,004, 12:41 to 16:00 UTC): 827 canonical, 169 missing, 4 orphaned
across all clients. 32 blocks carry the `xOne.sh` graffiti, from 30 proposers: all 32 canonical,
none orphaned. Dora's own receive delay (`recv_delay`, time from slot start to the block reaching
Dora):

| group | n | p50 | p90 | max |
|---|---|---|---|---|
| xOne canonical | 32 | 727 ms | 1,363 ms | 2,466 ms |
| all other canonical | 795 | 401 ms | 808 ms | 1,783 ms |

xOne blocks arrive about 300 ms later at the median and 550 ms later at p90. 4 of 32 xOne
blocks (12.5 %) carry zero transactions.

## Cause

Not proven. Evidence for, in order of weight:

1. xOne blocks reach the network later than the rest (table above), so the one xOne block in a
   hundred that crosses the next proposer's cut-off loses the slot. The three orphans fit this.
2. `EngineBuilder::start` (crates/xone-node/src/services/rpc.rs) returns an empty first payload
   and fills it in a background thread. A `getPayload` that arrives before the first fill ends
   returns the empty block. That explains the empty orphans, and a block with a full build
   takes longer to build, which fits the later arrival of the 117-transaction one.
3. The orphans are 3 of 100 in the window, 0 of 32 in the last 3.3 hours, 4 orphaned slots across all clients in the last 1,000
   (none of them xOne): too few for a rate.

Not supported: slow execution (5 to 42 ms in the issue) and a node fault (every block is valid).

## Not done, and what is needed

- Missing and orphaned slots of the xOne validators over 24 hours: Dora serves 1,000 slots per
  request, has no proposer filter in the API, and rate limits per-slot reads (HTTP 429 after about
  300 reads), and the full xOne index list is not public. The operator can read it from the
  validator set of the five xOne consensus clients.
- Slot start to gossip for the three slots: needs the xOne node and consensus-client logs of
  that day, from the producer host.
- A `proposal_gossip_delay_seconds` histogram: not added here. Measure with the logs first, then
  decide whether the empty first payload or the build time is the stage to fix.
