# Validator participation accounting under hybrid consensus

Status: analysis and pinned tests. No rule changes. Mainnet (50), Apothem (51) and QNet (5051) keep their behaviour.

## What

From `pqConsensusBlock`, hybrid signatures (ECDSA plus ML-DSA-65) protect every seal, vote, timeout and QC. The 0x89 sign transactions stay plain ECDSA transactions from the coinbase. The V2 reward and penalty engines still read them. This page says where those engines read them, what a holder of a forged coinbase ECDSA key gains, and which fix covers which path.

## Where V2 reads sign transactions

| Path | Code | Who is counted | Has a seat (votes in QCs)? |
|---|---|---|---|
| Masternode reward, flat rule | `reward::RewardWindow::flat_counts` | masternodes of the window | yes |
| Tiered reward, masternode tier | `reward::RewardWindow::tier_counts` | masternodes | yes |
| Tiered reward, protector and observer tiers | `reward::RewardWindow::tier_counts` | standby nodes | no |
| Penalty, parole after `TIPUpgradePenalty` | `penalty::v2::penalties` (`comeback::Tally`) | nodes penalised at the previous switch | no |
| Penalty, comeback before `TIPUpgradePenalty` | `penalty::v2::penalties` (`comeback::Release`) | penalised candidates | no |

The miner count of the penalty rule (blocks sealed in the epoch) does not read sign transactions. Seals are hybrid, so that count is already protected.

## What the attacker gains

1. **Keep dead nodes in.** Sign transactions in the name of a penalised node that does not run release it at the next switch. It comes back, seals nothing, and is penalised again at the switch after that. Each return takes a seat from the quorum margin for one epoch. Sign transactions in the name of a masternode that does not vote also earn it a masternode reward.
2. **Push honest nodes out.** When the coinbase gas is drained or its nonces are jammed, the sign transactions of an honest node fail. A penalised honest node then stays penalised. A masternode in the set loses its reward but stays in the set, because the miner count decides its penalty.

`crates/xone-consensus/tests/pq_participation.rs` pins each item on a chain with and without the PQ rows. The tests have no vote or QC input, so they show what sign transactions and seals decide, not what votes decide. The tests named `exposure_*` show today's results. They flip to the fixed expectation when a fix lands. `RewardWindow::tier_counts` takes no chain spec today, so its test runs once; a fix gated on the PQ rows must first give it a spec input.

## Why QC signers alone cannot replace sign transactions

A penalised node is out of the set. It has no seat, it casts no vote, and no QC lists it. A count from QC signers alone would never release a penalised node, so a single penalty would be permanent. Standby nodes have no seat either, so the protector and observer tiers have nothing to count. The tests named `seat_*` pin both facts.

## Options

| | (a) Count from QC signers | (b) Hybrid sign transactions (type 0x50 only) | (c) Fee-less hybrid system transaction |
|---|---|---|---|
| Masternode rewards | covered | covered | covered |
| Parole of a penalised node | **not covered** (no seat) | covered | covered |
| Standby tiers | **not covered** (no seat) | covered | covered |
| Gas drain and nonce jam | not applicable (no transaction) | still possible while the coinbase account accepts ECDSA-only transactions | removed (no fee, own nonce rule) |
| Producer change | none | the sign transaction emitter signs type 0x50 | new system transaction and emitter |
| Stored data | QC signers per block (new, persisted, reorg-safe) | the transaction type of each sign transaction (new, persisted) | the system transaction (new) |
| Omitted-vote fairness | needs a threshold set from data: a proposer cartel that omits one node for a whole epoch gives it a count of 0 | not affected | not affected |
| Cross-client cost | reward and penalty vectors per epoch | one validity rule plus vectors | new transaction type plus vectors |

## Recommendation

Split the work by path:

- Use (a) for the masternode reward and the masternode tier. Every counted node has a seat, and the data is already hybrid.
- Use (b) or (c) for the parole count and the standby tiers. These nodes have no seat, so they need a protected record of liveness outside the QC.
- Start every new count at an epoch switch at or after `pqConsensusBlock`, under its own chain-spec row, which no built-in network sets.

## Decisions needed

1. (b) or (c) for the parole count and the standby tiers.
2. The QC-signer threshold for (a), from a measured per-node participation distribution on a devnet run.
3. Whether the masternode reward moves to (a) or stays on the same record as the parole count, which keeps one counting rule.

## Next steps

1. Record the chosen rule in this page.
2. Add the chain-spec row, the stored data, and the rule in the reward and penalty engines.
3. Flip the `exposure_*` tests and add the boundary tests: the switch before the row counts as today, and the switch at the row uses the new rule.
4. Write shared reward and penalty vectors for the switch at the row and the switch after it, and run them in a second client.
5. Run a devnet with the row set, and record the participation distribution.
