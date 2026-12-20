# Live follow at the tip

## Rule

The follower at the tip (see Rust for where it lives). One round:

1. **Pushes.** `NewBlock` blocks go to a queue of 16 (ADR-007 Q4, drop oldest: a dropped block is a gap and is fetched by request); `NewBlockHashes` entries go to a queue of 64. An announced hash that the chain does not hold is fetched (`GetBlockHeaders` by hash, one; then `GetBlockBodies`).
2. **Import.** Queued blocks are inserted in number order with `Chain::insert`; the outcome is counted (`imported`), a block the chain refuses is counted (`rejected`) and never retried from the same answer.
3. **Gap fill.** A block whose parent is unknown and whose number is above head+1: the missing blocks `head+1..number-1` are requested by number (`GetBlockHeaders`, at most 128 per request: ADR-007 Q9 and geth `MaxBlockFetch`, below the 192 that legacy peers accept; then `GetBlockBodies` for the headers returned) and inserted, then the block. If they do not connect to our head the block is on another branch and its ancestors are walked by hash (at most 32) to a block we hold; fork choice then decides (`spec/chain/fork-choice.md`).
4. **Tip poll.** For each peer in rank order whose head hash we do not hold: show it (`GetBlockHeaders` by hash, checked to hash to the claimed head). A peer that cannot show its head is skipped and the next one is asked. The first head above ours starts a gap fill from `head+1`, preferring that peer.
5. **Peer order.** Peers are tried in descending TD. TD only orders (geth `rankedPeers`). A peer that serves nothing, a wrong chain (numbers out of order, a repeated header, a first header that does not follow our head), or a block the chain refuses, is skipped for that block and the next peer is asked (geth tries candidates in descending TD and skips peers already proved empty, `fullSyncOnce`). If no peer serves the block, `Report::stalled_at` names it: a typed result, not a wait.
6. **Caught up is hash equality.** Some peer's head hash equals our head hash, and our head is within one epoch of the highest block heard of (geth `peersConfirmAtTip`, which also guards against a lagging peer that sits at our height). TD is never read for this. A peer with the highest TD in the world and our head hash is not ahead; a peer with TD 0 and a head we do not hold is followed.
7. **At the tip** is caught up, or a fresh head: the head is at most `at_tip_freshness_secs` old, for three steps in a row (geth `tipCatchAtPeerTicks >= 3`). The window is 30 s, or on a V2 chain `TimeoutPeriod * max(TimeoutSyncThreshold, 1) + MinePeriod` when larger (mainnet: 60 * 3 + 2 = 182 s), taken from the chain spec's highest-round V2 config.
8. **Answers are untrusted.** The follower checks linkage and that headers hash as claimed; `Chain::insert` checks the body against the header and everything else. Request ids (eth/101) and the matching of a reply to its request belong to the peer layer; the follower never rewinds bulk progress because a gap fill always starts at `head+1` of the moment.

## Source

- `eth/sync_xdc.go:556` `newXDCSyncer`; `:112` (`xdcForceSyncCycle` 500 ms); `:563-589` `atTipFreshnessWindow`; `:737` (`tipAtPeerTolerance` 3), `:756-776` head freshness and the three-tick confirmation; `:1759-1769` `peersConfirmAtTip` (hash equality plus within one epoch of the best known tip); `:1781-1840` `maybeTransitionToAtTip`; `:2574-2586` retry in descending TD, skipping peers already proved empty; `:4297` `fetchHeaderByHash`; `:5298-5330` `fetchHeaderBatch` (cap 192, response must start at the requested number); `:6314-6376` `bestPeer`, `rankedPeers` (descending `LatestBlock`, which on XDPoS2 is the handshake TD).
- Recreate guide 11 (`docs/port/recreate-guide/README.md`): TD is not a block number.
- ADR-007 Q3, Q4 (`docs/adr/ADR-007-operations-limits.md` section 2).
- Pinned xOneGo reference named by the issue supplement: `pkg/eth/xdpos2_sync.go:57-118,306-324,380-441`, `xdpos2_bodyfetch.go:3-24`, `xdpos2_blockprop.go:126-151` (read as lessons, not ported).

## Networks

All.

## Rust

The node's follower: `struct Follower` in `crates/xone-node/src/services/chain.rs`, an event loop over the `xone-net` peer set that imports through `Core`, with `Progress` (`confirmed`, `proven`, `highest`) for `eth_syncing` and the producer's gate. The rules above were first written for a pure driver, `xone_sync::follow`, that the node never ran; it was deleted with its tests and the `conformance/sync` live test.

## Vectors

`crates/xone-node/tests/follow.rs` (the node over real RLPx sessions to a fake or vector peer): `twenty_vector_blocks_through_net_and_chain_services`, `an_echo_only_peer_does_not_confirm_caught_up` (rule 6), `new_block_is_imported_while_a_poll_is_in_flight` (rules 1, 2), `a_peer_that_is_not_yet_there_is_asked_again_soon` (rule 5), `a_vote_for_a_sibling_of_the_head_fetches_it_by_hash_once`, `a_side_block_imported_before_its_branch_is_adopted_keeps_its_execution_record`, `a_failed_adopt_restores_the_old_head` and `a_branch_with_a_bad_first_header_unwinds_nothing` (rule 3, other branches). Unit tests in `services/chain.rs`: `an_eth100_announcement_above_the_head_clears_the_caught_up_proof` (rule 6: no per-version filter, F-2026-20644), `a_fork_answer_of_our_own_chain_is_only_lag` (a highest-rank peer that cannot show a head above ours does not stall the follower: rules 4, 5), `a_longer_branch_is_found_above_our_committed_block`, `header_answers_never_mix_branches`, `announced_claims_never_raise_the_proven_number` and `peer_scripts_never_steer_the_producer_gate` (TD and announcements never prove progress: rule 6), `the_future_queue_is_bounded_and_hands_each_block_out_once`.

Live: `crates/xone-node/tests/follow-live/run.sh` runs the `xone` binary as the only peer of a loopback geth-XDC (`conformance/PIN`) that mines a private chain (`crates/xone-net/tests/local-geth/run.sh`, `MODE=prepare`). It passes when, on every 1 s poll from 3 s after geth's first block, xone is at most 2 blocks behind with geth's hash at its head, the two heads meet, and `eth_syncing` is false at the end (geth at `BLOCKS`-2, or its mining burst still for 15 s). Run of 6 Dec 2026 (xone main of that day, geth-XDC `6fc8e8c2`, `BLOCKS=20`): PASS. geth's burst stopped at block 17; over 41 checks xone was at lag 0 on 40 and lag 1 on one, with geth's hash at its head on every poll, and ended at 17 with the same hash and `eth_syncing` false. An earlier run passed at 18 with lag 0 on all 28 checks.

## Not covered

- Rules 1 (the queue sizes), 3 (the 128 and 32 bounds) and 7 (the three-tick at-tip rule) are not yet checked line by line against `services/chain.rs`. The live run (above) is script-only: it needs the pinned geth-XDC binary.
- The 24 h public follow on net2040 and Apothem (head lag p99 at most 2): owner-approved, read-only hosts.
- A peer's head is the head of its Status (`Event::Connected::head`), then what it announces: eth/100 and eth/101 carry no live head, as geth notes (`eth/sync_xdc.go:4219-4232`).
- BFT message budgets under delayed import (supplement 3) belong to the V2 BFT step machine; the follower only keeps pushed blocks distinct and pull-recoverable.
