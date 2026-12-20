# Txpool: canonical-head transition

geth-XDC at `6fc8e8c2088b7f18264f5663036669d04fa7becf`: `core/txpool/legacypool/legacypool.go`
`reset` `:1736-1816` (discarded minus included, `depth > 64` skip at `:1747`) and `:1868-1872`
(`addTxsLocked` of the reinject set). Rust: `crates/xone-node/src/services/{core,pool}.rs`,
`crates/xone-builder/src/txpool/pending.rs` (`Pool::reset`, `MAX_REORG_DEPTH`).

## Rule

1. **Head event.** `Core::head` (a watch of `(number, hash)`) changes on every import and unwind.
   A branch switch (`Core::adopt`) also leaves a `BranchDelta`: the consensus encodings of the
   transactions of the blocks it took off, the hashes of those on the blocks it put on, the depth
   `|old head - new head|`, and the new head hash. `note_branch` stores it, then announces the
   head again, so the pool sees the delta on the event that follows the switch.
2. **One head.** `PoolShared::reset` reads the number, hash and gas limit of the tip in one read of
   the history. Revalidation (`Pool::reset`: promote, demote, fee tier, truncation) and the
   reinjection both run on the state of that hash. They never mix two heads.
3. **Reinjection.** The discarded minus included transactions go through normal admission
   (`add_raw`) on the new head state: nonce, balance, fork, fee, special-tx authority and pool
   bounds are checked again. A transaction already canonical on the new branch is not offered,
   and one invalid there is refused.
4. **Exactly once.** `take_branch` hands the delta out once. A repeated, late or duplicate head
   event finds none and only revalidates. A transaction offered twice is `already known`.
5. **Coalescing.** Switches before the pool runs merge into one delta (`BranchDelta::merge`). A
   transaction put on by one switch and taken off by a later one is discarded again. One taken
   off and then put on is included. The depths add up. The final transition is never dropped.
6. **Bounds.** Past `MAX_REORG_DEPTH` (64, geth's) the lists are dropped and only the depth is
   kept: the pool follows the head and reinjects nothing. Memory is the transactions of at most
   64 blocks. No ancestor walk is done: the switch already has the blocks in memory.
7. **Blocking.** The pool runs in its own task on the head watch. Fork choice and import do not
   wait for it. A slow pool only coalesces more.

## Tests

- `crates/xone-node/tests/txpool_reorg.rs`:
  `a_branch_switch_reinjects_discarded_minus_included_once` (real Apothem blocks 16 and 17, through
  `Core` and `PoolShared`: only discarded minus included comes back, once; a duplicate delivery
  takes nothing back) and `merged_switches_follow_the_last_branch_and_stay_bounded` (flip-flop
  merge, fork storm past 64).
- `crates/xone-node/tests/txpool_reorg.rs`: `a_lost_transaction_with_a_used_nonce_is_not_reinjected`
  (eligibility on the new head); balance and fee refusals are the admission rules of
  `crates/xone-builder/tests/rules.rs`.

## Not covered

- Comparison with pinned geth on a controlled local fork (pending -> included on A -> A replaced
  by B -> reinclusion). It needs two producers on a private devnet with a forced fork. This is
  the open row of the canonical-head reconciliation.
- `adopt` builds the delta from blocks it already holds. A real branch from a peer is not
  forged in a test: the seals of the Apothem vectors cannot be re-signed. The test feeds a
  delta of the same shape through `note_branch`.
