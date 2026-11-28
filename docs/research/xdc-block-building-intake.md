# Research: outside block content on an XDC masternode (#2610)

Status: **research, opt-in, no protocol change.** Today an xOneRS masternode builds every block
from its own pool only:

- `eth_sendBundle`, `eth_cancelBundle` and `mev_sendBundle` answer "this node does not relay
  bundles" (`crates/xone-rpc/src/bundle_compat.rs`);
- `select` in `crates/xone-builder/src/producer/build.rs` orders special transactions first,
  then the priority senders, then the rest by price;
- `eth_callBundle` and `mev_simBundle` only simulate (`docs/rpc/mev.md`).

This note compares three ways to take outside content. Sources are read for behaviour only, and
LGPL code is not copied:

- bsc `4bd1c730`: [`internal/ethapi/api_mev.go`](https://github.com/bnb-chain/bsc/blob/4bd1c73016e3/internal/ethapi/api_mev.go),
  [`miner/bid_simulator.go`](https://github.com/bnb-chain/bsc/blob/4bd1c73016e3/miner/bid_simulator.go),
  [`miner/worker.go`](https://github.com/bnb-chain/bsc/blob/4bd1c73016e3/miner/worker.go) 78-94;
- Kaia `d4d0ee67`: [`kaiax/auction/README.md`](https://github.com/kaiachain/kaia/blob/d4d0ee673e48/kaiax/auction/README.md)
  (KIP-249);
- flashbots rbuilder `6037fa72` (Apache-2.0), for the bundle simulation stages.

## Constraints on XDC

- **Time.** XDPoS V2 targets a 2 s block, and the leader rotates every round. A masternode knows
  it is the leader only once the previous block's QC arrives, so it has well under 2 s to
  build, seal and broadcast. Outside content has to arrive before that point or be ready-made.
- **Fees** (`crates/xone-evm/src/fees.rs`): after `TIPTRC21Fee`, the whole `gasUsed * gasPrice`
  goes to the owner of the author's masternode (validator contract 0x88), not to the coinbase.
  None is burned, and special transactions credit nothing. A builder therefore cannot be paid
  through the coinbase. A payment to the builder or the validator must be an explicit transfer
  inside the content.
- **Special transactions.** 0x89 sign and 0x90 randomize transactions must stay in the block, in
  front, where `select` puts them. Outside content may only follow them.

## The three options

| | (a) Atomic bundles | (b) Builder bids (bsc) | (c) Backrun auction (Kaia KIP-249) |
|---|---|---|---|
| What arrives | `eth_sendBundle`: an ordered list of signed txs, a target block, an optional revert list | `mev_sendBid` (txs plus a bid value) or `mev_sendBidBlock` (a sealed body) from a registered builder | A winning bid, signed by the searcher and by an off-node auctioneer, that names a target tx hash |
| Who may submit | Anyone, or an allowlist (`--builder.bundle-senders`) | Builders registered with the validator (bsc `mev_hasBuilder`, `mev_params`) | Only the configured auctioneer key |
| Merge point | In `select`, after the special txs, as one unit priced by its effective gas price | The worker compares its own block with the best simulated bid and keeps the more valuable one (`worker.go` 78-94) | When the target tx is selected, the bid tx goes directly after it |
| Time budget | Bundles are simulated on arrival against the head and only re-checked at build time: fits 2 s | Bids are simulated in the background (`bid_simulator.go`); the worker waits a fixed delay for bids, which takes part of the 2 s | A bid lookup per selected tx: tiny |
| Fees | Ordinary gas fees go to the masternode owner (fees.rs); a tip is a transfer inside the bundle | The builder fee and validator commission are paid by transfers in the bid; fees.rs is unchanged | The bid amount is a transfer from the searcher by the bid tx (KIP-249 entry-point contract) |
| Special txs | Untouched: bundles follow them | A `mev_sendBidBlock` body must be checked to contain them (the sign tx of this node in particular); otherwise refuse | Untouched |
| Failure / timeout | A bundle that reverts outside its revert list is dropped as a whole; the deadline is the target block | A late or failing bid is ignored and local work is sealed (bsc revokes builders whose bid blocks fail) | A missing target or a failing bid tx: the target runs alone |
| Metrics | received, simulated, included, dropped (by reason), simulation time | bids received, won, gas, revokes (bsc `worker/bid*` gauges) | bids received, used, failed |
| Off switch | Off by default (`--builder.bundles`) | Off by default, and needs registered builders | Off by default, and needs an auctioneer key |
| Censorship / centralisation | Low: content only gets added, the pool still fills the rest | High: a winning builder decides the whole block; with few builders they become gatekeepers of the 108 masternodes | Medium: a single auctioneer decides who backruns; it can exclude searchers but cannot drop pool txs |
| Work in xOneRS | bundle pool, simulation (`eth_callBundle` already simulates), a merge step in `select` | bid API, builder registry, background simulator, whole-block comparison, revocation | bid pool, two signature checks, an entry-point contract on XDC (a deployment, not a fork) |

## Recommendation

Do **(a) atomic bundles** first, opt-in and off by default. It changes no rule other nodes see,
it fits the 2 s round because simulation happens on arrival, it reuses the existing bundle
simulator, and it cannot drop pool content or the special transactions.

Do not do (b) now. Whole-block bids hand block content to outside builders, the bid wait eats
into the round, and there are not enough independent builders on XDC to keep that from
centralising.

Keep (c) as a later option for a network that wants backrun revenue. It needs an auctioneer
operator and an entry-point contract, both governance decisions and not client work.

## Acceptance tests for a follow-up implementation issue (bundles)

1. With `--builder.bundles` off, `eth_sendBundle` still answers "this node does not relay
   bundles".
2. With it on, a valid bundle for block N+1 is included in order, directly after the special
   transactions, when it pays more per gas than the pool transactions it displaces.
3. A bundle whose transaction reverts, and which is not in `revertingTxHashes`, is not included,
   and none of its transactions appear.
4. A bundle that targets a block already sealed is dropped and counted as expired.
5. The block always contains this node's 0x89 sign transaction whatever the bundles contain. A
   bundle that carries a 0x89 or 0x90 transaction is refused at intake.
6. Fees: the masternode owner receives `gasUsed * gasPrice` of the bundle's transactions exactly
   as for pool transactions (fees.rs), and a tip transfer in the bundle reaches its recipient.
7. Build time with 100 pending bundles stays under the producer's deadline on a `--dev` chain.
   The metrics `xone_bundles_{received,included,dropped}_total` move as expected.
8. With a sender allowlist, a bundle from an unlisted sender is refused.
