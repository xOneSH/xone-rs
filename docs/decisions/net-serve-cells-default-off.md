# Decision record: `--net.serve-cells` stays off by default; announcements match

Date: 16 Dec 2026. Status: proposed (needs owner review; see "Open").

## Decision

1. `--net.serve-cells` stays **off** by default on every chain, Ethereum ones included. Turning it on is
   one flag (`--net.serve-cells`, or `--net.eth73`, which implies it).
2. With it off, an eth/72 `NewPooledTransactionHashes` announcement carries an **all-zero
   `cell_mask`**: it offers no column. Before this change it carried the held columns (or the
   custody set), so a peer could ask for cells that the node would never send.
3. With it on, nothing changes: the announcement names the held columns and `GetCells` is answered
   from them, within the response soft limit and `--p2p.maxupload`.

## Why off, and why the mask must follow

EIP-8070 (Last Call) says the `cell_mask` of an announcement carries a 1 "in the indices of columns
the announcer has available". A provider that sees full availability MUST fetch the cells from that
peer with `GetCells`; a sampler MUST request custody-aligned cells from peers that announced
overlapping availability. A node that announces columns and then never answers `GetCells` makes
those peers wait for a timeout and retry elsewhere. That is the fault this change removes.

Serving cells by default is a bandwidth and load change on public networks (Hoodi, Sepolia, mainnet)
that still needs measurement in a two-node run. Keeping it off is
the smaller step. The node still samples from peers, still answers `GetPooledTransactions` (with
blobs elided), and now says truthfully that it hands out no cells.

## Acceptance checks

| Acceptance item | State |
| --- | --- |
| 1. Decide and document the default | This record: off, with the reason above. The flag, config and schema text say what "off" means for announcements. |
| 2. eth/72 `PooledTransactions` carries `blobs = []` for type 3 | Covered by `an_eth72_pooled_answer_elides_the_blobs_of_a_type3_transaction` in [the chain service](../../crates/xone-node/src/services/chain.rs). |
| 3. Two-node run exchanging cells both ways with geth or reth | **Open.** Needs a devnet run on a fleet host with `--net.serve-cells` on our side. Not done in code. |

## Tests

`crates/xone-node/src/services/txgossip.rs`:
`the_cell_mask_offers_no_column_unless_cells_are_served` holds the all-zero mask without serving, the
held columns with serving, no mask below eth/72, and that the default config does not serve.

## Open

- Owner call: switch the default to on for Ethereum chains once item 3 has a measured result
  (bandwidth per hour and `GetCells` answer counts from the two-node run). Until then this record
  stands.
