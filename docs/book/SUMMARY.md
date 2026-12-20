# Summary

[Specification index](spec/README.md)

# bootstrap

- [Snapshot import: what is checked, in what order](spec/bootstrap/import.md)
- [Minimal mode: start from the anchor, keep the window, call no archive](spec/bootstrap/minimal-mode.md)
- [Snap sync: the install path](spec/bootstrap/snap-install.md)
- [Snapshot format: the container and its rows](spec/bootstrap/snapshot-format.md)
- [Seeded XSEG history distribution](spec/bootstrap/seeding.md)

# chain

- [XDC fork choice, equal-height siblings and the stale-sibling head](spec/chain/fork-choice.md)
- [Block import: verify, execute on the parent's state, commit or store](spec/chain/insert.md)
- [Reorg by unwind, the committed-block floor, and `set-head`](spec/chain/reorg-and-set-head.md)
- [Restart: resume a consistent head or refuse with a typed error](spec/chain/resume.md)

# chainspec

- [Custom genesis and the net2040 profile](spec/chainspec/custom-genesis.md)
- [Istanbul and Petersburg fire at `TIPXDCXCancellationFee`](spec/chainspec/effective-istanbul-via-tipxdcx-cancellation-fee.md)
- [The fee market, EIP-2929 and EIP-3860 follow `Eip1559Block`, not London](spec/chainspec/eip1559-decoupled-from-london.md)
- [The fork table is generated from geth-XDC, never typed](spec/chainspec/fork-table.md)
- [Genesis header: always-encoded XDC fields and the base fee rule](spec/chainspec/genesis-header.md)
- [Rules that are not a plain `params` fork row](spec/chainspec/non-parameter-switches.md)
- [`99_999_999_999` means declared but not scheduled](spec/chainspec/unscheduled-sentinel.md)
- [XDPoS v2 parameters are selected by round](spec/chainspec/v2-config-by-round.md)

# consensus

- [Block body checks and the roots recomputed from body and receipts](spec/consensus/body-roots.md)
- [XDPoS V1 header verification](spec/consensus/header-verification-v1.md)
- [XDPoS V2 header verification](spec/consensus/header-verification-v2.md)
- [Penalties and the comeback of penalised masternodes](spec/consensus/penalties-and-comeback.md)
- [V1 checkpoint rewards, and the flat payout shared with V2 before the tiered rewards](spec/consensus/rewards-v1.md)
- [Reward 2.0: the three tiers, the fixed payout, and the proportional payout](spec/consensus/rewards-v2-tiered-proportional.md)
- [XDPoS V1 checkpoint masternode list](spec/consensus/v1-checkpoint-masternodes.md)
- [XDPoS V1 double validation](spec/consensus/v1-double-validation.md)
- [XDPoS V1 penalties](spec/consensus/v1-penalties.md)
- [XDPoS V1 signer snapshot](spec/consensus/v1-snapshot.md)
- [V2 vote path: proposals, the voting rule, vote pool and QC formation](spec/consensus/v2-bft-vote-path.md)
- [V2 certificates: QC, TC and the blank bootstrap TC](spec/consensus/v2-certificates.md)
- [V2 3-chain commit](spec/consensus/v2-commit.md)
- [V2 epoch switch, gap snapshot and the lists of a switch header](spec/consensus/v2-epoch-switch-and-gap-snapshot.md)
- [V2 forensics: two conflicting QCs](spec/consensus/v2-forensics.md)
- [PQ votes, QC and TC (DRAFT)](spec/consensus/pq-votes-qc-tc.md)
- [PQ role-key registry (DRAFT)](spec/consensus/pq-registry.md)
- [Post-quantum signing profile (DRAFT)](spec/pq/signing-profile.md)
- [Post-quantum shared vector file format (DRAFT)](spec/pq/vectors/README.md)
- [V2 masternodes of an epoch and the leader of a round](spec/consensus/v2-masternodes-and-leader.md)
- [V2 timeouts, the round timer, TC formation and SyncInfo](spec/consensus/v2-timeouts-and-syncinfo.md)

# evm

- [The base fee is a fixed tier chosen by the block's own number, absent before `Eip1559Block`](spec/evm/base-fee-tiers.md)
- [68 gas per non-zero calldata byte before Prague, 16 from Prague; the 5551 devnet keeps 68](spec/evm/calldata-price.md)
- [EIP-2929, 3529, 2565, 3860 and 3541 start together at `Eip1559Block`](spec/evm/eip1559-bundle.md)
- [The transaction fee goes to the coinbase, or after `TIPTRC21Fee` to the coinbase owner](spec/evm/fee-recipient.md)
- [Istanbul rules start at `TIPXDCXCancellationFee`, not at the Istanbul or Constantinople row](spec/evm/istanbul-rules-from-tipxdcx-cancellation-fee.md)
- [BASEFEE, PREVRANDAO and PUSH0 are live from `londonBlock` with Istanbul pricing](spec/evm/marker-opcodes.md)
- [Precompile sets per fork row, MODEXP without EIP-2565 before `Eip1559Block`](spec/evm/modexp-and-precompile-sets.md)
- [DELEGATECALL, STATICCALL and new-account gas before the access-list schedule](spec/evm/pre-berlin-call-gas.md)
- [PREVRANDAO is `keccak256(block number)`; before London opcode 0x44 is DIFFICULTY](spec/evm/prevrandao-keccak-of-block-number.md)
- [Gas refund cap is 1/2 of the gas used until `Eip1559Block`, then 1/5](spec/evm/refund-cap.md)
- [Sign, randomize and XDCx transactions bypass or skip parts of the EVM, and 0x89 is wiped at `TIPSigning`](spec/evm/special-transactions.md)
- [STATICCALL touches the callee only from the Istanbul rules](spec/evm/static-call-touch.md)
- [Balances above 2^256 - 1](spec/evm/wide-balance.md)

# execution

- [Block processing order](spec/execution/block-processing-order.md)
- [XDC Amsterdam reference port](spec/execution/xdc-amsterdam.md)
- [PQ transaction type 0x50 (DRAFT)](spec/execution/pq-tx.md)

# keys

- [Keystore-v3 intake under hostile input](spec/keys/keystore-intake.md)
- [Keystore v3 (Web3 Secret Storage) as read by geth-XDC](spec/keys/keystore-v3.md)
- [Node key file (`nodekey`) in geth-XDC](spec/keys/node-key.md)

# net

- [Gossip of Vote, Timeout and SyncInfo](spec/net/bft-gossip.md)
- [Discovery v4 with the XDC ping (packet type 5)](spec/net/discv4-xdc-ping.md)
- [eth/73: indexed cell requests (EIP-8408), off by default](spec/net/eip-8408.md)
- [eth/100 and eth/101: versions, framing and message set](spec/net/eth-versions.md)
- [Status of eth/100 and eth/101: five fields, no ForkID](spec/net/status62.md)

# ops

- [ethstats: the stats-board client and its frames](spec/ops/ethstats.md)
- [Logs: levels, budgets and rotation](spec/ops/logs.md)
- [Prometheus metrics and health endpoints](spec/ops/metrics.md)

# producer

- [Block construction](spec/producer/construction.md)
- [Gas limit and base fee of a built block](spec/producer/gas-limit.md)
- [Who builds the next block](spec/producer/schedule.md)
- [V1 Prepare and Seal](spec/producer/seal-v1.md)
- [V2 Prepare and Seal](spec/producer/seal-v2.md)
- [Slot timing](spec/producer/timing.md)

# rpc

- [`eth_getMultiProof`](spec/rpc/eth-get-multi-proof.md)
- [RPC scope (ADR-008 working assumption) and quotas](spec/rpc/scope-adr-008.md)
- [RPC transport exposure](spec/rpc/transport-exposure.md)
- [XDC `eth_*` extensions and the JSON shapes](spec/rpc/xdc-eth-extensions.md)
- [The `XDPoS` RPC namespace](spec/rpc/xdpos-namespace.md)

# snap

- [snap completeness: the state is not the whole pivot](spec/snap/completeness.md)
- [snap/1 messages, framing, limits and the Q15 bounds](spec/snap/messages.md)
- [History backfill after snap](spec/snap/backfill.md)
- [Snap sync in the node: the pivot rule](spec/snap/pivot.md)
- [xpre/1: preimages for an address-keyed state](spec/snap/preimages.md)
- [snap/1 range proofs: what a range must prove, and when it is refused](spec/snap/range-proofs.md)

# state

- [Account leaf: the XDC state account RLP, its slim form, and the secure-trie keys](spec/state/account-leaf.md)
- [Changesets, flat state and the state of a block: unwind, retention and side branches](spec/state/changesets.md)
- [The validator, block-signer and randomize contracts are read from storage slots](spec/state/system-contracts.md)

# sync

- [Live follow at the tip](spec/sync/follow.md)
- [Offline import and export of block files](spec/sync/import-export.md)
- [Staged sync: headers, bodies, senders, execution, finish](spec/sync/stages.md)

# txpool

- [Admission: what a transaction must satisfy to enter the pool, in geth's order](spec/txpool/admission.md)
- [Txpool: canonical-head transition](spec/txpool/canonical-head.md)
- [Ordering and eviction: queue, promotion, demotion, replacement, bounds](spec/txpool/ordering-and-eviction.md)
- [Propagation: broadcast, announce and fetch as pure functions, and the intake bounds](spec/txpool/propagation.md)
- [Special transactions: a sign transaction is admitted only from a candidate, penalised ones included, skips the price floor and goes straight to pending](spec/txpool/special-txs.md)

# spec (top level)

- [Bootstrap anchor](spec/bootstrap-anchor.md)
- [Retention](spec/retention.md)

# Decisions (ADR)

- [ADR-001: Language of the core](adr/ADR-001-language.md)
- [ADR-002: Integration option and dependency diversity (SDK, crates, adapter or fork, Go)](adr/ADR-002.md)
- [ADR-003: Oracle](adr/ADR-003-oracle.md)
- [ADR-004: Fork table](adr/ADR-004-fork-table.md)
- [ADR-005: Storage and cross-store publication](adr/ADR-005-storage-and-publication.md)
- [ADR-006: Snapshot distribution](adr/ADR-006-snapshot-distribution.md)
- [ADR-007: Operations limits (bounded queues, priority isolation, budgets, logs, disk)](adr/ADR-007-operations-limits.md)
- [ADR-008: RPC scope](adr/ADR-008-rpc-scope.md)
- [ADR-009: XDCx DEX and lending scope (empty-transaction routing only, as geth-XDC)](adr/ADR-009-xdcx-scope.md)
- [ADR-010: Signer safety (anti-equivocation state)](adr/ADR-010-signer-safety.md)
- [ADR-011: Account recreation after deletion in one block (wipe marker)](adr/ADR-011-account-recreation.md)
- [ADR-012: Extension API (notifications with a finished height, pluggable RPC modules)](adr/ADR-012-extension-api.md)
