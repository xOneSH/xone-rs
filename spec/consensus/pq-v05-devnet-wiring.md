# v0.5 devnet execution wiring

Status: staged helper module, not yet called by block execution. Built only with the `pq-devnet`
feature (`crates/xone-consensus/src/v2/pq_v05_wiring.rs`).

Nothing here activates on any live network without a fork-block decision by the owner. Every stage
row is `Never` on every built-in network, so `ChainSpec::pq_migration_stage` returns
`Inactive` and every helper below returns no writes and no calls.

## Genesis allocation of `0x…009b`

`registry_genesis_alloc(config)` returns the `alloc` entry of the standalone Option A1
`PQRegistry`:

* address `0x000000000000000000000000000000000000009b`;
* the pinned `PQRegistry` runtime bytecode;
* storage slot 0, packed as `epochLen` (bits 0..63), `gapLen` (bits 64..127),
  `freezeBlock` (bits 128..191), `deadline1Block` (bits 192..255).

`epochLen` and `gapLen` must be non-zero and `gapLen < epochLen`. The `0x88` validator
contract is not touched.

## Gap-block epoch commitment

`gap_block_commit(stage, number, config, entries, sload)` returns the slot-7
(`pqKeysRoot[epoch]`) and slot-8 (`latestCommittedEpoch`) writes when
`stage >= Stage1Registration` and `number` is a gap block
(`number % epochLen == epochLen - gapLen`, `number > 0`). The committed epoch is
`number / epochLen + 1`. Slot 8 stays monotonic; a stale epoch is an error.

Integration point (not wired yet): the end of gap-block execution in the block processor
(`xone-executor`), applied to the `0x…009b` account in the block state diff. The caller
supplies the active key set read from the registry at that block.

## Post-transaction Exit Path 2 dispatch

`post_tx_exit_dispatch(stage, tx_success, logs)` returns the `0x88` system calls
(`resign(address)` or `withdraw(uint256,uint256)`, caller `legacyOwner`) for the
`ExitPath2Requested` logs emitted by `0x…009b` in one successful transaction, only when
`stage == Stage3EcdsaFreeze`. Logs of other emitters are ignored. At most 64 exit logs per
transaction are dispatched; more is an error.

Integration point (not wired yet): after each transaction receipt in the block processor, in
receipt order, before the next transaction.

## Side-channel note

All inputs are public on-chain or configuration data. No secret key material is handled, so no
constant-time requirement applies to this module. Off-chain signers must use constant-time
ML-DSA / SLH-DSA implementations.
