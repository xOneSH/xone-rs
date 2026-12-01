# ADR-012: Extension API (notifications with a finished height, pluggable RPC modules)

* Status: **Accepted.** Implemented in `crates/xone-node/src/exex.rs`: notifications wired into import, the pruning hold, replay after restart and RPC namespaces (see Steps).
* Date: 2026-11-17
* Related: the extension API issue (this decision), the in-process live hooks issue (in-process `LiveHooks`), ADR-005 (storage and publication), ADR-008 (RPC scope). Prior art: reth v2.11.0 `crates/exex/exex` and `crates/node/builder`; nethermind 1.39.3 `INethermindPlugin`.

## Problem

`crates/xone-node/src/hooks.rs` `LiveHooks` is fire-and-forget. An extension that is down misses blocks and cannot catch up after a restart. Nothing stops the node from pruning blocks an extension has not processed yet. A reorg arrives as separate removed and added events, so an extension cannot undo and redo atomically. RPC namespaces are registered inside the crates, and a downstream crate has no way to add one. Teams that need an indexer, a rollup feed or MEV tooling have to fork the client.

## Decision

1. **Notifications by range, one per publication.** An extension receives `Notification::{Committed, Reverted, Reorged}` with block ranges and the tip hash (`exex::Notification`, built with `exex::fold` from what import already publishes). A reorg is a single notification. The block data (headers, bodies, receipts) is read from the store by range, so a notification stays small and can be logged.
2. **Finished height holds pruning.** Each extension has a registered id and reports the highest block it has finished. The node never prunes above the lowest finished height (`FinishedHeights::prune_limit`). A reorg below a finished height pulls it back (`revert_to`). An unknown id is refused, so a typo can't hold pruning forever.
3. **Catch-up after restart.** Finished heights are persisted (`encode`/`decode`, one `id height` line per extension, in the datadir). On start, an extension resumes at `finished + 1` (`resume_from`), and the node replays committed ranges from the store up to the head before live notifications continue. A notification WAL keeps a reorg that happened while the extension was down, so it is replayed as a reorg and not as silently changed blocks.
4. **Back-pressure is bounded.** Import never waits on an extension, as with `LiveHooks`. A slow extension falls behind, and its finished height holds pruning up to a configured limit (`--exex.max-lag`, default 64 epochs). Past the limit the node logs and drops it, and does not stop the chain.
5. **RPC modules.** `NodeBuilder::extend_rpc_modules(|ctx, modules| ...)` lets an embedding crate add a namespace with the same transport, auth and rate-limit plumbing as the built-in ones. Names that clash with ADR-008 namespaces are refused at start.
6. **Stability.** The embedding API is a separate semver surface (`xone-node::exex` and the builder hooks). Consensus and storage internals stay private, and an example crate built in CI pins the surface.

## Steps

All done in `xone-node::exex`:

1. `Notification`, `fold`, `FinishedHeights`.
2. `Manager` is wired into `Core::publish` next to `hooks::notify`. An extension attaches with `Core::exex_register(id)` and gets a `Handle` with a bounded queue (`QUEUE` = 64 notifications). The import path does nothing when no extension is attached or recorded. Import publishes a reorg's removed blocks and its new blocks separately, so an extension sees `Reverted` and then `Committed`, in order. `Reorged` is the single form a catch-up uses.
3. Pruning honours the hold: `minimal::prune_history` takes `Manager::prune_limit()` and keeps every block above it (`hold_keep`). The max lag is `DEFAULT_MAX_LAG` (64 epochs of 32 blocks). An extension past it is dropped and its height forgotten. A detached one holds pruning only while within the lag. A full queue never blocks import: the extension is marked behind and gets one catch-up range when it drains. If a revert happened while it was behind, that range is a `Reorged` that undoes from the reverted block up to what it was sent.
4. Replay after restart: `<datadir>/exex-finished` keeps `id height tip-hash` per extension, written through a temp file and a rename. On attach, an extension gets `Committed { from: finished + 1, .. }`. If its finished block is no longer canonical, it gets `Reorged` from the committed (final) block + 1 instead, since blocks at or below that cannot change. That replaces the notification WAL, and a damaged ledger stops the attach instead of being read as empty.
5. `NodeBuilder::extend_rpc_modules(namespace, register)`: the namespace is served on each listener whose API list names it (`--http.api eth,myext`), with the same policy and quotas, and never on the Engine API listener unless it is named there. A built-in namespace (or `rpc`/`dev`), a repeat, or a method outside `<namespace>_` stops the build.

Not done: a `--exex.max-lag` flag (the default applies), and an example crate in CI. The Core-level test `an_extension_follows_imports_and_forkchoice_switches` pins the surface instead.

## Consequences

XDC consensus and storage formats don't change, and the hot import path does no extra work beyond building one notification per publication. Pruning can be held back by a lagging extension, bounded by `--exex.max-lag`.
