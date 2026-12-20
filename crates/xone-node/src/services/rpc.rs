//! The `rpc` service: binds the five `xone-rpc` traits to the live chain, state, pool, peers and
//! consensus, and serves HTTP, WebSocket and IPC per the config. Only the namespaces of `--http.api`
//! and `--ws.api` are registered, as geth does.
//!
//! `eth_call` and `eth_estimateGas` run one message on the state of the selected block
//! (`xone_executor::call`, geth `doCall` and `gasestimator.Estimate`); nothing reaches the store. State
//! reads and calls use the state window, and on an archive (`--gcmode archive`) the history tables
//! below it. The native tracers re-execute the block on its parent's state
//! (`xone_executor::trace_block`). `XDPoS_getMissedRoundsInEpochByBlockNum` walks the epoch back to its switch. `newHeads` and `logs`
//! are published by `Core` on each canonical block; `newPendingTransactions` by the pool, for
//! each transaction it makes executable (geth `NewTxsEvent`), as a hash or, when asked, an object,
//! under `--rpc.pending-block full` only.

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, VecDeque},
    fs::File,
    net::SocketAddr,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use tokio::{net::TcpListener, runtime::Handle, task::JoinHandle};
use xone_consensus::{
    v1::{
        checkpoint::{addresses, masternodes_of},
        snapshot::Snapshot,
    },
    v2::gap_snapshot,
};
use xone_executor::live::{LiveHooks, LiveTxOutcome};
use xone_primitives::Header;
use xone_rpc::{
    api::{
        AccessListOut, AccountPage, Backend, BannedPeer, BlobsBundle, BlockView, CallOutput,
        CallRequest, ChainApi, ChainStatus, ChainView, ConsensusApi, DebugAccount, EngineAttrs,
        EngineBuilt, EngineNewPayload, EngineStatus, EpochInfo, LivenessSight, MissedRound,
        MissedRounds, NetApi, NodeInfo, PeerInfo, RestartWindowInfo, SignerSwapInfo, StateApi,
        StoragePage, TraceOut, Tracer, ValidatorKeyInfo,
    },
    policy::{registry, Policy},
    server::{Limits, Rpc},
    tls::TlsAcceptor,
    transport::{
        bind_ipc, serve_http_and_ws_tls, serve_http_tls, serve_ipc_on, serve_ws_tls, SharedCtl,
    },
    types::RpcError,
};
use xone_state::OverlayRead;
use xone_state::StateRead;
use xone_sync::{
    bootstrap::retention::{Class, Missing},
    chain::insert::Outcome,
    export,
    import::FileSource,
    store::Store,
};

use super::{
    chain::Progress,
    core::{Core, Dyn},
    hist::HistEnv,
    net::NetHandle,
    pool::PoolShared,
    to_wire,
};
use crate::{
    config::{Config, Http, Limits as NodeLimits, Ws},
    enode::Enode,
    lifecycle::{Service, ServiceError},
};

/// Side blocks this far below the head are dropped when the consensus client sends no finalized block.
const SIDE_KEEP: u64 = 512;

/// `--rpc.send-policy`: SIGHUP reads the rule file again (same hook as `--permissions.nodes`).
/// A bad file logs the error and refuses the guarded senders until a good reload (fail closed).
fn spawn_send_policy_hook(path: std::path::PathBuf, sp: Arc<xone_rpc::send_policy::SendPolicy>) {
    let watch = sp.clone();
    let watch_path = path.clone();
    let _ = std::thread::Builder::new()
        .name("send-policy-sighup".into())
        .spawn(move || {
            use signal_hook::consts::SIGHUP;
            let Ok(mut signals) = signal_hook::iterator::Signals::new([SIGHUP]) else {
                return;
            };
            for _ in signals.forever() {
                log_send_policy_reload(&path, &sp, "on SIGHUP");
            }
        });
    // The rule file is also read again when its contents change (an atomic replace), about once
    // a second. `file_stamp` is the whole file, so a rewrite that keeps the same length is seen.
    let _ = std::thread::Builder::new()
        .name("send-policy-watch".into())
        .spawn(move || {
            let mut prev = xone_rpc::send_policy::SendPolicy::file_stamp(&watch_path);
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let now = xone_rpc::send_policy::SendPolicy::file_stamp(&watch_path);
                if now == prev {
                    continue;
                }
                prev = now;
                log_send_policy_reload(&watch_path, &watch, "after the file changed");
            }
        });
}

fn log_send_policy_reload(
    path: &std::path::Path,
    sp: &xone_rpc::send_policy::SendPolicy,
    how: &str,
) {
    match sp.reload(path) {
        Ok(n) => tracing::info!(
            target: "rpc",
            "reloaded --rpc.send-policy {how}: {n} guarded senders"
        ),
        Err(e) => tracing::error!(
            target: "rpc",
            "--rpc.send-policy reload failed ({how}), guarded senders are refused until a valid file is loaded: {e}"
        ),
    }
}

/// the `(safe, finalized)` numbers saved by the last run, if their blocks are canonical now.
/// Safe is finalized when only that one was saved (geth).
fn saved_choice(core: &Core) -> (Option<u64>, Option<u64>) {
    let (safe, fin) = core.chain.with_store(|s| s.engine_tags());
    let h = core.hist.read();
    let num = |x: Option<B256>| {
        let (x, n) = (x?, h.number_of(x?)?);
        (h.hash_at(n) == Some(x)).then_some(n)
    };
    let fin = num(fin);
    (num(safe).or(fin), fin)
}

struct RpcChain {
    core: Arc<Core>,
    progress: Arc<Progress>,
    peers: xone_net::peers::Peers,
    pool: Arc<PoolShared>,
    /// Operator mining control: `debug_setHead` is refused while this node is producing.
    mining: std::sync::Arc<super::producer::MiningCtl>,
    /// Engine-API `safe` and `finalized` numbers after a valid `forkchoiceUpdated`.
    engine_choice: Mutex<(Option<u64>, Option<u64>)>,
    /// payloads refused by `newPayload`, and their descendants, with the latest valid
    /// ancestor (geth `invalidTipsets`).
    engine_invalid: Mutex<InvalidTips>,
    /// Payloads built after `forkchoiceUpdated` with attributes, keyed by payload id
    /// (the CL-grade payload builder).
    builder: EngineBuilder,
    last_state_size: Mutex<Option<(B256, xone_sync::store::StateSize)>>,
}

impl ChainApi for RpcChain {
    fn touched_accounts(&self, hash: B256) -> Option<Vec<Address>> {
        let rec = self
            .core
            .chain
            .with_store(|s| xone_sync::store::Store::record(s, hash))?;
        Some(rec.diff.accounts.into_keys().collect())
    }
    fn block_diff(&self, hash: B256) -> Option<xone_state::StateDiff> {
        let rec = self
            .core
            .chain
            .with_store(|s| xone_sync::store::Store::record(s, hash))?;
        Some(rec.diff)
    }
    fn block_gas_dims(&self, hash: B256) -> Option<(u64, u64)> {
        self.core.hist.recent_gas_dims(hash)
    }
    fn spec(&self) -> &xone_chainspec::ChainSpec {
        &self.core.spec
    }
    fn head(&self) -> (u64, B256) {
        // A store commit precedes its history entry; keep `latest` readable through `header` too.
        let h = self.core.hist.read();
        let n = h.tip_number();
        // a tip whose commit is in flight is not served yet
        if n > 0 && self.core.hist.unpublished(n) {
            if let Some(below) = h.hash_at(n - 1) {
                return (n - 1, below);
            }
        }
        (n, h.tip().hash)
    }
    fn chain_status(&self) -> ChainStatus {
        let (latest, _) = self.core.head();
        let Some(h) = self.core.held() else {
            return ChainStatus {
                first_retained: 0,
                latest,
                pivot: 0,
                gaps: Vec::new(),
            };
        };
        let first = h.headers_from;
        let mut gaps = Vec::new();
        if first > 0 {
            gaps.push((0, first - 1));
        }
        ChainStatus {
            first_retained: first,
            latest,
            pivot: h.pivot,
            gaps,
        }
    }
    fn hash_by_number(&self, number: u64) -> Option<B256> {
        if self.core.hist.unpublished(number) {
            return None;
        }
        self.core.hist.read().hash_at(number)
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        let header = self.header(hash)?;
        // the body only: a block read does not load its receipts
        let mut body = self.core.body(header.number, hash)?;
        // a datadir initialised earlier stored a Shanghai genesis without its empty
        // withdrawals list; geth counts it in `size`
        if body.withdrawals.is_none() && header.withdrawals_hash.is_some() {
            body.withdrawals = Some(Vec::new());
        }
        let td = self.core.td(header.number, hash);
        let raw = alloy_rlp::encode(xone_net::eth::Block {
            header: header.clone(),
            transactions: body.transactions.iter().map(to_wire).collect(),
            uncles: body.uncles.clone(),
            withdrawals: body
                .withdrawals
                .as_ref()
                .map(|w| w.iter().cloned().map(xone_net::eth::Raw).collect()),
        });
        Some(BlockView {
            hash,
            header,
            txs: body.transactions,
            uncles: body.uncles,
            raw: Bytes::from(raw),
            td,
            withdrawals: body.withdrawals,
        })
    }
    fn pending_block(&self) -> Result<Option<BlockView>, RpcError> {
        super::pending::pending_block(&self.core, &self.pool)
    }
    fn header(&self, hash: B256) -> Option<xone_primitives::Header> {
        let header = self.core.hist.read().header_by_hash(hash)?.into_owned();
        (!self.core.hist.unpublished(header.number)).then_some(header)
    }
    fn engine_header(&self, hash: B256) -> Option<xone_primitives::Header> {
        self.core.engine_header(hash)
    }
    fn receipts(&self, hash: B256) -> Option<Vec<Bytes>> {
        let n = self.core.hist.read().number_of(hash)?;
        if self.core.hist.unpublished(n) {
            return None;
        }
        Some(self.core.records(n, hash)?.1)
    }
    fn selective_receipts(&self, hash: B256) -> Option<Vec<xone_sync::store::SelectiveReceipt>> {
        let n = self.core.hist.read().number_of(hash)?;
        self.core.chain.with_store(|s| s.selective_receipts(n))
    }
    fn tx_location(&self, tx: B256) -> Option<(B256, u64)> {
        let h = self.core.hist.read();
        let (n, i) = h.tx(tx)?;
        if self.core.hist.unpublished(n) {
            return None;
        }
        Some((h.hash_at(n)?, u64::from(i)))
    }
    fn stored_flat_traces(
        &self,
        block: B256,
        index: Option<usize>,
    ) -> Option<Vec<serde_json::Value>> {
        self.core.trace_store.as_ref()?.traces_of(block, index)
    }
    fn ots_index_blocks(
        &self,
        who: Address,
        start: u64,
        before: bool,
        max: usize,
        head: u64,
    ) -> Option<Vec<u64>> {
        self.core
            .ots_index
            .as_ref()?
            .blocks(who, start, before, max, head)
    }
    fn trace_index_blocks(
        &self,
        who: &[Address],
        from: u64,
        to: u64,
        head: u64,
    ) -> Option<std::collections::BTreeSet<u64>> {
        self.core
            .ots_index
            .as_ref()?
            .trace_blocks(who, from, to, head)
    }
    fn ots_index_frame_txs(&self, who: Address, block: u64) -> Result<Vec<usize>, RpcError> {
        match self.core.ots_index.as_ref() {
            Some(i) => i.frame_txs(who, block).map_err(RpcError::internal),
            None => Ok(Vec::new()),
        }
    }
    fn history(&self, class: Class, block: u64) -> Result<(), Missing> {
        if class == Class::State {
            return self.core.state_held(block);
        }
        // A node that followed from genesis holds every block until pruning raises the
        // manifest floors. A pruned or minimal node answers below its floor with the typed
        // error, never an empty list.
        self.core
            .held()
            .map_or(Ok(()), |h| h.is_within(class, block))
    }
    fn history_logs(&self, block: u64) -> Result<(), Missing> {
        self.history_logs_filtered(block, block, &[])
    }
    fn history_logs_filtered(&self, from: u64, to: u64, addrs: &[Address]) -> Result<(), Missing> {
        let Some(h) = self.core.held() else {
            return Ok(());
        };
        let mut keep = self.core.chain.with_store(|s| s.receipt_keep());
        keep.full_from = h.receipts_from;
        keep.allow_logs(from, to, addrs, h.pivot)?;
        if from < h.logs_from && from >= h.receipts_from {
            return Err(Missing::UnsupportedHistory {
                class: Class::Receipt,
                block: from,
                floor: h.logs_from,
                pivot: h.pivot,
            });
        }
        Ok(())
    }
    fn syncing(&self) -> Option<(u64, u64, u64)> {
        let (head, _) = self.head();
        let p = &self.progress;
        // an Engine API backfill knows its target before any peer announces it
        let highest = p
            .highest
            .load(Ordering::Relaxed)
            .max(self.core.engine_target());
        let unconfirmed = !self.peers.peer_ids().is_empty() && !p.confirmed.load(Ordering::Relaxed);
        // No peers means a local import is not syncing. A connected peer must prove
        // that it has nothing above our head before we report completion.
        (head < highest || unconfirmed)
            .then(|| (p.start.load(Ordering::Relaxed), head, highest.max(head)))
    }
    fn mining_as(&self) -> Option<Address> {
        self.mining.coinbase()
    }
    fn finalized(&self) -> Option<u64> {
        self.engine_choice
            .lock()
            .ok()
            .and_then(|g| g.1)
            .or_else(|| self.core.chain.committed().map(|l| l.number))
    }
    fn safe(&self) -> Option<u64> {
        self.engine_choice.lock().ok().and_then(|g| g.0)
    }
    fn set_engine_forkchoice(&self, safe: Option<u64>, finalized: Option<u64>) {
        let Ok(mut g) = self.engine_choice.lock() else {
            return;
        };
        let old = *g;
        if let Some(n) = safe {
            g.0 = Some(n);
        }
        // EIP-3675 and paris.md step 7: finalized is the block the update names, an ancestor of the
        // head on the canonical chain; a lower number than before is applied (geth SetFinalized)
        if let Some(n) = finalized {
            g.1 = Some(n);
            self.pool.finalize(n);
        }
        // the tags go to the store when they change, under the engine lock
        if *g != old {
            let hash = |n: Option<u64>| n.and_then(|n| self.core.hist.read().hash_at(n));
            let (s, f) = (hash(g.0), hash(g.1));
            if let Err(e) = self
                .core
                .chain
                .with_store_mut(|st| st.put_engine_tags(s, f))
            {
                tracing::warn!("engine: safe/finalized tags not saved: {e}");
            }
        }
        // side blocks that cannot become canonical: at or below finalized, else outside
        // the retained window
        let below = g.1.unwrap_or_else(|| {
            self.core
                .hist
                .read()
                .tip()
                .header
                .number
                .saturating_sub(SIDE_KEEP)
        });
        self.core.hist.prune_sides(below);
        if let Err(e) = self.core.chain.prune_side(below) {
            tracing::warn!("engine: side blocks not pruned: {e}");
        }
    }
    fn engine_has_block(&self, hash: B256) -> bool {
        self.core.engine_has_block(hash)
    }
    fn engine_canonical(&self, hash: B256) -> bool {
        // one guard: a second read under the first queues behind a waiting writer (deadlock)
        let h = self.core.hist.read();
        h.number_of(hash)
            .is_some_and(|n| h.hash_at(n) == Some(hash))
    }
    fn engine_payload_body(&self, hash: B256) -> Option<(Vec<Bytes>, Option<Vec<Bytes>>)> {
        self.core
            .engine_body(hash)
            .map(|b| (b.transactions, b.withdrawals))
    }
    fn engine_request_backfill(&self, hash: B256) {
        self.core.engine_request_backfill(hash);
    }
    fn engine_new_payload(&self, p: EngineNewPayload) -> Result<EngineStatus, RpcError> {
        self.core
            .import_tallies
            .seen(p.claimed_hash, crate::observe::metrics::unix_ms());
        let r = self.new_payload_status(p);
        self.core
            .engine_tallies
            .new_payload(engine_status_index(&r), super::core::now());
        r
    }
    fn engine_forkchoice(
        &self,
        head: B256,
        safe: B256,
        finalized: B256,
        attrs: Option<EngineAttrs>,
    ) -> Result<(EngineStatus, Option<[u8; 8]>), RpcError> {
        let r = self.forkchoice_status(head, safe, finalized, attrs);
        let st = match &r {
            Ok((s, _)) => Ok(s.clone()),
            Err(e) => Err(e.clone()),
        };
        self.core
            .engine_tallies
            .forkchoice(engine_status_index(&st), super::core::now());
        r
    }
    fn engine_set_custody(&self, mask: [u8; 16]) {
        super::custody::set(mask);
    }
    fn engine_get_payload(&self, id: [u8; 8]) -> Result<EngineBuilt, RpcError> {
        self.builder.get(id)
    }
    fn generation(&self) -> u64 {
        self.core.chain.with_store(|s| s.generation())
    }
    fn log_index_hint(
        &self,
        from: u64,
        to: u64,
        addrs: &[Address],
        topics: &[Vec<alloy_primitives::B256>],
    ) -> Option<(Vec<u64>, (u64, u64))> {
        self.core
            .chain
            .with_store(|s| s.log_index_hint(from, to, addrs, topics))
    }
    fn chain_view(&self, range: Option<(u64, u64)>) -> ChainView {
        // The engine tags are copied before the store read lock is taken.
        // `set_engine_forkchoice` holds `engine_choice` while it takes the store write
        // lock, so taking `engine_choice` inside `with_store` inverts the lock order and
        // can stall the node.
        let (engine_safe, engine_fin) = self
            .engine_choice
            .lock()
            .ok()
            .map(|g| (g.0, g.1))
            .unwrap_or((None, None));
        // Store generation and the in-memory canonical index are read together so a
        // published commit, prune, or unwind cannot be mixed into the same response.
        self.core.chain.with_store(|s| {
            let generation = s.generation();
            let finalized = engine_fin.or_else(|| s.committed().map(|l| l.number));
            let h = self.core.hist.read();
            let tip = h.tip();
            let mut head = (tip.header.number, tip.hash);
            // as `head()`: a tip whose commit is in flight is not served yet
            if head.0 > 0 && self.core.hist.unpublished(head.0) {
                if let Some(below) = h.hash_at(head.0 - 1) {
                    head = (head.0 - 1, below);
                }
            }
            let hashes = match range {
                Some((f, t)) => {
                    let t = t.min(head.0);
                    if f > t {
                        Vec::new()
                    } else {
                        (f..=t)
                            .filter_map(|n| h.hash_at(n).map(|hash| (n, hash)))
                            .collect()
                    }
                }
                None => Vec::new(),
            };
            ChainView {
                head,
                finalized,
                safe: engine_safe,
                generation,
                hashes,
            }
        })
    }
    fn bad_blocks(&self) -> Vec<(B256, u64, String)> {
        self.core.chain.bad_blocks()
    }
    fn set_head(&self, number: u64) -> Result<(), RpcError> {
        if self.mining.signing() {
            return Err(RpcError::server(
                "debug_setHead is refused while this node produces blocks",
            ));
        }
        self.core
            .unwind_to(number)
            .map(|_| ())
            .map_err(|e| RpcError::server(e.to_string()))
    }
    fn trie_flush_interval(&self) -> u64 {
        self.core.trie_flush_interval()
    }
    fn set_trie_flush_interval(&self, n: u64) -> Result<u64, RpcError> {
        self.core
            .set_trie_flush_interval(n)
            .map_err(RpcError::invalid_params)
    }
    fn chaindb_property(&self, _key: &str) -> Result<String, RpcError> {
        let Some(tables) = self.core.chain.with_store(|s| s.table_stats()) else {
            return Err(RpcError::server("no MDBX stats on this store"));
        };
        let mut s = String::from(
            "mdbx
",
        );
        for (name, entries, bytes) in tables {
            s.push_str(&format!(
                "{name}: {entries} entries, {bytes} bytes
"
            ));
        }
        Ok(s)
    }

    fn ancients(&self) -> Result<u64, RpcError> {
        Ok(self.core.chain.with_store(|s| s.ancients()))
    }
    fn ancient(&self, kind: &str, number: u64) -> Result<Option<Bytes>, RpcError> {
        let s = parse_ancient_kind(kind)?;
        self.core.chain.with_store(|store| {
            let frozen = store.is_frozen(s, number);
            let frame = store
                .segment_frame(s, number)
                .map_err(|e| RpcError::server(e.to_string()))?;
            match (frozen, frame) {
                (_, None) => Ok(None),
                (false, Some(_)) => Err(RpcError::server(
                    "unsealed generation: the record is not in a frozen segment",
                )),
                (true, Some(b)) => Ok(Some(Bytes::from(b))),
            }
        })
    }

    fn db_get(&self, table: &str, key: &[u8]) -> Result<Option<Bytes>, RpcError> {
        let t = xone_db::mdbx::T::from_name(table)
            .ok_or_else(|| RpcError::invalid_params(format!("unknown table {table}")))?;
        self.core
            .chain
            .with_store(|s| s.raw_get(t, key))
            .map_err(|e| RpcError::server(e.to_string()))
            .map(|v| v.map(Bytes::from))
    }

    fn account_page(
        &self,
        block: B256,
        start: B256,
        max: usize,
        no_code: bool,
        no_storage: bool,
        incompletes: bool,
        cancel: &AtomicBool,
    ) -> Result<AccountPage, RpcError> {
        let header = self
            .header(block)
            .ok_or_else(|| RpcError::server("unknown block"))?;
        self.history(Class::State, header.number)?;
        let max = max.clamp(1, 256);
        let stop = || cancel.load(Ordering::Relaxed);
        let mut page = self
            .core
            .chain
            .with_store(|s| -> Result<AccountPage, RpcError> {
                let mut out = Vec::new();
                let mut next = None;
                let mut failed: Option<RpcError> = None;
                // the walk starts at `start` and ends with the page: no copy of the state
                s.walk_accounts_from(block, start, &mut |ha, acc| {
                    if stop() {
                        failed = Some(RpcError::server("request cancelled"));
                        return false;
                    }
                    let address = s
                        .preimage(ha)
                        .and_then(|b| (b.len() == 20).then(|| Address::from_slice(b.as_ref())));
                    if address.is_none() && !incompletes {
                        return true;
                    }
                    if out.len() == max {
                        next = Some(ha);
                        return false;
                    }
                    let mut storage = Vec::new();
                    if !no_storage {
                        let walked = s.walk_slots_from(block, ha, B256::ZERO, &mut |hs, v| {
                            if stop() {
                                failed = Some(RpcError::server("request cancelled"));
                                return false;
                            }
                            let key = s.preimage(hs).and_then(|b| {
                                (b.len() == 32).then(|| B256::from_slice(b.as_ref()))
                            });
                            storage.push((hs, key, v));
                            true
                        });
                        if let Err(e) = walked {
                            failed = Some(RpcError::server(e.to_string()));
                        }
                        if failed.is_some() {
                            return false;
                        }
                    }
                    out.push(DebugAccount {
                        hashed: ha,
                        address,
                        account: acc,
                        code: None,
                        storage,
                    });
                    true
                })
                .map_err(|e| RpcError::server(e.to_string()))?;
                if let Some(e) = failed {
                    return Err(e);
                }
                Ok(AccountPage {
                    root: header.state_root,
                    accounts: out,
                    next,
                })
            })?;
        if !no_code {
            for a in &mut page.accounts {
                if stop() {
                    return Err(RpcError::server("request cancelled"));
                }
                if a.account.code_hash != alloy_primitives::KECCAK256_EMPTY {
                    a.code = self.core.code(a.account.code_hash);
                }
            }
        }
        Ok(page)
    }
    fn state_size(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<xone_sync::store::StateSize, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let header = self
            .header(block)
            .ok_or_else(|| RpcError::server("unknown block"))?;
        self.history(Class::State, header.number)?;
        if let Some((cached_block, size)) = *self
            .last_state_size
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            if cached_block == block {
                return Ok(size);
            }
        }
        // one page per store read lock, so a block commit waits for a page, not the whole walk
        let z = xone_sync::store::state_size_paged(
            &|start, f| {
                self.core.chain.with_store(|s| {
                    s.walk_state_page(block, start, xone_sync::store::STATE_SIZE_PAGE, f)
                })
            },
            &|| cancel.load(Ordering::Relaxed),
            &|h| self.core.code(h).map(|c| c.len()),
        )
        .map_err(|e| RpcError::server(e.to_string()))?
        .ok_or_else(|| RpcError::server("request cancelled"))?;
        *self
            .last_state_size
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((block, z));
        Ok(z)
    }
    fn storage_page(
        &self,
        block: B256,
        tx_index: u64,
        address: Address,
        start: B256,
        max: usize,
        cancel: &AtomicBool,
    ) -> Result<StoragePage, RpcError> {
        let header = self
            .header(block)
            .ok_or_else(|| RpcError::server("unknown block"))?;
        self.history(Class::State, header.number)?;
        let max = max.clamp(1, 256);
        let ha = keccak256(address);
        let hist = self
            .core
            .chain
            .with_store(|s| s.tx_state(header.number).ok().flatten());
        let idx = usize::try_from(tx_index).unwrap_or(usize::MAX);
        // the diffs of the transactions up to `tx_index`, when the block keeps them; the slots
        // of the account are then those before the block with these diffs on top
        let mid = hist.as_ref().filter(|d| idx < d.len()).map(|d| &d[..=idx]);
        self.core.chain.with_store(|s| {
            // before the block when its transaction diffs are laid over it, else after it
            let base = if mid.is_some() {
                header.parent_hash
            } else {
                block
            };
            // one more than a page, to know where the next page starts
            let mut slots = page_slots(mid, ha, start, max + 1, &mut |f| {
                let mut failed: Option<RpcError> = None;
                s.walk_slots_from(base, ha, start, &mut |k, v| {
                    if cancel.load(Ordering::Relaxed) {
                        failed = Some(RpcError::server("request cancelled"));
                        return false;
                    }
                    f(k, v)
                })
                .map_err(|e| RpcError::server(e.to_string()))?;
                failed.map_or(Ok(()), Err)
            })?;
            let next = (slots.len() > max).then(|| slots[max].0);
            slots.truncate(max);
            let storage = slots
                .into_iter()
                .map(|(hs, v)| {
                    let key = s
                        .preimage(hs)
                        .and_then(|b| (b.len() == 32).then(|| B256::from_slice(b.as_ref())));
                    (hs, key, v)
                })
                .collect();
            Ok(StoragePage { storage, next })
        })
    }
    fn modified_accounts(
        &self,
        from: u64,
        to: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<Address>, RpcError> {
        if from > to {
            return Err(RpcError::invalid_params("start block is above end block"));
        }
        let (head, _) = self.head();
        if to > head {
            return Err(RpcError::server(format!(
                "end {to} is above the head {head}"
            )));
        }
        let mut out = std::collections::BTreeSet::new();
        for n in from..=to {
            if cancel.load(Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            self.history(Class::State, n)?;
            let Some(h) = self.hash_by_number(n) else {
                return Err(RpcError::server(format!(
                    "missing canonical hash for block {n}"
                )));
            };
            let Some(diff) = self.block_diff(h) else {
                return Err(RpcError::server(format!(
                    "no execution record for block {n}"
                )));
            };
            out.extend(diff.accounts.keys().copied());
            out.extend(diff.storage.keys().map(|(a, _)| *a));
        }
        Ok(out.into_iter().collect())
    }
}

pub struct RpcState {
    core: Arc<Core>,
    pool: Option<Arc<PoolShared>>,
    /// `--rpc.gascap`: the ceiling of `eth_estimateGas` (0: none).
    gas_cap: u64,
    /// `--witness.precompute`: the execution witnesses of the last blocks, made when each
    /// became the head. `None` when off.
    witnesses: Option<Arc<WitnessCache>>,
    /// `--witness.keep`: how many witnesses the datadir keeps; 0 when it keeps none.
    witness_keep: u64,
}

/// execution witnesses by block number, of the canonical block at that number when made,
/// at most `cap` (ethrex `--precompute-witnesses`). A reorg drops the entries whose hash is no
/// longer canonical; the head moving on drops the oldest.
pub struct WitnessCache {
    cap: u64,
    map: Mutex<std::collections::BTreeMap<u64, (B256, xone_rpc::exec_witness::ExecutionWitness)>>,
    pub hits: std::sync::atomic::AtomicU64,
    pub made: std::sync::atomic::AtomicU64,
}

impl WitnessCache {
    pub fn new(cap: u64) -> Self {
        Self {
            cap: cap.max(1),
            map: Mutex::new(Default::default()),
            hits: Default::default(),
            made: Default::default(),
        }
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::BTreeMap<u64, (B256, xone_rpc::exec_witness::ExecutionWitness)>,
    > {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn get(&self, number: u64, hash: B256) -> Option<xone_rpc::exec_witness::ExecutionWitness> {
        let w = self
            .lock()
            .get(&number)
            .filter(|(h, _)| *h == hash)
            .map(|(_, w)| w.clone());
        if w.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        w
    }

    /// The witness of (`number`, `hash`) without counting a hit.
    fn peek(&self, number: u64, hash: B256) -> Option<xone_rpc::exec_witness::ExecutionWitness> {
        self.lock()
            .get(&number)
            .filter(|(h, _)| *h == hash)
            .map(|(_, w)| w.clone())
    }

    pub fn has(&self, number: u64, hash: B256) -> bool {
        self.lock().get(&number).is_some_and(|(h, _)| *h == hash)
    }

    /// Keep `w` for block (`number`, `hash`), the head; drop entries above it (a reorg to a lower
    /// head) and at or below `number - cap`.
    pub fn put(&self, number: u64, hash: B256, w: xone_rpc::exec_witness::ExecutionWitness) {
        let mut m = self.lock();
        m.retain(|n, _| *n < number && *n + self.cap > number);
        m.insert(number, (hash, w));
        self.made.fetch_add(1, Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RpcState {
    /// The view `eth_getProof` proves from at `block` below the state window: the archived state
    /// ([`Core::history_view`]). `None` in the window, which proves from the state trie instead
    /// ([`window_proofs`]).
    fn proof_view(
        &self,
        block: B256,
        header: &Header,
        cancel: &AtomicBool,
    ) -> Result<Option<Arc<xone_sync::mdbx::rowsnap::RowSnap>>, RpcError> {
        let below = self
            .core
            .held()
            .is_some_and(|h| h.is_within(Class::State, header.number).is_err());
        if !below {
            return Ok(None);
        }
        self.core
            .history_view(header.number, block, header.state_root, cancel)
            .map(Some)
            .map_err(RpcError::server)
    }
}

impl RpcState {
    /// Runs `f` on the post-state of `block` with its header and the node's history as `Env`.
    ///
    /// `f` runs on an owned view ([`Core::owned_state`]: memory state, or one pinned MDBX read
    /// transaction on disk state) taken under the store read lock and released before `f`, and the
    /// `Env` ([`HistEnv`]) takes `History.inner` for each lookup only: no lock is held across the
    /// EVM, so a long call does not delay a block import. Under `--dev.fork` `f` runs under the
    /// store read lock (`Reader::with_state`), still with no `History.inner` guard held across it.
    ///
    /// A state root on the owned view (a trace that re-executes, `eth_simulateV1`) resolves the
    /// block in the store again at hashing time: if imports pushed it out of the retained window
    /// meanwhile, the root returns `Missing` and the request fails ("historical replay failed")
    /// where the old store lock kept it. Only a request that starts at the window floor and
    /// outlives `retention` imports sees this; its reads are never wrong.
    ///
    /// Lock order: the store `RwLock`, then `History.inner`. Every state read that also needs the
    /// history takes them in this order: `with_block` (the store lock, then `HistEnv` lookups),
    /// `pending::with_pending`, `pending::execute_on`, `reexec::with_hash`,
    /// `producer::Worker::execute_body`, and `Core::head_ckpt` (which drops the history guard before the
    /// store and takes it again after). The offline `bloat` and `build_bench` tools hold the
    /// history first; they run with no commit thread, so there is no queued writer to deadlock. A
    /// history guard held before the store read is an inversion that deadlocks: std's `RwLock` is
    /// writer-preferring, the commit thread waits on `store.write()` while the import thread waits
    /// on `hist.write()` (`stage_history`), and each reader then waits behind the other writer.
    /// The writers take the two locks one at a time (`commit_block` on the commit thread,
    /// `stage_history`/`publish_history`/`unwind_to_with` after it), never nested. `f` takes no lock
    /// of its own: it reads only `view` and `hist`, and `HistInner::code` reads MDBX without the
    /// store lock. `state_view_build` and the view slot mutex are never taken inside `f`.
    fn with_block<R>(
        &self,
        block: B256,
        f: impl FnOnce(&Dyn<'_>, &Header, &HistEnv<'_>) -> R,
    ) -> Result<R, RpcError> {
        let header = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .map(|h| h.into_owned())
            .ok_or_else(|| RpcError::server("header not found"))?;
        let env = HistEnv::new(&self.core.hist);
        if let Some(view) = self.core.owned_state(block) {
            let out = f(&Dyn(&view), &header, &env);
            if view.read_failed() {
                return Err(Missing::StorageFailure(format!("state of block {block}")).into());
            }
            return Ok(out);
        }
        let mut f = Some(f);
        let mut out = None;
        self.state(block, &mut |view| {
            if let Some(f) = f.take() {
                out = Some(f(&Dyn(view), &header, &env));
            }
        })?;
        out.ok_or_else(|| RpcError::internal("state not read"))
    }
}

/// the [`crate::observe::metrics::ENGINE_STATUSES`] index of an Engine API outcome.
fn engine_status_index(r: &Result<EngineStatus, RpcError>) -> usize {
    match r {
        Ok(EngineStatus::Valid { .. }) => 0,
        Ok(EngineStatus::Invalid { .. }) => 1,
        Ok(EngineStatus::Syncing) => 2,
        Ok(EngineStatus::Accepted) => 3,
        Err(_) => 4,
    }
}

impl RpcChain {
    /// after the Engine API moves the canonical head, the eth `Status` this node sends
    /// to a new peer names that head (geth reads `CurrentBlock` per handshake). The chain
    /// service does this after its own imports; the Engine API path did not.
    fn announce_head(&self) {
        let (hash, td, number, time) = {
            let g = self.core.hist.read();
            let tip = g.tip();
            (tip.hash, g.td, tip.header.number, tip.header.timestamp)
        };
        self.peers.set_head(hash, td);
        self.peers.set_head_view(number, time);
    }

    fn new_payload_status(&self, p: EngineNewPayload) -> Result<EngineStatus, RpcError> {
        if p.header.hash() != p.claimed_hash {
            return Ok(EngineStatus::Invalid {
                latest_valid: None,
                error: "blockhash mismatch".into(),
            });
        }
        if let Some(want) = &p.versioned_hashes {
            let profile =
                xone_evm::spec::frame_profile(&self.core.spec, p.header.number, p.header.timestamp);
            let got = xone_executor::tx::payload_blob_hashes_in(
                &p.transactions,
                self.core.spec.chain_id,
                profile,
            );
            if &got != want {
                return Ok(EngineStatus::Invalid {
                    latest_valid: None,
                    error: "invalid versioned hashes".into(),
                });
            }
        }
        let parent = p.header.parent_hash;
        // one payload at a time (geth `newPayloadLock`): a retry of a block that still
        // runs waits for it, then sees its record or its refusal.
        let _serial = self.core.engine_new_payload_lock();
        // a payload refused before, or a child of one, is INVALID again without a run
        // (geth `checkInvalidAncestor`), and never VALID or SYNCING.
        if let Some(st) = self.invalid_tips().status_of(p.claimed_hash, parent) {
            return Ok(st);
        }
        // VALID only for a block that ran. A header without an execution record (ACCEPTED
        // before) goes on to the insert below, which executes it or answers ACCEPTED again.
        if self.core.engine_is_executed(p.claimed_hash) {
            return Ok(EngineStatus::Valid {
                latest_valid: p.claimed_hash,
            });
        }
        if !self.core.engine_has_block(parent) {
            self.core.engine_stash_unlinked(
                p.header,
                xone_consensus::verify::Body {
                    transactions: p.transactions,
                    uncles: vec![],
                    withdrawals: p.withdrawals,
                },
            );
            self.core.engine_request_backfill(parent);
            return Ok(EngineStatus::Syncing);
        }
        let header = p.header;
        // the list the payload carries names every account and slot the block touches; the
        // executor warms them before the first transaction. A list that is not the header's is dropped.
        if let Some(raw) = &p.block_access_list {
            xone_executor::offer_hint(&header, raw);
        }
        let body = xone_consensus::verify::Body {
            transactions: p.transactions,
            uncles: vec![],
            withdrawals: p.withdrawals,
        };
        match self
            .core
            .engine_store_new_payload(header, body, super::core::now())
        {
            Ok(xone_sync::chain::insert::Outcome::Stateless) => Ok(EngineStatus::Accepted),
            Ok(_) => Ok(EngineStatus::Valid {
                latest_valid: p.claimed_hash,
            }),
            Err(e) => {
                let st = engine_insert_status(&self.core, parent, &e)?;
                if let EngineStatus::Invalid { latest_valid, .. } = &st {
                    self.invalid_tips()
                        .note(p.claimed_hash, *latest_valid, e.to_string());
                }
                Ok(st)
            }
        }
    }

    fn invalid_tips(&self) -> std::sync::MutexGuard<'_, InvalidTips> {
        let mut g = self
            .engine_invalid
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (hash, parent, reason) in self.core.take_engine_refused() {
            g.note(hash, Some(parent), reason);
        }
        g
    }
    fn forkchoice_status(
        &self,
        head: B256,
        safe: B256,
        finalized: B256,
        attrs: Option<EngineAttrs>,
    ) -> Result<(EngineStatus, Option<[u8; 8]>), RpcError> {
        // one engine call at a time with newPayload (geth `forkchoiceLock`/`newPayloadLock`)
        let _serial = self.core.engine_new_payload_lock();
        if head.is_zero() {
            return Ok((
                EngineStatus::Invalid {
                    latest_valid: None,
                    error: "head block hash is zero".into(),
                },
                None,
            ));
        }
        if let Some(st) = self.invalid_tips().status_of(head, B256::ZERO) {
            return Ok((st, None));
        }
        if !self.core.engine_has_block(head) {
            // a branch pruned at finalization (or past the window) is not downloaded again:
            // SYNCING would leave the consensus client waiting for ever
            if self.core.hist.side_was_pruned(head) {
                return Err(RpcError::new(-38006, "Too deep reorg"));
            }
            self.core.engine_request_backfill(head);
            return Ok((EngineStatus::Syncing, None));
        }
        // a canonical head below the finalized block is a no-op, no unwind, no build
        // (paris.md rule 2, geth "Skipping beacon update to finalized ancestor")
        let finalized_n = self.engine_choice.lock().ok().and_then(|g| g.1);
        if let Some(f) = finalized_n {
            if self.engine_canonical(head)
                && self.core.hist.read().number_of(head).is_some_and(|n| n < f)
            {
                return Ok((EngineStatus::Valid { latest_valid: head }, None));
            }
        }
        if !safe.is_zero() && !engine_is_ancestor(&self.core, safe, head) {
            return Err(RpcError::new(-38002, "Invalid forkchoice state"));
        }
        if !finalized.is_zero() && !engine_is_ancestor(&self.core, finalized, head) {
            return Err(RpcError::new(-38002, "Invalid forkchoice state"));
        }
        if let Err(e) = self.core.engine_set_canonical(head, super::core::now()) {
            use super::core::CoreError as C;
            return match &e {
                // a valid head we cannot adopt is never INVALID
                C::TooDeep(_) => Err(RpcError::new(-38006, "Too deep reorg")),
                C::Missing(_) | C::Held => Ok((EngineStatus::Syncing, None)),
                C::Insert { number, error } if super::core::is_block_verdict(error) => {
                    // latestValidHash: the parent of the block that failed
                    let mut cur = head;
                    let mut latest = None;
                    while let Some(h) = self.core.engine_header(cur) {
                        if h.number <= *number {
                            latest = (h.number == *number).then_some(h.parent_hash);
                            break;
                        }
                        cur = h.parent_hash;
                    }
                    Ok((
                        EngineStatus::Invalid {
                            latest_valid: latest,
                            error: e.to_string(),
                        },
                        None,
                    ))
                }
                _ => Err(RpcError::new(-32000, e.to_string())),
            };
        }
        self.announce_head();
        let number_of = |h: B256| {
            if h.is_zero() {
                Some(None)
            } else if self.engine_canonical(h) {
                self.core.hist.read().number_of(h).map(Some)
            } else {
                None
            }
        };
        let Some(safe_n) = number_of(safe) else {
            return Ok((
                EngineStatus::Invalid {
                    latest_valid: Some(head),
                    error: "safe block is not an ancestor of the head".into(),
                },
                None,
            ));
        };
        let Some(final_n) = number_of(finalized) else {
            return Ok((
                EngineStatus::Invalid {
                    latest_valid: Some(head),
                    error: "finalized block is not an ancestor of the head".into(),
                },
                None,
            ));
        };
        // Durable-head contract: `safe` and `finalized` are reported only once on disk. A
        // deferred group commit at or below either is synced first (a consensus client's safe and
        // finalized blocks are far below the head, so this sync is rare outside replay benches).
        if let Err(e) = self.core.chain.ensure_durable_through(safe_n.max(final_n)) {
            return Err(RpcError::new(
                -32000,
                format!("forkchoice: safe/finalized block is not durable: {e}"),
            ));
        }
        self.set_engine_forkchoice(safe_n, final_n);
        let Some(attrs) = attrs else {
            return Ok((EngineStatus::Valid { latest_valid: head }, None));
        };
        let id = self.builder.start(head, attrs)?;
        Ok((EngineStatus::Valid { latest_valid: head }, Some(id)))
    }
}

impl RpcState {
    /// The state API over `core`, with no `eth_estimateGas` ceiling.
    pub fn new(core: Arc<Core>) -> Self {
        Self {
            core,
            pool: None,
            gas_cap: 0,
            witnesses: None,
            witness_keep: 0,
        }
    }

    /// [`Self::new`] keeping the witnesses of the last `cap` heads made with
    /// [`Self::precompute_witness`].
    #[must_use]
    pub fn with_witness_cache(mut self, cap: u64) -> Self {
        self.witnesses = (cap > 0).then(|| Arc::new(WitnessCache::new(cap)));
        self
    }

    /// also keep the witnesses of the last `keep` heads in the datadir (`--witness.keep`).
    /// Needs the witness cache, whose window is then at least 1.
    #[must_use]
    pub fn with_witness_keep(mut self, keep: u64) -> Self {
        if keep > 0 && self.witnesses.is_none() {
            self.witnesses = Some(Arc::new(WitnessCache::new(1)));
        }
        self.witness_keep = keep;
        self
    }
}

/// geth `rlp.DecodeBytes(blob, &types.Block{})`.
/// `eth_getProof` at a block of the state window, for each target. On `--state.disk` from the trie
/// rows of the head state, with the retained changesets above the block undone in memory; on memory
/// state from the in-memory head trie, undone the same way. Neither copies the state. A block the
/// trie cannot give is refused as one the node does not hold.
fn window_proofs(
    core: &Core,
    block: B256,
    number: u64,
    state_root: B256,
    targets: &[(Address, Vec<B256>)],
    cancel: &AtomicBool,
) -> Result<Vec<(Address, xone_state::trie::AccountProof)>, RpcError> {
    core.chain
        .with_store(|s| {
            if s.disk_state() {
                s.disk_proofs_at(number, state_root, targets, &Default::default())
                    .map(|o| o.map(|(v, _)| v))
            } else {
                s.mem_proofs_at(block, state_root, targets, cancel)
            }
        })
        .map_err(|e| RpcError::server(e.to_string()))?
        .ok_or_else(|| RpcError::server(format!("no state for block hash {block}")))
}

fn decode_block(raw: &[u8]) -> Result<xone_net::eth::Block, RpcError> {
    let mut b = raw;
    let block = <xone_net::eth::Block as alloy_rlp::Decodable>::decode(&mut b)
        .map_err(|e| RpcError::server(format!("could not decode block: {e}")))?;
    if !b.is_empty() {
        return Err(RpcError::server(
            "could not decode block: input contains more than one value",
        ));
    }
    Ok(block)
}

/// [`decode_block`], split into its header and body.
fn decode_block_parts(raw: &[u8]) -> Result<(Header, xone_consensus::verify::Body), RpcError> {
    let b = decode_block(raw)?;
    let (body, _) = super::chain::to_body(xone_net::eth::BlockBody {
        transactions: b.transactions,
        uncles: b.uncles,
        withdrawals: b.withdrawals,
    });
    Ok((b.header, body))
}

fn nonce_err(from: alloy_primitives::Address, tx: u64, state: u64) -> RpcError {
    let which = if tx > state { "high" } else { "low" };
    RpcError::server(format!(
        "nonce too {which}: address {}, tx: {tx} state: {state}",
        from.to_checksum(None)
    ))
}

fn engine_is_ancestor(core: &super::core::Core, ancestor: B256, head: B256) -> bool {
    if ancestor == head {
        return true;
    }
    let mut cur = head;
    for _ in 0..1_000_000 {
        let Some(h) = core.engine_header(cur) else {
            return false;
        };
        if h.parent_hash == ancestor {
            return true;
        }
        if h.number == 0 {
            return false;
        }
        cur = h.parent_hash;
    }
    false
}

/// Bound of [`InvalidTips`] (geth `invalidTipsetsCap`).
const INVALID_TIPS: usize = 512;

/// Hits on one refused payload before it runs again (geth `invalidBlockHitEviction`).
const INVALID_TIP_HITS: u32 = 128;

/// refused Engine API payloads and the payloads that build on them, each with the latest
/// valid ancestor, the reason and the refused payload it descends from, oldest dropped first
/// (geth `invalidTipsets`). A refused payload is run again after [`INVALID_TIP_HITS`] hits.
#[derive(Default)]
struct InvalidTips {
    by_hash: HashMap<B256, (Option<B256>, String, B256)>,
    hits: HashMap<B256, u32>,
    order: VecDeque<B256>,
}

impl InvalidTips {
    fn note(&mut self, hash: B256, latest_valid: Option<B256>, reason: String) {
        self.note_from(hash, latest_valid, reason, hash);
    }

    fn note_from(&mut self, hash: B256, latest_valid: Option<B256>, reason: String, root: B256) {
        if self
            .by_hash
            .insert(hash, (latest_valid, reason, root))
            .is_none()
        {
            self.order.push_back(hash);
            while self.order.len() > INVALID_TIPS {
                let Some(old) = self.order.pop_front() else {
                    break;
                };
                // the hit count of a refused root leaves with its last noted payload
                if let Some((_, _, r)) = self.by_hash.remove(&old) {
                    if !self.by_hash.values().any(|v| v.2 == r) {
                        self.hits.remove(&r);
                    }
                }
            }
        }
    }

    /// INVALID when `hash` was refused, or when `parent` was (then `hash` is noted too). The
    /// 128th hit on a refused payload drops it and its descendants, so it runs again.
    fn status_of(&mut self, hash: B256, parent: B256) -> Option<EngineStatus> {
        let (latest_valid, reason, root) = self
            .by_hash
            .get(&hash)
            .or_else(|| self.by_hash.get(&parent))
            .cloned()?;
        let hits = self.hits.entry(root).or_insert(0);
        *hits += 1;
        if *hits >= INVALID_TIP_HITS {
            self.hits.remove(&root);
            self.by_hash.retain(|_, v| v.2 != root);
            let by_hash = &self.by_hash;
            self.order.retain(|h| by_hash.contains_key(h));
            return None;
        }
        self.note_from(hash, latest_valid, reason.clone(), root);
        Some(EngineStatus::Invalid {
            latest_valid,
            error: format!("links to previously rejected block: {reason}"),
        })
    }
}

fn engine_insert_status(
    core: &super::core::Core,
    parent: B256,
    err: &super::core::CoreError,
) -> Result<EngineStatus, RpcError> {
    use xone_sync::chain::insert::InsertError;
    // gate closed, halt or sync target: nothing was written, the block is not judged
    if matches!(err, super::core::CoreError::Held) {
        return Ok(EngineStatus::Syncing);
    }
    if let super::core::CoreError::Insert { error, .. } = err {
        match error {
            InsertError::UnknownParent { number, parent: p } => {
                // (Hive `Invalid NewPayload, Number, Syncing=False`): the parent is
                // known, and the payload's number does not follow it. That is an invalid
                // payload, not a missing ancestor (geth answers INVALID).
                if let Some(ph) = core.engine_header(*p) {
                    if ph.number.checked_add(1) != Some(*number) {
                        return Ok(EngineStatus::Invalid {
                            latest_valid: Some(*p),
                            error: format!(
                                "block number {number} does not follow its parent {}",
                                ph.number
                            ),
                        });
                    }
                }
                return Ok(EngineStatus::Syncing);
            }
            InsertError::Exec(e)
                if {
                    let s = e.to_string();
                    s.contains("state view") || s.contains("cannot compute a state root")
                } =>
            {
                return Ok(EngineStatus::Accepted);
            }
            InsertError::InvalidAncestor { ancestor, .. } => {
                // Post-merge: latestValidHash is the parent of the first invalid
                // ancestor, not zero.
                let latest = core.engine_header(*ancestor).map(|h| h.parent_hash);
                return Ok(EngineStatus::Invalid {
                    latest_valid: latest,
                    error: err.to_string(),
                });
            }
            // not a verdict on the block (disk full, map full, I/O): an error object, never
            // INVALID and never cached, so the same payload runs again once the fault clears.
            e if !super::core::is_block_verdict(e) => {
                return Err(RpcError::new(-32000, err.to_string()));
            }
            _ => {}
        }
    }
    Ok(EngineStatus::Invalid {
        latest_valid: Some(parent),
        error: err.to_string(),
    })
}

fn engine_build_payload(
    st: &EngineBuilder,
    parent_hash: B256,
    attrs: EngineAttrs,
) -> Result<([u8; 8], EngineBuilt), RpcError> {
    engine_build_payload_with(
        st,
        parent_hash,
        attrs,
        Some(std::time::Instant::now() + FILL_DEADLINE),
    )
}

/// `fill`: `None` builds the empty first version (withdrawals and system calls only, no pool
/// transaction); `Some(deadline)` is the full build, which gives up at the deadline.
fn engine_build_payload_with(
    st: &EngineBuilder,
    parent_hash: B256,
    attrs: EngineAttrs,
    fill: Option<std::time::Instant>,
) -> Result<([u8; 8], EngineBuilt), RpcError> {
    use xone_executor::simulate::{EMPTY_REQUESTS_HASH, EMPTY_UNCLE_HASH, EMPTY_WITHDRAWALS_HASH};
    let spec = st.core.spec.clone();
    if !spec.ethereum_rules {
        return Err(RpcError::method_not_found("engine_forkchoiceUpdated"));
    }
    let parent = st
        .core
        .engine_header(parent_hash)
        .ok_or_else(|| RpcError::server("parent header not found"))?;
    let number = parent.number.saturating_add(1);
    if attrs.timestamp <= parent.timestamp {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    let cancun = spec.is_cancun_at(number, attrs.timestamp)
        || spec.is_prague_at(number, attrs.timestamp)
        || spec.is_osaka_at(number, attrs.timestamp)
        || spec.is_amsterdam_at(number, attrs.timestamp)
        || spec.is_bogota_at(number, attrs.timestamp);
    let shanghai = cancun || spec.is_shanghai_at(number, attrs.timestamp);
    let prague = spec.is_prague_at(number, attrs.timestamp)
        || spec.is_osaka_at(number, attrs.timestamp)
        || spec.is_amsterdam_at(number, attrs.timestamp)
        || spec.is_bogota_at(number, attrs.timestamp);
    if shanghai && attrs.withdrawals.is_none() {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    if !shanghai && attrs.withdrawals.is_some() {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    if cancun && attrs.parent_beacon_root.is_none() {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    if !cancun && attrs.parent_beacon_root.is_some() {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    let withdrawals = if shanghai {
        Some(attrs.withdrawals.clone().unwrap_or_default())
    } else {
        None
    };
    let base_fee = parent.base_fee.map(|f| {
        let fee = u64::try_from(f).unwrap_or(u64::MAX);
        U256::from(xone_evm::basefee::eip1559_next_base_fee(
            fee,
            parent.gas_used,
            parent.gas_limit,
        ))
    });
    let wd_hash = withdrawals.as_ref().map(|w| {
        if w.is_empty() {
            EMPTY_WITHDRAWALS_HASH
        } else {
            alloy_trie::root::ordered_trie_root_encoded(w)
        }
    });
    let mut header = parent.clone();
    header.parent_hash = parent_hash;
    header.uncle_hash = EMPTY_UNCLE_HASH;
    header.coinbase = attrs.suggested_fee_recipient;
    header.state_root = B256::ZERO;
    header.tx_root = EMPTY_WITHDRAWALS_HASH;
    header.receipt_root = EMPTY_WITHDRAWALS_HASH;
    header.bloom = Default::default();
    header.difficulty = U256::ZERO;
    header.number = number;
    // geth `CalcGasLimit(parent, GasCeil)`: one parent/1024 step toward `--miner.gaslimit`.
    // `PayloadAttributesV4.targetGasLimit` replaces the ceiling when the CL sends one.
    header.gas_limit = xone_builder::producer::gaslimit::calc_gas_limit(
        parent.gas_limit,
        attrs.target_gas_limit.unwrap_or_else(|| st.gas.ceil()),
    );
    header.gas_used = 0;
    header.timestamp = attrs.timestamp;
    header.extra_data = st.extra.clone();
    header.mix_digest = attrs.prev_randao;
    header.nonce = Default::default();
    header.validators = Bytes::new();
    header.validator = Bytes::new();
    header.penalties = Bytes::new();
    header.layout = xone_primitives::HeaderLayout::Ethereum;
    header.base_fee = base_fee;
    header.withdrawals_hash = wd_hash;
    header.blob_gas_used = cancun.then_some(0);
    header.excess_blob_gas = cancun.then(|| {
        // the importer's rule (blob schedule + EIP-7918 reserve price), so the payload is valid
        xone_consensus::verify::next_excess_blob_gas(&spec, &parent, number, attrs.timestamp)
    });
    header.parent_beacon_root = attrs
        .parent_beacon_root
        .or_else(|| cancun.then_some(B256::ZERO));
    header.requests_hash = prague.then_some(EMPTY_REQUESTS_HASH);
    header.block_access_list_hash = None;
    // `PayloadAttributesV4.slotNumber` from Amsterdam; the first Amsterdam block has no parent slot.
    header.slot_number = if spec.is_amsterdam_at(number, attrs.timestamp) {
        attrs
            .slot_number
            .or_else(|| parent.slot_number.map(|s| s + 1))
    } else {
        parent.slot_number.map(|s| s + 1)
    };

    let max_blobs = if cancun {
        st.blob_budget(
            spec.eip7910
                .as_ref()
                .and_then(|info| {
                    xone_chainspec::eip7910::active_blob_schedule(info, attrs.timestamp)
                })
                .map_or(6, |s| s.max),
        )
    } else {
        0
    };
    let osaka = spec.is_osaka_at(number, attrs.timestamp);
    let (txs, outcome, bundle) = engine_fill(
        st,
        &header,
        &parent,
        attrs.suggested_fee_recipient,
        withdrawals.clone(),
        max_blobs,
        osaka,
        attrs
            .inclusion_list
            .as_deref()
            .filter(|_| fill.is_some())
            .unwrap_or_default(),
        fill,
    )?;
    let value = seal_built(&mut header, &txs, &outcome, spec.chain_id);
    let id = xone_rpc::engine::payload_id(parent_hash, &attrs);
    Ok((
        id,
        EngineBuilt {
            header,
            transactions: txs,
            withdrawals,
            block_value: value,
            requests: outcome.requests.unwrap_or_default(),
            blobs_bundle: bundle,
            block_access_list: outcome.bal,
        },
    ))
}

/// Copy the execution results of a built block into its header and return the
/// block value: the sum of the priority fees its transactions pay.
fn seal_built(
    header: &mut Header,
    txs: &[Bytes],
    outcome: &xone_executor::BlockOutcome,
    chain_id: u64,
) -> U256 {
    header.state_root = outcome.state_root;
    header.tx_root = outcome.tx_root;
    header.receipt_root = outcome.receipt_root;
    header.bloom = outcome.bloom;
    header.gas_used = outcome.gas_used;
    if header.blob_gas_used.is_some() {
        let blobs: u64 = txs
            .iter()
            .filter_map(|r| xone_executor::tx::decode_stored(r, chain_id, None).ok())
            .map(|t| t.blob_hashes.len() as u64)
            .sum();
        header.blob_gas_used = Some(blobs.saturating_mul(131_072));
    }
    if let Some(h) = outcome.bal_hash {
        header.block_access_list_hash = Some(h);
    }
    if let Some(r) = &outcome.requests {
        header.requests_hash = Some(xone_executor::requests::requests_hash(r));
    }
    let mut value = U256::ZERO;
    let base = header.base_fee.unwrap_or(U256::ZERO);
    for (i, rec) in outcome.receipts.iter().enumerate() {
        if let Some(raw) = txs.get(i) {
            if let Ok(tx) = xone_executor::tx::decode_stored(raw, chain_id, None) {
                let price = match tx.priority_fee {
                    Some(prio) => {
                        let cap = tx.gas_price;
                        cap.min(base.saturating_add(prio))
                    }
                    None => tx.gas_price,
                };
                let tip = price.saturating_sub(base);
                value = value.saturating_add(tip.saturating_mul(U256::from(rec.gas_used)));
            }
        }
    }
    value
}

/// The body of an Engine API payload: pool transactions by effective tip within the gas
/// limit and the blob budget (`max_blobs`), each blob transaction only with the full sidecar the
/// CL publishes (one proof per blob, 128 cell proofs from Osaka). Nonces the parent already used
/// are skipped before selection. The pool follows the head on its own task, so a build can see a
/// nonce that parent included; execution would refuse it and the refusal path would then drop
/// every later nonce of that sender. A transaction the execution refuses is dropped with the
/// later ones of its sender and the body is executed again, so one bad pool transaction never
/// fails `forkchoiceUpdated`. Once a body has executed, the selection is made again charging what
/// each executed transaction really used (as the producer packs by executed gas): the room the
/// declared limits left is filled, and a larger body that fails is dropped.
#[allow(clippy::too_many_arguments)]
fn engine_fill(
    st: &EngineBuilder,
    header: &Header,
    parent: &Header,
    fee_recipient: Address,
    withdrawals: Option<Vec<Bytes>>,
    max_blobs: u64,
    osaka: bool,
    listed: &[Bytes],
    fill: Option<std::time::Instant>,
) -> Result<(Vec<Bytes>, xone_executor::BlockOutcome, BlobsBundle), RpcError> {
    use xone_builder::producer::build::{select, Commit, Params};
    use xone_builder::txpool::PoolTx;
    use xone_executor::ExecError;
    let base_fee = header
        .base_fee
        .map(|f| u128::try_from(f).unwrap_or(u128::MAX));
    let (mut pending, raws) = match fill {
        Some(_) => st.pool.pending_raws(base_fee.unwrap_or(0), false),
        None => Default::default(),
    };
    let late = || fill.is_some_and(|d| std::time::Instant::now() >= d);
    // EIP-7934: from Osaka the body stays below the RLP cap minus geth's buffer
    let budget = if osaka {
        Some(
            xone_consensus::verify::SizeBudget::new(header, withdrawals.as_deref())
                .ok_or_else(|| RpcError::server("withdrawals exceed the block size budget"))?,
        )
    } else {
        None
    };
    let p = Params {
        number: header.number,
        gas_limit: header.gas_limit,
        soft_gas_cap: 0,
        base_fee,
        max_sign_txs: usize::MAX,
        fifo: false,
        priority: Default::default(),
    };
    let rpc_state = RpcState::new(st.core.clone());
    // Until the pool resets to this parent, a sender's list still starts at a nonce the
    // parent included. Skip those before selection so the refusal path does not drop the
    // sender's later nonces with the stale one.
    if !pending.is_empty() {
        rpc_state.with_block(header.parent_hash, |view, _, _| {
            pending.retain(|from, list| {
                let nonce = view.account(*from).map_or(0, |a| a.nonce);
                list.retain(|c| c.tx.tx.nonce >= nonce);
                !list.is_empty()
            });
        })?;
    }
    let pick = |executed: &HashMap<B256, u64>, refused: &[(Address, u64)]| {
        let mut pending = pending.clone();
        for (a, n) in refused {
            if let Some(l) = pending.get_mut(a) {
                l.retain(|c| c.tx.tx.nonce < *n);
            }
        }
        let mut blobs_left = max_blobs;
        let mut size = budget.clone();
        let mut picked = select(pending, &p, |t| {
            if let (Some(sz), Some(raw)) = (size.as_mut(), raws.get(&t.hash)) {
                let enc = xone_executor::tx::consensus_encoding(raw)
                    .map(Bytes::from)
                    .unwrap_or_else(|_| raw.clone());
                if !sz.take(&enc) {
                    return Commit::Invalid;
                }
            }
            let n = t.tx.blob_hashes.len();
            if n > 0 {
                let per = if osaka { 128 } else { 1 };
                let full = raws
                    .get(&t.hash)
                    .and_then(|r| xone_executor::tx::blob_sidecar(r))
                    .is_some_and(|(b, c, pr)| b.len() == n && c.len() == n && pr.len() == n * per);
                if !full || n as u64 > blobs_left {
                    return Commit::Invalid;
                }
                blobs_left -= n as u64;
            }
            Commit::Used(executed.get(&t.hash).copied().unwrap_or(t.tx.gas))
        });
        picked.retain(|t| raws.contains_key(&t.hash));
        picked
    };
    let exec = |txs: Vec<Bytes>| {
        let body = xone_consensus::verify::Body {
            transactions: txs.clone(),
            uncles: vec![],
            withdrawals: withdrawals.clone(),
        };
        let out = rpc_state.with_block(header.parent_hash, |view, _, hist| {
            xone_executor::execute_unsealed(
                &st.core.spec,
                view,
                header,
                fee_recipient,
                &body,
                parent,
                hist,
            )
        })?;
        Ok::<_, RpcError>((txs, out))
    };
    let run = |picked: &[Arc<PoolTx>]| {
        exec(
            picked
                .iter()
                .map(|t| {
                    let raw = &raws[&t.hash];
                    xone_executor::tx::consensus_encoding(raw)
                        .map(Bytes::from)
                        .unwrap_or_else(|_| raw.clone())
                })
                .collect(),
        )
    };
    let mut executed: HashMap<B256, u64> = HashMap::new();
    let mut refused: Vec<(Address, u64)> = Vec::new();
    let mut cut: Option<usize> = None;
    let (mut picked, mut txs, mut out) = loop {
        let mut picked = pick(&executed, &refused);
        if let Some(c) = cut {
            picked.truncate(c);
        }
        match run(&picked)? {
            (txs, Ok(o)) => break (picked, txs, o),
            (
                _,
                Err(
                    ExecError::Tx { index, .. }
                    | ExecError::Execution { index, .. }
                    | ExecError::GasLimitReached { index }
                    | ExecError::Special { index, .. },
                ),
            ) if index < picked.len() => {
                // past the deadline the build fails; the caller keeps its earlier payload
                if late() {
                    return Err(RpcError::server("payload fill deadline"));
                }
                // after 16 refusals the prefix that executed is taken: the loop always ends
                if refused.len() < 16 {
                    refused.push((picked[index].from(), picked[index].tx.nonce));
                } else {
                    cut = Some(index);
                }
            }
            // EIP-7928: the unpaid reads of the system calls (an EIP-8483 backlog drain) count
            // against the item cap too. The longest prefix that still leaves room for that list
            // is kept. Halving the body can stop short of it, so a block that could hold five
            // registrations would keep three.
            (_, Err(ExecError::AccessListTooLarge { .. })) if !picked.is_empty() => {
                if late() {
                    return Err(RpcError::server("payload fill deadline"));
                }
                crate::observe::metrics::BAL_PAYLOAD_HALVINGS
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let universe = picked.clone();
                let mut lo = 0usize;
                let mut hi = universe.len();
                let mut best = None;
                while lo + 1 < hi {
                    if late() {
                        return Err(RpcError::server("payload fill deadline"));
                    }
                    let mid = lo + (hi - lo) / 2;
                    let try_pick = universe[..mid].to_vec();
                    match run(&try_pick)? {
                        (txs, Ok(o)) => {
                            lo = mid;
                            best = Some((try_pick, txs, o));
                        }
                        (_, Err(ExecError::AccessListTooLarge { .. })) => hi = mid,
                        (_, Err(e)) => return Err(RpcError::server(e.to_string())),
                    }
                }
                if let Some(found) = best {
                    break found;
                }
                // only the empty body is left; the next pass reports it if it too is too large
                cut = Some(0);
            }
            (_, Err(e)) => return Err(RpcError::server(e.to_string())),
        }
    };
    for _ in 0..2 {
        if late() || out.gas_used.saturating_add(21_000) > header.gas_limit {
            break;
        }
        for (t, r) in picked.iter().zip(&out.receipts) {
            executed.insert(t.hash, r.gas_used);
        }
        let more = pick(&executed, &refused);
        if more.len() <= picked.len() {
            break;
        }
        match run(&more)? {
            (t, Ok(o)) if o.gas_used <= header.gas_limit => (picked, txs, out) = (more, t, o),
            _ => break,
        }
    }
    // EIP-7805: a listed transaction the block lacks and that is valid after it must be in it
    if !listed.is_empty() {
        (txs, out) = include_listed(st, header, listed, txs, out, &exec)?;
    }
    let mut bundle = BlobsBundle::default();
    for t in picked.iter().filter(|t| !t.tx.blob_hashes.is_empty()) {
        if let Some((b, c, pr)) = xone_executor::tx::blob_sidecar(&raws[&t.hash]) {
            bundle.blobs.extend(b.into_iter().map(Bytes::from));
            bundle.commitments.extend(c.into_iter().map(Bytes::from));
            bundle.proofs.extend(pr.into_iter().map(Bytes::from));
        }
    }
    Ok((txs, out, bundle))
}

type Executed = (Vec<Bytes>, xone_executor::BlockOutcome);
/// A body executed: its transactions and the outcome, or why the execution refused it.
type Tried = Result<
    (
        Vec<Bytes>,
        Result<xone_executor::BlockOutcome, xone_executor::ExecError>,
    ),
    RpcError,
>;

/// EIP-7805 for a built payload: each transaction of the inclusion list `listed` that the body lacks
/// is appended when it is valid after the body: its nonce is the sender's next one, it fits the gas
/// left, and it executes (a balance that falls short, or gas that runs out, shows when the body is
/// executed again, and the transaction is left out). No blob transaction is appended (it would
/// need a sidecar). A list that cannot be settled in a few tries leaves the body as built.
fn include_listed(
    st: &EngineBuilder,
    header: &Header,
    listed: &[Bytes],
    txs: Vec<Bytes>,
    out: xone_executor::BlockOutcome,
    exec: &dyn Fn(Vec<Bytes>) -> Tried,
) -> Result<Executed, RpcError> {
    use std::collections::{HashMap as Map, HashSet};
    use xone_executor::ExecError;
    let chain_id = st.core.spec.chain_id;
    let mut have: HashSet<B256> = txs.iter().map(keccak256).collect();
    let mut cands: Vec<(Bytes, B256, Address, u64, u64)> = Vec::new();
    for raw in listed {
        let h = keccak256(raw);
        if raw.is_empty() || !have.insert(h) {
            continue;
        }
        if let Ok(t) = xone_executor::tx::decode_stored(raw, chain_id, None) {
            if t.ty != 3 {
                cands.push((raw.clone(), h, t.from, t.nonce, t.gas));
            }
        }
    }
    if cands.is_empty() {
        return Ok((txs, out));
    }
    // each sender's nonce after the body: its nonce on the parent plus the body's transactions
    let mut after: Map<Address, u64> = Map::new();
    for t in txs
        .iter()
        .filter_map(|r| xone_executor::tx::decode_stored(r, chain_id, None).ok())
    {
        *after.entry(t.from).or_default() += 1;
    }
    let state = RpcState::new(st.core.clone());
    state.with_block(header.parent_hash, |view, _, _| {
        let senders: HashSet<Address> = cands.iter().map(|c| c.2).collect();
        for from in senders {
            let n = view.account(from).map_or(0, |a| a.nonce);
            *after.entry(from).or_default() += n;
        }
    })?;
    let room = header.gas_limit.saturating_sub(out.gas_used);
    let mut skip: HashSet<B256> = HashSet::new();
    for _ in 0..16 {
        // passes over the list: a transaction appended can make a later nonce of its sender next
        let mut next = after.clone();
        let mut add: Vec<&(Bytes, B256, Address, u64, u64)> = Vec::new();
        let mut added: HashSet<B256> = HashSet::new();
        loop {
            let before = add.len();
            for c in &cands {
                if skip.contains(&c.1) || c.4 > room || added.contains(&c.1) {
                    continue;
                }
                let n = next.entry(c.2).or_default();
                if *n == c.3 {
                    *n += 1;
                    added.insert(c.1);
                    add.push(c);
                }
            }
            if add.len() == before {
                break;
            }
        }
        if add.is_empty() {
            break;
        }
        let mut all = txs.clone();
        all.extend(add.iter().map(|c| c.0.clone()));
        match exec(all)? {
            (t, Ok(o)) => return Ok((t, o)),
            (
                _,
                Err(
                    ExecError::Tx { index, .. }
                    | ExecError::Execution { index, .. }
                    | ExecError::GasLimitReached { index }
                    | ExecError::Special { index, .. },
                ),
            ) if index >= txs.len() && index - txs.len() < add.len() => {
                skip.insert(add[index - txs.len()].1);
            }
            (_, Err(e)) => return Err(RpcError::server(e.to_string())),
        }
    }
    Ok((txs, out))
}

/// geth `miner.payloadQueue` keeps this many payloads (`maxTrackedPayloads`).
const PAYLOADS_KEPT: usize = 10;
/// How often a payload is built again until the CL asks for it (geth `--miner.recommit`).
const REBUILD_EVERY: std::time::Duration = std::time::Duration::from_secs(1);
/// A payload is not improved after one slot: the CL asked for it or the slot is gone.
const REBUILD_FOR: std::time::Duration = std::time::Duration::from_secs(12);
/// one full build stops refusal rounds after this long.
const FILL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// A payload of `forkchoiceUpdated` and whether `getPayload` delivered it.
struct PayloadJob {
    built: EngineBuilt,
    born: std::time::Instant,
    delivered: bool,
}

/// The Engine API payload builder: what `engine_build_payload` reads, and the payloads.
#[derive(Clone)]
struct EngineBuilder {
    core: Arc<Core>,
    pool: Arc<PoolShared>,
    /// `--miner.gaslimit`: the gas limit a payload steps toward.
    gas: Arc<super::producer::GasTargets>,
    /// `--builder.extradata`.
    extra: Bytes,
    /// `--builder.max-blobs`; `None` is the active fork's maximum.
    max_blobs: Option<u64>,
    /// The fork maximum `max_blobs` was last clamped to, so the clamp is logged once per maximum.
    clamped_to: Arc<std::sync::atomic::AtomicU64>,
    payloads: Arc<Mutex<BTreeMap<[u8; 8], PayloadJob>>>,
}

impl EngineBuilder {
    fn new(
        core: Arc<Core>,
        pool: Arc<PoolShared>,
        gas: Arc<super::producer::GasTargets>,
        extra: Bytes,
    ) -> Self {
        Self {
            core,
            pool,
            gas,
            extra,
            max_blobs: None,
            clamped_to: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            payloads: Default::default(),
        }
    }

    /// `--builder.max-blobs`: at most `cap` blobs in a built payload.
    fn with_max_blobs(mut self, cap: Option<u64>) -> Self {
        self.max_blobs = cap;
        self
    }

    /// The blob budget of a payload: the fork's maximum, or `--builder.max-blobs` when that is
    /// lower. A cap above the fork maximum is clamped, logged once for each maximum it meets.
    fn blob_budget(&self, fork_max: u64) -> u64 {
        match self.max_blobs {
            Some(cap) if cap > fork_max => {
                let prev = self
                    .clamped_to
                    .swap(fork_max, std::sync::atomic::Ordering::Relaxed);
                if prev != fork_max {
                    tracing::warn!(
                        "--builder.max-blobs {cap} is above the active fork's maximum {fork_max}; \
                         built payloads carry at most {fork_max} blobs"
                    );
                }
                fork_max
            }
            Some(cap) => cap,
            None => fork_max,
        }
    }

    fn jobs(&self) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 8], PayloadJob>> {
        self.payloads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// geth `buildPayload`: the payload is built now, then again every [`REBUILD_EVERY`] in the
    /// background, keeping the one of highest block value, until `getPayload` or [`REBUILD_FOR`].
    /// The same attributes again return the same id and start nothing.
    fn start(&self, parent: B256, attrs: EngineAttrs) -> Result<[u8; 8], RpcError> {
        let id = xone_rpc::engine::payload_id(parent, &attrs);
        if self.jobs().contains_key(&id) {
            return Ok(id);
        }
        // the first version has no pool transaction, so it is quick and cannot fail on one;
        // the full build runs in the thread below and replaces it when it is better.
        let (_, built) = engine_build_payload_with(self, parent, attrs.clone(), None)?;
        {
            let mut g = self.jobs();
            g.insert(
                id,
                PayloadJob {
                    built,
                    born: std::time::Instant::now(),
                    delivered: false,
                },
            );
            while g.len() > PAYLOADS_KEPT {
                let oldest = g.iter().min_by_key(|(_, j)| j.born).map(|(k, _)| *k);
                oldest.map(|k| g.remove(&k));
            }
        }
        let b = self.clone();
        let _ = std::thread::Builder::new()
            .name("engine-payload".into())
            .spawn(move || b.rebuild(id, parent, attrs));
        Ok(id)
    }

    fn rebuild(&self, id: [u8; 8], parent: B256, attrs: EngineAttrs) {
        let t0 = std::time::Instant::now();
        loop {
            let wanted = self.jobs().get(&id).is_some_and(|j| !j.delivered);
            if !wanted || t0.elapsed() >= REBUILD_FOR {
                return;
            }
            // a failed fill is logged and the previous version stays
            match engine_build_payload(self, parent, attrs.clone()) {
                Ok((_, b)) => {
                    if let Some(j) = self.jobs().get_mut(&id) {
                        let first = j.built.transactions.is_empty() && !b.transactions.is_empty();
                        if !j.delivered && (first || b.block_value > j.built.block_value) {
                            j.built = b;
                        }
                    }
                }
                Err(e) => tracing::warn!("payload fill failed, keeping the previous one: {e:?}"),
            }
            std::thread::sleep(REBUILD_EVERY);
        }
    }

    /// geth `Resolve`: the best payload so far; it is not improved after this.
    fn get(&self, id: [u8; 8]) -> Result<EngineBuilt, RpcError> {
        let mut g = self.jobs();
        let j = g
            .get_mut(&id)
            .ok_or_else(|| RpcError::new(-38001, "Unknown payload"))?;
        j.delivered = true;
        Ok(j.built.clone())
    }
}

fn testing_build(
    st: &RpcState,
    parent_hash: B256,
    attrs: xone_rpc::api::TestingAttrs,
    txs: Vec<Bytes>,
    extra: Bytes,
) -> Result<xone_rpc::api::TestingBuilt, RpcError> {
    use xone_executor::simulate::{EMPTY_REQUESTS_HASH, EMPTY_UNCLE_HASH, EMPTY_WITHDRAWALS_HASH};
    let spec = st.core.spec.clone();
    if !spec.ethereum_rules {
        return Err(RpcError::method_not_found("testing_buildBlockV1"));
    }
    // The shared Hive mempool may still hold a type-3 network wrapper
    // (`0x03 || rlp([payload, blobs, commitments, proofs])`). Body import
    // and `tx_facts` require the consensus form (`0x03 || rlp(payload)`).
    let txs: Vec<Bytes> = txs
        .into_iter()
        .map(|raw| {
            xone_executor::tx::consensus_encoding(&raw)
                .map(Bytes::from)
                .unwrap_or(raw)
        })
        .collect();
    let parent = st
        .core
        .hist
        .read()
        .header_by_hash(parent_hash)
        .map(|h| h.into_owned())
        .ok_or_else(|| RpcError::server("parent header not found"))?;
    let number = parent.number.saturating_add(1);
    let gas_limit = if attrs.gas_limit == 0 {
        parent.gas_limit
    } else {
        attrs.gas_limit
    };
    let base_fee = parent.base_fee.map(|f| {
        let fee = u64::try_from(f).unwrap_or(u64::MAX);
        U256::from(xone_evm::basefee::eip1559_next_base_fee(
            fee,
            parent.gas_used,
            parent.gas_limit,
        ))
    });
    let cancun = spec.cancun.is_active(number) || spec.prague.is_active(number);
    let shanghai = cancun || spec.shanghai.is_active(number) || spec.prague.is_active(number);
    let prague = spec.prague.is_active(number);
    let amsterdam = spec.amsterdam.is_active(number);
    let mut header = parent.clone();
    header.parent_hash = parent_hash;
    header.uncle_hash = EMPTY_UNCLE_HASH;
    header.coinbase = attrs.fee_recipient;
    header.state_root = B256::ZERO;
    header.tx_root = EMPTY_WITHDRAWALS_HASH; // empty trie
    header.receipt_root = EMPTY_WITHDRAWALS_HASH;
    header.bloom = Default::default();
    header.difficulty = U256::ZERO;
    header.number = number;
    header.gas_limit = gas_limit;
    header.gas_used = 0;
    header.timestamp = attrs.timestamp;
    header.extra_data = extra;
    header.mix_digest = attrs.prev_randao;
    header.nonce = Default::default();
    header.validators = Bytes::new();
    header.validator = Bytes::new();
    header.penalties = Bytes::new();
    header.layout = xone_primitives::HeaderLayout::Ethereum;
    header.base_fee = base_fee;
    header.withdrawals_hash = shanghai.then_some(EMPTY_WITHDRAWALS_HASH);
    header.blob_gas_used = cancun.then_some(0);
    header.excess_blob_gas = cancun.then(|| {
        // the importer's rule (blob schedule + EIP-7918 reserve price), so the payload is valid
        xone_consensus::verify::next_excess_blob_gas(&spec, &parent, number, attrs.timestamp)
    });
    header.parent_beacon_root = cancun.then_some(attrs.parent_beacon_root);
    header.requests_hash = prague.then_some(EMPTY_REQUESTS_HASH);
    header.block_access_list_hash = None;
    header.slot_number = attrs
        .slot_number
        .or_else(|| parent.slot_number.map(|s| s + 1));

    // Pre-check nonces so the error matches geth's wording (checksummed address).
    st.with_block(parent_hash, |view, _, _| -> Result<(), RpcError> {
        let mut expect: std::collections::BTreeMap<Address, u64> = Default::default();
        for raw in &txs {
            let tx = xone_executor::tx::decode_stored(raw, spec.chain_id, None)
                .map_err(|e| RpcError::server(e.to_string()))?;
            let got = *expect
                .entry(tx.from)
                .or_insert_with(|| view.account(tx.from).map(|a| a.nonce).unwrap_or(0));
            if tx.nonce != got {
                return Err(nonce_err(tx.from, tx.nonce, got));
            }
            expect.insert(tx.from, got.saturating_add(1));
        }
        Ok(())
    })??;

    let body = xone_consensus::verify::Body {
        transactions: txs.clone(),
        uncles: vec![],
        withdrawals: shanghai.then(Vec::new),
    };
    let outcome = st.with_block(parent_hash, |view, _, hist| {
        xone_executor::execute_unsealed(
            &spec,
            view,
            &header,
            attrs.fee_recipient,
            &body,
            &parent,
            hist,
        )
        .map_err(|e| RpcError::server(e.to_string()))
    })??;
    let value = seal_built(&mut header, &txs, &outcome, spec.chain_id);
    let _ = amsterdam;
    Ok(xone_rpc::api::TestingBuilt {
        header,
        txs,
        bal: outcome.bal.unwrap_or_default(),
        block_value: value,
    })
}

impl RpcState {
    /// re-execute `header`/`body` on the parent state, then prove every account and
    /// slot it read against the parent state root and carry the headers back to the lowest
    /// BLOCKHASH read.
    fn witness_for(
        &self,
        header: &Header,
        body: &xone_consensus::verify::Body,
        cancel: &AtomicBool,
    ) -> Result<xone_rpc::exec_witness::ExecutionWitness, RpcError> {
        let spec = &self.core.spec;
        // the EVM coinbase is the block's creator (the seal signer on XDC), as in import: a witness
        // recorded with the header's coinbase field lacks the signer's account and fee state
        let author = xone_evm::fees::block_author(spec, header).unwrap_or(header.coinbase);
        let (w, outcome) = self
            .with_block(header.parent_hash, |view, parent, hist| {
                xone_executor::export_witness(spec, view, header, author, body, parent, hist)
            })?
            .map_err(|e| RpcError::server(format!("execution failed: {e}")))?;
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let parent = w.parent.clone();
        if let Some(h) = self.core.held() {
            h.is_within(Class::State, parent.number)?;
        }
        let targets = xone_rpc::exec_witness::proof_targets(&w, &outcome.diff);
        // a deletion that leaves a branch with one child merges them: the witness carries the
        // nodes of the nearest surviving keys, or a stateless post-state root misses them
        let gone = xone_state::trie::Gone::of(&outcome.diff);
        let disk = self.core.chain.with_store(|s| s.disk_state());
        let (proofs, collapse) = if disk {
            // on --state.disk the parent's rows are not copied to memory; the proofs are
            // read from the trie rows as eth_getProof reads them, for a parent in the state window
            self.core
                .chain
                .with_store(|s| s.disk_proofs_at(parent.number, parent.state_root, &targets, &gone))
                .map_err(|e| RpcError::server(e.to_string()))?
                .ok_or_else(|| {
                    RpcError::server(format!("no state for block hash {}", header.parent_hash))
                })?
        } else {
            // the shared in-memory view of the parent state: no state copy per witness
            let view = self
                .core
                .state_view(header.parent_hash, parent.state_root)
                .map_err(|e| RpcError::server(e.to_string()))?;
            let view = view.view();
            let proofs = view
                .proofs_many(parent.state_root, &targets)
                .map_err(|e| RpcError::server(e.to_string()))?;
            (proofs, view.collapse_nodes(&gone))
        };
        // geth `stateless.Witness.Headers`: the parent first, then each older header down to the
        // lowest one BLOCKHASH read (at most 256 back).
        let lowest = xone_rpc::exec_witness::lowest_ancestor(&w).unwrap_or(parent.number);
        let mut headers = vec![Bytes::from(alloy_rlp::encode(&parent))];
        let mut cur = parent;
        while cur.number > lowest {
            let next = self
                .core
                .hist
                .read()
                .header_by_hash(cur.parent_hash)
                .map(|h| h.into_owned());
            let Some(h) = next else {
                return Err(RpcError::server(format!(
                    "ancestor {:#x} not found",
                    cur.parent_hash
                )));
            };
            headers.push(Bytes::from(alloy_rlp::encode(&h)));
            cur = h;
        }
        let mut out =
            xone_rpc::exec_witness::assemble(&w, &outcome.diff, &proofs, collapse, headers);
        // the XDPoS reads of the re-execution ride in the `xdpos` object
        out.xdpos = (!spec.ethereum_rules).then(|| xone_executor::witness::XdposInputs::from(&w));
        Ok(out)
    }
}

impl RpcState {
    /// The stored header and body of block `block`.
    fn stored_block(
        &self,
        block: B256,
    ) -> Result<(Header, xone_consensus::verify::Body), RpcError> {
        let header = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .map(|h| h.into_owned())
            .ok_or_else(|| RpcError::server("block not found"))?;
        let (body, _) = self
            .core
            .records(header.number, block)
            .ok_or_else(|| RpcError::server("block body not found"))?;
        Ok((header, body))
    }

    /// [`StateApi::execution_witness`] without the cache: execute the block on its parent state.
    fn execution_witness_uncached(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<xone_rpc::exec_witness::ExecutionWitness, RpcError> {
        let (header, body) = self.stored_block(block)?;
        self.witness_for(&header, &body, cancel)
    }
}

impl RpcState {
    /// make and keep the witness of the head block `hash`, unless it is kept already.
    pub fn precompute_witness(&self, number: u64, hash: B256) -> Result<bool, RpcError> {
        let Some(c) = self.witnesses.as_ref() else {
            return Ok(false);
        };
        if number == 0 {
            return Ok(false);
        }
        let in_memory = c.has(number, hash);
        let on_disk = self.witness_keep > 0
            && self
                .core
                .chain
                .with_store(|s| s.witness(number, hash))
                .ok()
                .flatten()
                .is_some();
        if in_memory && (self.witness_keep == 0 || on_disk) {
            return Ok(false);
        }
        let start = std::time::Instant::now();
        let w = match c.peek(number, hash) {
            Some(w) => w,
            None => self.execution_witness_uncached(hash, &AtomicBool::new(false))?,
        };
        if self.witness_keep > 0 && !on_disk {
            // a cache: a failed write costs a later re-execution, not the head
            let row = serde_json::to_vec(&xone_rpc::exec_witness::to_json(&w))
                .map_err(|e| RpcError::server(e.to_string()))?;
            let keep = self.witness_keep;
            if let Err(e) = self
                .core
                .chain
                .with_store_mut(|s| s.put_witness(number, hash, &row, keep))
            {
                eprintln!("rpc: witness of block {number} not kept in the datadir: {e}");
            }
        }
        if !in_memory {
            c.put(number, hash, w);
        }
        crate::observe::metrics::WITNESS_TALLIES.recorded(start.elapsed());
        Ok(true)
    }
}

impl StateApi for RpcState {
    fn state(&self, block: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        // the chain holds its read lock for the whole of `f`: the state cannot leave the retained
        // window while it is read
        match self.core.with_fork_state(block, f) {
            Ok(()) => return Ok(()),
            // the answers `f` saw may be defaults of a failed read: refuse them
            Err(xone_state::Missing::ReadFailed) => {
                let why = if self.core.fork.is_some() {
                    format!("unavailable historical state of block {block}")
                } else {
                    format!("state of block {block}")
                };
                return Err(Missing::StorageFailure(why));
            }
            Err(_) => {}
        }
        let (head, _) = self.core.head();
        let number = self.core.hist.read().number_of(block);
        // an archive reads the state below the window from its history tables
        match number.map(|n| self.core.with_history(n, block, f)) {
            Some(Ok(true)) => return Ok(()),
            Some(Err(e)) => {
                eprintln!("rpc: the history of block {block}: {e}");
                return Err(Missing::StorageFailure(format!(
                    "history of block {block}: {e}"
                )));
            }
            _ => {}
        }
        Err(Missing::UnsupportedHistory {
            class: Class::State,
            block: number.unwrap_or(head),
            floor: head.saturating_sub(self.core.retention),
            pivot: 0,
        })
    }
    fn get_proof(
        &self,
        block: B256,
        address: Address,
        slots: &[B256],
        cancel: &AtomicBool,
    ) -> Result<xone_state::trie::AccountProof, RpcError> {
        let header = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .ok_or_else(|| RpcError::server("header not found"))?
            .into_owned();
        self.core.state_held(header.number)?;
        let Some(view) = self.proof_view(block, &header, cancel)? else {
            let one = [(address, slots.to_vec())];
            return window_proofs(
                &self.core,
                block,
                header.number,
                header.state_root,
                &one,
                cancel,
            )?
            .pop()
            .map(|(_, p)| p)
            .ok_or_else(|| RpcError::server("no proof"));
        };
        view.view()
            .proof(header.state_root, address, slots)
            .map_err(|e| RpcError::server(e.to_string()))
    }
    fn get_multi_proof(
        &self,
        block: B256,
        targets: &[(Address, Vec<B256>)],
        cancel: &AtomicBool,
    ) -> Result<Vec<(Address, xone_state::trie::AccountProof)>, RpcError> {
        xone_state::trie::proof_budget(targets)
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let header = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .ok_or_else(|| RpcError::server("header not found"))?
            .into_owned();
        self.core.state_held(header.number)?;
        let Some(view) = self.proof_view(block, &header, cancel)? else {
            let out = window_proofs(
                &self.core,
                block,
                header.number,
                header.state_root,
                targets,
                cancel,
            )?;
            let bytes: usize = out
                .iter()
                .map(|(_, p)| {
                    p.account_proof.iter().map(|n| n.len()).sum::<usize>()
                        + p.storage
                            .iter()
                            .flat_map(|(_, _, nodes)| nodes.iter().map(|n| n.len()))
                            .sum::<usize>()
                })
                .sum();
            if bytes > xone_state::trie::MAX_MULTI_PROOF_BYTES {
                return Err(RpcError::server(
                    xone_state::trie::ProofError::OutputLimit.to_string(),
                ));
            }
            return Ok(out);
        };
        view.view()
            .proofs_many(header.state_root, targets)
            .map_err(|e| RpcError::server(e.to_string()))
    }
    fn code(&self, code_hash: B256) -> Option<Bytes> {
        self.core.code(code_hash)
    }
    fn preimage(&self, hash: B256) -> Option<Bytes> {
        self.core.preimage(hash)
    }
    fn call(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<CallOutput, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_rpc::exec::call(spec, view, header, hist, req, cancel)
        })?
    }
    fn call_witness(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<
        (
            xone_executor::call::CallResult,
            xone_executor::witness::CallReads,
        ),
        RpcError,
    > {
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_rpc::exec::spy_call(spec, view, header, hist, req, cancel)
        })?
    }
    fn estimate_gas(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_rpc::exec::estimate_gas(spec, view, header, hist, req, self.gas_cap, cancel)
        })?
    }
    fn estimate_gas_exact(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_rpc::exec::estimate_gas_exact(spec, view, header, hist, req, self.gas_cap, cancel)
        })?
    }
    fn pending_state(
        &self,
        f: &mut dyn FnMut(&dyn StateRead),
    ) -> Result<(), xone_sync::bootstrap::retention::Missing> {
        let pool = self.pool.as_ref().ok_or(
            xone_sync::bootstrap::retention::Missing::UnsupportedHistory {
                class: Class::State,
                block: 0,
                floor: 0,
                pivot: 0,
            },
        )?;
        super::pending::with_pending(&self.core, pool, &AtomicBool::new(false), |view, _, _| {
            f(view);
        })
        .map_err(
            |_| xone_sync::bootstrap::retention::Missing::UnsupportedHistory {
                class: Class::State,
                block: 0,
                floor: 0,
                pivot: 0,
            },
        )
    }
    fn call_pending(&self, req: &CallRequest, cancel: &AtomicBool) -> Result<CallOutput, RpcError> {
        let pool = self
            .pool
            .as_ref()
            .ok_or_else(|| RpcError::server("pending state is not served by this backend"))?;
        super::pending::call(&self.core, pool, req, cancel)
    }
    fn estimate_gas_pending(
        &self,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError> {
        let pool = self
            .pool
            .as_ref()
            .ok_or_else(|| RpcError::server("pending state is not served by this backend"))?;
        super::pending::estimate_gas(&self.core, pool, req, self.gas_cap, cancel)
    }
    fn create_access_list_pending(
        &self,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<xone_rpc::api::AccessListOut, RpcError> {
        let pool = self
            .pool
            .as_ref()
            .ok_or_else(|| RpcError::server("pending state is not served by this backend"))?;
        super::pending::create_access_list(&self.core, pool, req, cancel)
    }
    /// geth `traceBlock` / `traceTx`: the block re-executes on the retained state of its parent
    /// (`xone_executor::trace_block`), the tracer on transaction `index` or on every transaction.
    fn trace(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        self.trace_reexec(block, index, tracer, xone_rpc::reexec::DEFAULT, cancel)
    }
    fn trace_reexec(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        reexec: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = self.stored_block(block)?;
        let kind = xone_rpc::exec::trace_kind_for(&self.core.spec, tracer);
        let spec = &self.core.spec;
        let out = super::reexec::with_parent(
            &self.core,
            &header,
            reexec,
            cancel,
            |view, parent, hist| {
                xone_executor::trace_block(spec, view, &header, &body, parent, hist, kind, index)
            },
        )?
        .map_err(|e| RpcError::server(format!("tracing failed: {e}")))?;
        Ok(out.into_iter().map(xone_rpc::exec::trace_out).collect())
    }
    /// `overlay_getLogs`: the block re-executes like [`Self::trace_reexec`], with the
    /// override applied before its first transaction.
    fn overlay_logs(
        &self,
        block: B256,
        overrides: std::collections::BTreeMap<Address, xone_executor::call::AccountOverride>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Vec<alloy_primitives::Log>>, RpcError> {
        let (header, body) = self.stored_block(block)?;
        let spec = &self.core.spec;
        super::reexec::with_parent(
            &self.core,
            &header,
            xone_rpc::reexec::DEFAULT,
            cancel,
            |view, parent, hist| {
                xone_executor::execute_overridden(
                    spec, view, &header, &body, parent, hist, overrides,
                )
            },
        )?
        .map_err(|e| RpcError::server(format!("overlay execution failed: {e}")))
    }
    fn block_access_list(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<Option<(alloy_primitives::B256, Bytes, serde_json::Value)>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let Some(header) = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .map(|h| h.into_owned())
        else {
            return Ok(None);
        };
        if !self
            .core
            .spec
            .is_amsterdam_at(header.number, header.timestamp)
        {
            return Ok(None);
        }
        let (body, _) = self
            .core
            .records(header.number, block)
            .ok_or_else(|| RpcError::server("block body not found"))?;
        let spec = &self.core.spec;
        let got = self
            .with_block(header.parent_hash, |view, parent, hist| {
                xone_executor::block_access_list(spec, view, &header, &body, parent, hist)
            })?
            .map_err(|e| RpcError::server(format!("block access list failed: {e}")))?;
        let Some((hash, raw, js)) = got else {
            return Ok(None);
        };
        match header.block_access_list_hash {
            Some(want) if want == hash && keccak256(&raw) == want => Ok(Some((hash, raw, js))),
            Some(_) => Err(RpcError::server(
                "recomputed block access list does not match the header commitment",
            )),
            None => Err(RpcError::server(
                "amsterdam block is missing blockAccessListHash",
            )),
        }
    }
    fn raw_block_access_list(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<Option<Bytes>, RpcError> {
        // a list kept from execution counts only if it still matches the header commitment
        // memory first (the last 256 blocks), then the stored table, then re-execution
        let head = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .map(|h| (h.number, h.block_access_list_hash));
        let matches = |raw: &Bytes| head.is_some_and(|(_, want)| want == Some(keccak256(raw)));
        let kept = self
            .core
            .hist
            .recent_bal(block)
            .filter(&matches)
            .or_else(|| {
                let (n, _) = head?;
                let got = self.core.chain.with_store(|s| s.bal(n, block));
                got.ok().flatten().filter(&matches)
            });
        if let Some(raw) = kept {
            return Ok(Some(raw));
        }
        Ok(self
            .block_access_list(block, cancel)?
            .map(|(_, raw, _)| raw))
    }
    fn trace_each_reexec(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        reexec: u64,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> Result<(), RpcError>,
    ) -> Result<(), RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = self.stored_block(block)?;
        let kind = xone_rpc::exec::trace_kind_for(&self.core.spec, tracer);
        let spec = &self.core.spec;
        let mut err = None;
        let run = super::reexec::with_parent(
            &self.core,
            &header,
            reexec,
            cancel,
            |view, parent, hist| {
                xone_executor::trace_block_each(
                    spec,
                    view,
                    &header,
                    &body,
                    parent,
                    hist,
                    kind,
                    index,
                    Some(cancel),
                    &mut |t| {
                        if let Err(e) = sink(xone_rpc::exec::trace_out(t)) {
                            err = Some(e);
                            Err(xone_executor::ExecError::Unsupported("request cancelled"))
                        } else {
                            Ok(())
                        }
                    },
                )
            },
        )?;
        if let Some(e) = err {
            return Err(e);
        }
        run.map_err(|e| RpcError::server(format!("tracing failed: {e}")))
    }
    fn create_access_list(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<AccessListOut, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_rpc::exec::create_access_list(spec, view, header, hist, req, cancel)
        })?
    }
    fn simulate(
        &self,
        block: B256,
        blocks: Vec<xone_executor::simulate::SimBlock>,
        cancel: &AtomicBool,
    ) -> Result<Vec<xone_executor::simulate::SimBlockOut>, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, _header, hist| {
            xone_executor::simulate::simulate(spec, view, hist, &blocks, cancel)
                .map_err(|e| RpcError::server(e.to_string()))
        })?
    }
    fn simulate_full(
        &self,
        block: B256,
        blocks: Vec<xone_executor::simulate::SimFullBlock>,
        gas_cap: u64,
        validation: bool,
        cancel: &AtomicBool,
    ) -> Result<Vec<xone_executor::simulate::SimFullOut>, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_executor::simulate::simulate_full(
                spec, view, hist, header, &blocks, gas_cap, validation, cancel,
            )
            .map_err(|e| match e {
                xone_executor::ExecError::FactoryStateOverride { .. } => {
                    RpcError::invalid_params(e.to_string())
                }
                _ => RpcError::server(e.to_string()),
            })
        })?
    }
    fn decode_block(&self, raw: &[u8]) -> Result<(u64, Vec<B256>), RpcError> {
        let b = decode_block(raw)?;
        let hashes = b
            .transactions
            .iter()
            .map(|r| alloy_primitives::keccak256(super::from_wire(r)))
            .collect();
        Ok((b.header.number, hashes))
    }
    fn bad_block_rlp(&self, hash: B256) -> Result<Option<Bytes>, RpcError> {
        let h: [u8; 32] = hash.into();
        Ok(crate::invalid::load_rlp(&self.core.dir, &h).map(Into::into))
    }
    fn traces_directory(&self) -> Option<std::path::PathBuf> {
        Some(self.core.dir.join("traces"))
    }
    fn write_trace_file(&self, stem: &str, body: &str) -> Result<String, RpcError> {
        xone_rpc::trace_file::write_body(&self.core.dir.join("traces"), stem, body.as_bytes())
    }
    /// re-execute `block` on its parent state, then prove every account and slot it read
    /// against the parent state root and carry the headers back to the lowest BLOCKHASH read.
    fn execution_witness(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<xone_rpc::exec_witness::ExecutionWitness, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let header = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .map(|h| h.into_owned())
            .ok_or_else(|| RpcError::server("block not found"))?;
        if let Some(c) = self.witnesses.as_ref() {
            let t = &crate::observe::metrics::WITNESS_TALLIES;
            if let Some(w) = c.get(header.number, block) {
                t.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(w);
            }
            if self.witness_keep > 0 {
                let row = self
                    .core
                    .chain
                    .with_store(|s| s.witness(header.number, block))
                    .ok()
                    .flatten();
                // a row that does not decode is not an error: the block is executed again
                if let Some(row) = row {
                    match serde_json::from_slice::<serde_json::Value>(&row)
                        .map_err(|e| e.to_string())
                        .and_then(|v| xone_rpc::exec_witness::from_json(&v))
                    {
                        Ok(w) => {
                            t.hits.fetch_add(1, Ordering::Relaxed);
                            t.disk_hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(w);
                        }
                        Err(e) => eprintln!(
                            "rpc: kept witness of block {} unreadable, executing it again: {e}",
                            header.number
                        ),
                    }
                }
            }
            t.misses.fetch_add(1, Ordering::Relaxed);
        }
        self.execution_witness_uncached(block, cancel)
    }

    fn validate_block(
        &self,
        header: &Header,
        body: &xone_consensus::verify::Body,
        check: &xone_rpc::api::BlockCheckArgs,
        cancel: &AtomicBool,
    ) -> Result<xone_rpc::api::BlockChecked, RpcError> {
        // Reth `validate_message_against_block`: parent known and within the window
        let (head, parent) = {
            let h = self.core.hist.read();
            let parent = h
                .header_by_hash(header.parent_hash)
                .map(|p| p.into_owned())
                .ok_or_else(|| RpcError::internal("parent block not found"))?;
            (h.tip().header.number, parent)
        };
        if head.saturating_sub(parent.number) > check.window {
            return Err(RpcError::internal(
                "block is too old, outside validation window",
            ));
        }
        let want =
            xone_rpc::flashbots::expected_gas_limit(parent.gas_limit, check.registered_gas_limit);
        if header.gas_limit != want {
            return Err(RpcError::invalid_params(format!(
                "block gas limit mismatch: got {}, expected {want}",
                header.gas_limit
            )));
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let spec = &self.core.spec;
        let verify = xone_consensus::verify::Context::V2(Default::default());
        let (before, out) = self.with_block(header.parent_hash, |view, parent, hist| {
            let before = view.account(check.fee_recipient).map(|a| a.balance);
            let out = xone_executor::execute_block(
                spec,
                view,
                header,
                body,
                &xone_executor::ExecCtx {
                    parent,
                    verify: &verify,
                    env: hist,
                    derive: None,
                },
            );
            (before, out)
        })?;
        let bad = |e: String| RpcError::invalid_params(e);
        let out = out.map_err(|e| bad(e.to_string()))?;
        if let Err(e) = &out.body_check {
            return Err(bad(e.to_string()));
        }
        if out.state_root != header.state_root {
            return Err(bad(format!(
                "mismatched block state root: got {}, expected {}",
                out.state_root, header.state_root
            )));
        }
        if let Some(r) = &out.requests {
            let got = xone_executor::requests::requests_hash(r);
            if Some(got) != header.requests_hash {
                return Err(bad(format!(
                    "mismatched block requests hash: got {got}, expected {:?}",
                    header.requests_hash
                )));
            }
        }
        if out.bal_hash != header.block_access_list_hash {
            return Err(bad("mismatched block access list hash".into()));
        }
        let wide = |b: Option<xone_primitives::WideBalance>| {
            b.map_or(Some(U256::ZERO), |b| b.to_u256())
                .ok_or_else(|| RpcError::internal("fee recipient balance above 2^256"))
        };
        let after = match out.diff.accounts.get(&check.fee_recipient) {
            Some(acc) => acc.as_ref().map(|a| a.balance.clone()),
            None => before.clone(),
        };
        Ok(xone_rpc::api::BlockChecked {
            recipient_before: wide(before)?,
            recipient_after: wide(after)?,
            statuses: out.receipts.iter().map(|r| r.success).collect(),
            changed: out.diff.accounts.keys().copied().collect(),
        })
    }
    fn payload_witness(
        &self,
        built: &xone_rpc::api::EngineBuilt,
        cancel: &AtomicBool,
    ) -> Result<xone_rpc::exec_witness::ExecutionWitness, RpcError> {
        let body = xone_consensus::verify::Body {
            transactions: built.transactions.clone(),
            uncles: vec![],
            withdrawals: built.withdrawals.clone(),
        };
        self.witness_for(&built.header, &body, cancel)
    }
    /// Besu `debug_getRawExecutionRequests`: requests are not stored, so the block re-executes on
    /// its parent state, as for `debug_executionWitness`.
    fn block_requests(
        &self,
        block: B256,
        cancel: &AtomicBool,
    ) -> Result<Option<Vec<Bytes>>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = self.stored_block(block)?;
        let spec = &self.core.spec;
        let out = self
            .with_block(header.parent_hash, |view, parent, hist| {
                xone_executor::execute_unsealed(
                    spec,
                    view,
                    &header,
                    header.coinbase,
                    &body,
                    parent,
                    hist,
                )
            })?
            .map_err(|e| RpcError::server(format!("execution failed: {e}")))?;
        Ok(out.requests)
    }
    fn intermediate_roots(
        &self,
        _block: B256,
        _cancel: &AtomicBool,
    ) -> Result<Vec<B256>, RpcError> {
        Err(RpcError::server(
            "debug_intermediateRoots needs a trie view of the parent state; not available for this block yet",
        ))
    }
    /// geth `TraceBlock`: the block re-executes on the retained state of its parent.
    fn trace_raw(
        &self,
        raw: &[u8],
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = decode_block_parts(raw)?;
        let kind = xone_rpc::exec::trace_kind_for(&self.core.spec, tracer);
        let spec = &self.core.spec;
        let out = self
            .with_block(header.parent_hash, |view, parent, hist| {
                xone_executor::trace_block(spec, view, &header, &body, parent, hist, kind, None)
            })
            .map_err(|_| RpcError::server(format!("parent {:#x} not found", header.parent_hash)))?
            .map_err(|e| RpcError::server(format!("tracing failed: {e}")))?;
        Ok(out.into_iter().map(xone_rpc::exec::trace_out).collect())
    }
    fn trace_raw_each(
        &self,
        raw: &[u8],
        tracer: &Tracer,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> Result<(), RpcError>,
    ) -> Result<(), RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = decode_block_parts(raw)?;
        let kind = xone_rpc::exec::trace_kind_for(&self.core.spec, tracer);
        let spec = &self.core.spec;
        let mut err = None;
        let run = self
            .with_block(header.parent_hash, |view, parent, hist| {
                xone_executor::trace_block_each(
                    spec,
                    view,
                    &header,
                    &body,
                    parent,
                    hist,
                    kind,
                    None,
                    Some(cancel),
                    &mut |t| {
                        if let Err(e) = sink(xone_rpc::exec::trace_out(t)) {
                            err = Some(e);
                            Err(xone_executor::ExecError::Unsupported("request cancelled"))
                        } else {
                            Ok(())
                        }
                    },
                )
            })
            .map_err(|_| RpcError::server(format!("parent {:#x} not found", header.parent_hash)))?;
        if let Some(e) = err {
            return Err(e);
        }
        run.map_err(|e| RpcError::server(format!("tracing failed: {e}")))
    }
    /// geth `TraceCall`: the message runs as `eth_call` does on the state of `block`, traced.
    fn trace_call(
        &self,
        block: B256,
        req: &CallRequest,
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<TraceOut, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_rpc::exec::trace_call(spec, view, header, hist, req, tracer)
        })?
    }
    fn trace_live(
        &self,
        block: B256,
        index: Option<usize>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        reexec: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = self.stored_block(block)?;
        let spec = &self.core.spec;
        super::reexec::with_parent(&self.core, &header, reexec, cancel, |view, parent, hist| {
            xone_executor::trace_block_live(
                spec,
                view,
                &header,
                &body,
                parent,
                hist,
                index,
                hook,
                budget,
                deadline,
                Some(cancel),
            )
        })?
        .map_err(|e| RpcError::server(format!("tracing failed: {e}")))
    }
    fn trace_live_range(
        &self,
        block: B256,
        range: std::ops::Range<usize>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        reexec: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = self.stored_block(block)?;
        let spec = &self.core.spec;
        super::reexec::with_parent(&self.core, &header, reexec, cancel, |view, parent, hist| {
            xone_executor::trace_block_live_range(
                spec,
                view,
                &header,
                &body,
                parent,
                hist,
                Some(range.clone()),
                hook,
                budget,
                deadline,
                Some(cancel),
            )
        })?
        .map_err(|e| RpcError::server(format!("tracing failed: {e}")))
    }
    fn trace_call_live(
        &self,
        block: B256,
        req: &CallRequest,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
    ) -> Result<LiveTxOutcome, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let spec = &self.core.spec;
        let msg = xone_rpc::exec::call_msg(req);
        self.with_block(block, |view, header, hist| {
            xone_executor::call::call_traced_live(
                spec, view, header, hist, &msg, hook, budget, deadline, cancel,
            )
            .map(|(_, o)| o)
            .map_err(|e| RpcError::server(format!("tracing failed: {e}")))
        })?
    }
    fn trace_raw_live(
        &self,
        raw: &[u8],
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let (header, body) = decode_block_parts(raw)?;
        let spec = &self.core.spec;
        self.with_block(header.parent_hash, |view, parent, hist| {
            xone_executor::trace_block_live(
                spec,
                view,
                &header,
                &body,
                parent,
                hist,
                None,
                hook,
                budget,
                deadline,
                Some(cancel),
            )
        })
        .map_err(|_| RpcError::server(format!("parent {:#x} not found", header.parent_hash)))?
        .map_err(|e| RpcError::server(format!("tracing failed: {e}")))
    }
    fn trace_sequence_live(
        &self,
        block: B256,
        items: Vec<xone_executor::simulate::SeqItem>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(LiveTxOutcome) -> bool,
    ) -> Result<(), RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let spec = &self.core.spec;
        self.with_block(block, |view, header, hist| {
            xone_executor::simulate::trace_sequence_live(
                spec, view, header, hist, &items, hook, budget, deadline, cancel, sink,
            )
            .map_err(|e| RpcError::server(e.to_string()))
        })?
    }
    fn simulate_traced_live(
        &self,
        block: B256,
        blocks: Vec<xone_executor::simulate::SimBlock>,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<Instant>,
        cancel: &AtomicBool,
    ) -> Result<Vec<LiveTxOutcome>, RpcError> {
        let spec = &self.core.spec;
        self.with_block(block, |view, _, hist| {
            xone_executor::simulate::simulate_traced_live(
                spec, view, hist, &blocks, hook, budget, deadline, cancel,
            )
            .map_err(|e| RpcError::server(e.to_string()))
        })?
    }
    fn simulate_traced(
        &self,
        block: B256,
        blocks: Vec<xone_executor::simulate::SimBlock>,
        tracer: &Tracer,
        cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        let spec = &self.core.spec;
        let kind = xone_rpc::exec::trace_kind_for(&self.core.spec, tracer);
        self.with_block(block, |view, _, hist| {
            xone_executor::simulate::simulate_traced(spec, view, hist, &blocks, kind, cancel)
                .map(|bs| {
                    bs.into_iter()
                        .flatten()
                        .map(|(_, t)| xone_rpc::exec::trace_out(t))
                        .collect()
                })
                .map_err(|e| RpcError::server(e.to_string()))
        })?
    }
    fn trace_sequence(
        &self,
        block: B256,
        items: Vec<xone_executor::simulate::SeqItem>,
        tracer: &Tracer,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> bool,
    ) -> Result<(), RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let spec = &self.core.spec;
        let kind = xone_rpc::exec::trace_kind_for(&self.core.spec, tracer);
        self.with_block(block, |view, header, hist| {
            xone_executor::simulate::trace_sequence(
                spec,
                view,
                header,
                hist,
                &items,
                kind,
                cancel,
                &mut |r| sink(xone_rpc::exec::trace_out(r.trace)),
            )
            .map_err(|e| RpcError::server(e.to_string()))
        })?
    }
    fn account_after_tx(
        &self,
        block: B256,
        tx_index: u64,
        address: Address,
    ) -> Result<Option<(xone_state::Account, Option<Bytes>)>, RpcError> {
        let header = self
            .core
            .hist
            .read()
            .header_by_hash(block)
            .map(|h| h.into_owned())
            .ok_or_else(|| RpcError::server("unknown block"))?;
        let body = self
            .core
            .body(header.number, block)
            .ok_or_else(|| RpcError::server("block body not found"))?;
        let idx = usize::try_from(tx_index)
            .map_err(|_| RpcError::invalid_params("tx index is too large"))?;
        if body.transactions.is_empty() {
            return Err(RpcError::invalid_params("block has no transactions"));
        }
        if idx >= body.transactions.len() {
            return Err(RpcError::invalid_params(format!(
                "tx index {tx_index} is at or past the {} transactions of this block",
                body.transactions.len()
            )));
        }
        let parent = header.parent_hash;
        if let Some(diffs) = self
            .core
            .chain
            .with_store(|s| s.tx_state(header.number).ok().flatten())
        {
            if idx < diffs.len() {
                let acc = self.with_block(parent, |state, _, _| {
                    OverlayRead {
                        base: state,
                        diffs: diffs[..=idx].to_vec(),
                    }
                    .account(address)
                })?;
                let code = acc
                    .as_ref()
                    .and_then(|a| {
                        (a.code_hash != alloy_primitives::KECCAK256_EMPTY)
                            .then(|| self.code(a.code_hash))
                    })
                    .flatten();
                return Ok(acc.map(|a| (a, code)));
            }
        }
        let items: Vec<xone_executor::simulate::SeqItem> = body.transactions[..=idx]
            .iter()
            .cloned()
            .map(xone_executor::simulate::SeqItem::RawTx)
            .collect();
        let spec = &self.core.spec;
        let cancel = AtomicBool::new(false);
        // Replay on the parent state with this block's environment; do not write the chain.
        let acc = self.with_block(parent, |state, _parent_header, hist| {
            xone_executor::simulate::account_after_sequence(
                spec, state, &header, hist, &items, address, &cancel,
            )
            .map_err(|e| RpcError::server(e.to_string()))
        })??;
        let code = acc
            .as_ref()
            .and_then(|a| {
                (a.code_hash != alloy_primitives::KECCAK256_EMPTY).then(|| self.code(a.code_hash))
            })
            .flatten();
        Ok(acc.map(|a| (a, code)))
    }

    fn testing_build_block(
        &self,
        parent: B256,
        attrs: xone_rpc::api::TestingAttrs,
        txs: Vec<Bytes>,
        extra: Bytes,
    ) -> Result<xone_rpc::api::TestingBuilt, RpcError> {
        testing_build(self, parent, attrs, txs, extra)
    }

    fn testing_commit_block(
        &self,
        attrs: xone_rpc::api::TestingAttrs,
        txs: Vec<Bytes>,
        extra: Bytes,
    ) -> Result<B256, RpcError> {
        if !self.core.spec.ethereum_rules {
            return Err(RpcError::method_not_found("testing_commitBlockV1"));
        }
        let parent = self.core.head().1;
        let built = testing_build(self, parent, attrs, txs, extra)?;
        let body = xone_consensus::verify::Body {
            transactions: built.txs.clone(),
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .max(built.header.timestamp);
        self.core
            .import(built.header.clone(), body, now)
            .map_err(|e| RpcError::server(e.to_string()))?;
        Ok(built.header.hash())
    }
}

struct RpcNet {
    net: NetHandle,
    core: Arc<Core>,
    listeners: Arc<ListenerCtl>,
    gas: std::sync::Arc<super::producer::GasTargets>,
    mining: std::sync::Arc<super::producer::MiningCtl>,
    /// The `/metrics` source, for `debug_metrics` and `health_nodeStatus`.
    metrics: Option<Arc<dyn crate::observe::metrics::MetricsSource>>,
    /// `--metrics.readyz.maxheadage`, the stale-head rule `/readyz` and `health_nodeStatus` share.
    max_head_age: u64,
    /// The effective config by dotted key, secrets redacted (`debug_getConfigValue`).
    config: Arc<std::collections::BTreeMap<String, serde_json::Value>>,
    /// An `admin_verifyTrie` check is running.
    verifying: Arc<AtomicBool>,
    /// An `admin_exportHistory` / `admin_exportEraHistory` or import task is running.
    exporting: Arc<AtomicBool>,
    importing: Arc<AtomicBool>,
    /// The era1 file name's network (`mainnet`, `sepolia`, ...).
    era_network: &'static str,
    /// `admin_quit` requests the node's clean stop here ([`crate::Node::finished`]: `run_with`
    /// then stops every service in order, as on SIGTERM, and the process exits 0).
    quit: crate::Shutdown,
    /// An `admin_quit` has been accepted: later calls answer the same and start nothing.
    quitting: Arc<AtomicBool>,
}

/// `admin_quit` refuses while a producer's next own turn or epoch switch is closer than this
/// (`xone exit --min-idle`'s default) unless forced: a stop there can cost its block or vote.
pub(crate) const QUIT_MIN_IDLE_SECS: u64 = 30;

/// The class of the address an `admin_quit` came from, as the log names it: `ipc` for the local
/// socket, else `loopback`, `private` (the rest of geth `netutil.IsLAN`, [`super::net::is_lan`]:
/// private, link-local, unique-local) or `public`; `unknown` without an address. The address
/// itself is not logged.
pub(crate) fn addr_class(transport: &str, client: Option<std::net::IpAddr>) -> &'static str {
    match (transport, client.map(|ip| ip.to_canonical())) {
        ("ipc", _) => "ipc",
        (_, None) => "unknown",
        (_, Some(ip)) if ip.is_loopback() => "loopback",
        (_, Some(ip)) if super::net::is_lan(ip) => "private",
        (_, Some(_)) => "public",
    }
}

/// Why `admin_quit` refuses to stop now, or `None`: a validator inside its signing window
/// (`xone_restartWindow` `idleSeconds` below [`QUIT_MIN_IDLE_SECS`]) without `force`.
pub(crate) fn quit_refusal(w: &RestartWindowInfo, force: bool) -> Option<String> {
    (!force && w.validator && w.idle_seconds < QUIT_MIN_IDLE_SECS).then(|| {
        format!(
            "the producer is in its signing window: its next own turn or epoch switch is in {} s \
             (under {QUIT_MIN_IDLE_SECS} s); retry later or call admin_quit with force=true",
            w.idle_seconds
        )
    })
}

/// Clears a job's running flag when the job thread ends, by a panic too.
struct Release(Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Runs one history task of its kind on a named thread; `flag` is held while it runs. The result
/// goes to the node log, as Nethermind's admin era tasks do.
fn spawn_task(
    flag: &Arc<AtomicBool>,
    kind: &'static str,
    thread: &str,
    f: impl FnOnce() -> Result<String, String> + Send + 'static,
) -> Result<(), RpcError> {
    if flag.swap(true, Ordering::SeqCst) {
        return Err(RpcError::server(format!(
            "An {kind} job is already running."
        )));
    }
    let held = Release(flag.clone());
    std::thread::Builder::new()
        .name(thread.into())
        .spawn(move || {
            let _held = held;
            match f() {
                Ok(s) => eprintln!("{kind} history: {s}"),
                Err(e) => eprintln!("{kind} history error: {e}"),
            }
        })
        .map(|_| ())
        .map_err(|e| {
            flag.store(false, Ordering::SeqCst);
            RpcError::internal(e.to_string())
        })
}

impl RpcNet {
    /// A path from an admin call: relative paths are under the datadir, as `admin_exportChain`.
    fn datadir_path(&self, p: &str) -> PathBuf {
        let p = PathBuf::from(p);
        if p.is_absolute() {
            p
        } else {
            self.core.dir.join(p)
        }
    }
}

impl NetApi for RpcNet {
    fn pause_block_processing(&self, on: bool) -> Result<bool, RpcError> {
        self.mining.set_processing_paused(on);
        Ok(self.mining.processing_paused())
    }
    fn block_processing_paused(&self) -> Result<bool, RpcError> {
        Ok(self.mining.processing_paused())
    }
    /// The root is recomputed under the store's read lock, which an import's commit waits for, so
    /// the check only starts while block processing is paused.
    fn export_history(&self, dir: &str, from: u64, to: u64) -> Result<String, RpcError> {
        crate::era_history::ethereum_only(&self.core).map_err(RpcError::server)?;
        let head = self.core.head().0;
        let to = if to == 0 { head } else { to };
        if from > to || to > head {
            return Err(RpcError::invalid_params(format!(
                "export range {from}..={to} is not within 0..={head}"
            )));
        }
        let dir = self.datadir_path(dir);
        let (core, network) = (self.core.clone(), self.era_network);
        spawn_task(&self.exporting, "export", "era-export", move || {
            crate::era_history::export(&core, network, &dir, from, to).map(|n| {
                format!(
                    "exported {from}..={to} as {n} era1 files to {}",
                    dir.display()
                )
            })
        })?;
        Ok("Started export task".to_string())
    }
    fn import_history(
        &self,
        dir: &str,
        from: u64,
        to: u64,
        accumulators: Option<&str>,
    ) -> Result<String, RpcError> {
        crate::era_history::ethereum_only(&self.core).map_err(RpcError::server)?;
        if self.peer_count() > 0 {
            return Err(RpcError::server(
                "admin_importHistory is refused while this node follows the network",
            ));
        }
        if to != 0 && from > to {
            return Err(RpcError::invalid_params(format!(
                "import range {from}..={to} is empty"
            )));
        }
        let files =
            crate::era_history::local_files(&self.datadir_path(dir)).map_err(RpcError::server)?;
        let known = accumulators
            .map(|a| crate::era_history::accumulators(&self.datadir_path(a)))
            .transpose()
            .map_err(RpcError::server)?;
        let core = self.core.clone();
        spawn_task(&self.importing, "import", "era-import", move || {
            crate::era_history::import(&core, &files, known.as_deref(), from, to).map(|d| {
                let (n, hash) = core.head();
                format!(
                    "verified {} era1 files, imported {} blocks, head {n} {hash}",
                    d.files, d.blocks
                )
            })
        })?;
        Ok("Started import task".to_string())
    }
    fn export_era_history(&self, dir: &str, from: u64, to: u64) -> Result<String, RpcError> {
        crate::era_history::ethereum_only(&self.core).map_err(RpcError::server)?;
        let head = self.core.head().0;
        let to = if to == 0 { head } else { to };
        if from > to || to > head {
            return Err(RpcError::invalid_params(format!(
                "export range {from}..={to} is not within 0..={head}"
            )));
        }
        let dir = self.datadir_path(dir);
        let (core, network) = (self.core.clone(), self.era_network);
        spawn_task(&self.exporting, "export", "erae-export", move || {
            crate::era_history::export_erae(&core, network, &dir, from, to).map(|n| {
                format!(
                    "exported {from}..={to} as {n} EraE files to {}",
                    dir.display()
                )
            })
        })?;
        Ok("Started export task".to_string())
    }
    fn import_era_history(
        &self,
        dir: &str,
        from: u64,
        to: u64,
        checksums: Option<&str>,
    ) -> Result<String, RpcError> {
        crate::era_history::ethereum_only(&self.core).map_err(RpcError::server)?;
        if self.peer_count() > 0 {
            return Err(RpcError::server(
                "admin_importEraHistory is refused while this node follows the network",
            ));
        }
        if to != 0 && from > to {
            return Err(RpcError::invalid_params(format!(
                "import range {from}..={to} is empty"
            )));
        }
        let files = crate::era_history::local_erae_files(&self.datadir_path(dir))
            .map_err(RpcError::server)?;
        let sums = checksums
            .map(|a| {
                std::fs::read_to_string(self.datadir_path(a))
                    .map_err(|e| RpcError::server(e.to_string()))
            })
            .transpose()?;
        let core = self.core.clone();
        spawn_task(&self.importing, "import", "erae-import", move || {
            crate::era_history::import_erae(&core, &files, sums.as_deref(), from, to).map(|d| {
                let (n, hash) = core.head();
                format!(
                    "verified {} EraE files, imported {} blocks, head {n} {hash}",
                    d.files, d.blocks
                )
            })
        })?;
        Ok("Started import task".to_string())
    }
    fn verify_trie(&self, hash: B256, number: u64, root: B256) -> Result<String, RpcError> {
        if !self.mining.processing_paused() {
            return Err(RpcError::server(
                "Unable to start verify trie. Pause block processing first (admin_pauseBlockProcessing): the check holds the store for its whole run.",
            ));
        }
        if self.verifying.swap(true, Ordering::SeqCst) {
            return Err(RpcError::server(
                "Unable to start verify trie. Verify trie already running.",
            ));
        }
        let (core, flag) = (self.core.clone(), Release(self.verifying.clone()));
        let spawned = std::thread::Builder::new()
            .name("verify-trie".into())
            .spawn(move || {
                let _flag = flag;
                let started = Instant::now();
                match core.chain.with_store(|s| s.state_root_of_block(hash)) {
                    Ok(r) if r == root => eprintln!(
                        "verify trie: block {number} {hash:#x}: state root {root:#x} matches ({:?})",
                        started.elapsed()
                    ),
                    Ok(r) => eprintln!(
                        "verify trie: block {number} {hash:#x}: MISMATCH: header {root:#x}, computed {r:#x}"
                    ),
                    Err(e) => eprintln!("verify trie: block {number} {hash:#x}: {e:?}"),
                }
            });
        if let Err(e) = spawned {
            self.verifying.store(false, Ordering::SeqCst);
            return Err(RpcError::internal(e.to_string()));
        }
        Ok("Starting.".to_string())
    }
    fn config_value(&self, key: &str) -> Result<Option<serde_json::Value>, RpcError> {
        Ok(self
            .config
            .get(key)
            .or_else(|| self.config.get(&key.to_ascii_lowercase()))
            .cloned())
    }
    fn set_log_verbosity(&self, level: u8) -> Result<(), RpcError> {
        let l = crate::observe::logs::installed()
            .ok_or_else(|| RpcError::server("the node has no log layer installed"))?;
        l.set_verbosity(level).map_err(RpcError::invalid_params)
    }
    fn set_log_vmodule(&self, pattern: &str) -> Result<(), RpcError> {
        let l = crate::observe::logs::installed()
            .ok_or_else(|| RpcError::server("the node has no log layer installed"))?;
        l.set_vmodule(pattern).map_err(RpcError::invalid_params)
    }
    fn log_levels(&self) -> Result<(u8, Vec<(String, u8)>), RpcError> {
        let l = crate::observe::logs::installed()
            .ok_or_else(|| RpcError::server("the node has no log layer installed"))?;
        Ok(l.snapshot())
    }
    fn set_gas_floor(&self, floor: u64) -> Result<u64, RpcError> {
        self.gas.set_floor(floor).map_err(RpcError::invalid_params)
    }
    fn set_gas_ceil(&self, ceil: u64) -> Result<u64, RpcError> {
        self.gas.set_ceil(ceil).map_err(RpcError::invalid_params)
    }
    fn miner_start(&self) -> Result<bool, RpcError> {
        // a key disabled through the key manager never resumes production
        if let Some(a) = self.mining.signer() {
            crate::keyman::refuse_disabled(crate::keyman::datadir_of(&self.core.dir), a)
                .map_err(RpcError::invalid_params)?;
        }
        self.mining.start().map_err(RpcError::invalid_params)
    }
    fn miner_stop(&self) -> Result<bool, RpcError> {
        self.mining.stop().map_err(RpcError::invalid_params)
    }

    fn list_validator_keys(&self) -> Result<Vec<ValidatorKeyInfo>, RpcError> {
        crate::keyman::list(crate::keyman::datadir_of(&self.core.dir))
            .map(|v| v.into_iter().map(key_info).collect())
            .map_err(RpcError::server)
    }
    fn import_validator_key(
        &self,
        file: &str,
        password_file: &str,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        let _ = self.mining.stop();
        crate::keyman::import(
            crate::keyman::datadir_of(&self.core.dir),
            Path::new(file),
            Path::new(password_file),
        )
        .map(key_info)
        .map_err(RpcError::server)
    }
    fn disable_validator_key(
        &self,
        address: alloy_primitives::Address,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        let _ = self.mining.stop();
        crate::keyman::disable(crate::keyman::datadir_of(&self.core.dir), address)
            .map(key_info)
            .map_err(RpcError::server)
    }
    fn enable_validator_key(
        &self,
        address: alloy_primitives::Address,
        force: bool,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        crate::keyman::enable(crate::keyman::datadir_of(&self.core.dir), address, force)
            .map(key_info)
            .map_err(RpcError::server)
    }
    fn rotate_validator_key(
        &self,
        file: &str,
        password_file: &str,
    ) -> Result<ValidatorKeyInfo, RpcError> {
        let _ = self.mining.stop();
        crate::keyman::rotate(
            crate::keyman::datadir_of(&self.core.dir),
            Path::new(file),
            Path::new(password_file),
        )
        .map(key_info)
        .map_err(RpcError::server)
    }
    fn set_signer(
        &self,
        source: &str,
        password_or_file: Option<&str>,
        handover: Option<u64>,
    ) -> Result<SignerSwapInfo, RpcError> {
        let out = self
            .mining
            .set_signer(
                source.to_owned(),
                password_or_file.map(str::to_owned),
                handover,
            )
            .map_err(RpcError::server)?;
        Ok(SignerSwapInfo {
            active: out.active,
            signer: out.signer,
            previous_signer: out.previous_signer,
            quiet_window: out.quiet_window,
        })
    }
    fn clear_signer(&self) -> Result<SignerSwapInfo, RpcError> {
        let out = self.mining.clear_signer().map_err(RpcError::server)?;
        Ok(SignerSwapInfo {
            active: out.active,
            signer: out.signer,
            previous_signer: out.previous_signer,
            quiet_window: out.quiet_window,
        })
    }
    fn restart_window(&self) -> Result<RestartWindowInfo, RpcError> {
        let (head, round, parent_creator, mns) = {
            let h = self.core.hist.read();
            let head = h.tip().header.clone();
            let v2 = self.core.chain.is_v2(head.number);
            let round = if v2 {
                head.extra_fields_v2().ok().map(|f| f.round)
            } else {
                None
            };
            let creator = xone_primitives::ecrecover(&head.seal_hash(), &head.validator).ok();
            let mns = if v2 {
                h.switch_of(head.number)
                    .map(|w| h.switch_masternodes(w))
                    .unwrap_or_default()
            } else {
                let epoch = self.core.spec.xdpos.epoch;
                let cp = if epoch == 0 {
                    0
                } else {
                    head.number - head.number % epoch
                };
                h.header_at(cp)
                    .and_then(|s| masternodes_of(&s.extra_data).ok())
                    .unwrap_or_default()
            };
            (head, round, creator, mns)
        };
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(head.timestamp, |d| d.as_secs());
        let w = xone_builder::producer::schedule::restart_window(
            self.mining.coinbase(),
            head.number,
            head.timestamp,
            round,
            parent_creator,
            &mns,
            self.core.spec.xdpos.epoch,
            self.core.spec.xdpos.period,
            now_s,
        );
        Ok(RestartWindowInfo {
            pid: std::process::id(),
            validator: w.validator,
            signer: w.signer,
            head_number: w.head_number,
            current_round: w.current_round,
            next_own_turn: w.next_own_turn,
            next_own_turn_seconds: w.next_own_turn_seconds,
            next_epoch_switch: w.next_epoch_switch,
            next_epoch_switch_seconds: w.next_epoch_switch_seconds,
            idle_seconds: w.idle_seconds,
        })
    }
    fn quit(&self, force: bool, caller: &xone_rpc::api::QuitCaller) -> Result<String, RpcError> {
        const STOPPING: &str = "stopping";
        if self.quitting.load(Ordering::SeqCst) {
            return Ok(STOPPING.into());
        }
        if let Some(why) = quit_refusal(&self.restart_window()?, force) {
            return Err(RpcError::server(why));
        }
        if self.quitting.swap(true, Ordering::SeqCst) {
            return Ok(STOPPING.into());
        }
        tracing::warn!(
            target: "rpc",
            transport = caller.transport,
            authenticated = caller.authenticated,
            remote = addr_class(caller.transport, caller.client),
            force,
            "admin_quit: stopping the node as on SIGTERM once the reply is written"
        );
        // the transport runs this once it has written and flushed the reply (the whole batch
        // reply when admin_quit is in a batch)
        let quit = self.quit.clone();
        xone_rpc::server::after_reply(move || {
            quit.request();
        });
        Ok(STOPPING.into())
    }
    fn start_network(&self) -> Result<bool, RpcError> {
        self.net.start_network().map_err(RpcError::server)
    }
    fn stop_network(&self) -> Result<bool, RpcError> {
        self.net.stop_network().map_err(RpcError::server)
    }
    fn drop_non_reserved(&self) -> Result<u64, RpcError> {
        Ok(self.net.peers.drop_non_reserved() as u64)
    }
    fn accept_non_reserved(&self) -> Result<bool, RpcError> {
        self.net.peers.accept_non_reserved();
        Ok(true)
    }
    fn client_version(&self) -> String {
        self.net.name.clone()
    }
    fn datadir(&self) -> Result<String, RpcError> {
        Ok(self.core.dir.display().to_string())
    }
    fn network_id(&self) -> u64 {
        self.net.network_id
    }
    fn peer_count(&self) -> usize {
        self.net.peers.peer_count()
    }
    fn listening(&self) -> bool {
        // no listener runs with `--maxpeers 0` or after admin_stopNetwork
        self.net.online()
    }
    fn node_info(&self) -> NodeInfo {
        NodeInfo {
            id: alloy_primitives::hex::encode(self.net.id),
            name: self.net.name.clone(),
            enode: self
                .net
                .enode
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            enr: self
                .net
                .enr
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            ip: self
                .net
                .listen
                .rsplit_once(':')
                .map_or_else(String::new, |(i, _)| i.to_owned()),
            listen_addr: self.net.listen.clone(),
            network: self.net.network_id,
            genesis: self.net.genesis,
            head: self.core.head().1,
            listener_port: self
                .net
                .listener_port
                .load(std::sync::atomic::Ordering::Relaxed),
            discovery_port: self
                .net
                .discovery_port
                .load(std::sync::atomic::Ordering::Relaxed),
            // XDC peers speak eth/101 first; an Ethereum network the public set
            eth_version: if self.core.spec.ethereum_rules {
                xone_net::eth::PUBLIC_VERSIONS[0]
            } else {
                xone_net::eth::default_versions()[0]
            },
        }
    }
    fn peers(&self) -> Vec<PeerInfo> {
        self.net
            .peers
            .snapshot()
            .into_iter()
            .map(peer_info)
            .collect()
    }
    fn rpc_endpoints(&self) -> (Option<String>, Option<String>) {
        self.listeners.rpc_urls()
    }
    fn add_peer(&self, enode: &str, trusted: bool) -> Result<bool, RpcError> {
        let e: Enode = enode
            .parse()
            .map_err(|e: crate::enode::EnodeError| RpcError::invalid_params(e.to_string()))?;
        self.net.add_peer(&e, trusted).map_err(RpcError::server)?;
        Ok(true)
    }
    fn ban_peer(&self, who: &str) -> Result<bool, RpcError> {
        self.net.ban(who).map_err(RpcError::invalid_params)
    }
    fn set_max_peers(&self, n: u64) -> Result<bool, RpcError> {
        self.net.set_max_peers(n).map_err(RpcError::invalid_params)
    }
    fn max_peers(&self) -> Result<u64, RpcError> {
        Ok(self.net.max_peers() as u64)
    }
    fn unban_peer(&self, who: &str) -> Result<bool, RpcError> {
        self.net.unban(who).map_err(RpcError::invalid_params)
    }
    fn banned_peers(&self) -> Vec<BannedPeer> {
        self.net
            .banned()
            .into_iter()
            .map(|b| BannedPeer {
                id: b.id,
                source: b.source.to_owned(),
                since: b.since,
            })
            .collect()
    }
    fn initial_sync_done(&self) -> Option<bool> {
        self.metrics
            .as_ref()
            .map(|m| !m.snapshot().initial_sync_pending)
    }
    fn not_ready_reasons(&self) -> Option<Vec<String>> {
        self.metrics.as_ref().map(|m| {
            m.snapshot()
                .not_ready_reasons(self.max_head_age)
                .into_iter()
                .map(str::to_owned)
                .collect()
        })
    }
    fn metrics_text(&self) -> Option<String> {
        self.metrics
            .as_ref()
            .map(|m| crate::observe::metrics::encode(&m.snapshot()))
    }
    fn discovery_v4_table(&self) -> Result<serde_json::Value, RpcError> {
        if self
            .net
            .discovery_port
            .load(std::sync::atomic::Ordering::Relaxed)
            == 0
        {
            return Err(RpcError::server("discovery is not running"));
        }
        let t = self
            .net
            .disc_table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let node = |n: &xone_net::discv4::Node, pong: u64, fails: u8| {
            let ip = match n.addr.ip() {
                std::net::IpAddr::V6(a) => format!("[{a}]"),
                a => a.to_string(),
            };
            let disc = n.addr.port();
            let mut enode = format!(
                "enode://{}@{ip}:{}",
                alloy_primitives::hex::encode(n.id),
                n.tcp
            );
            if disc != n.tcp {
                enode.push_str(&format!("?discport={disc}"));
            }
            serde_json::json!({"node": enode, "lastPong": pong, "failedChecks": fails, "live": fails == 0})
        };
        Ok(serde_json::Value::Array(
            t.iter()
                .map(|b| {
                    serde_json::Value::Array(b.iter().map(|(n, p, f)| node(n, *p, *f)).collect())
                })
                .collect(),
        ))
    }
    fn nodes_allowlist(&self) -> Result<Vec<String>, RpcError> {
        self.net.nodes_allowlist().map_err(RpcError::server)
    }
    fn reload_nodes_allowlist(&self) -> Option<Result<(), String>> {
        self.net.nodes_allowlist().ok()?;
        Some(self.net.reload_allowlist().map(|_| ()))
    }
    fn add_nodes_to_allowlist(&self, nodes: &[String]) -> Result<Vec<String>, RpcError> {
        self.net
            .add_nodes_to_allowlist(nodes)
            .map_err(RpcError::server)
    }
    fn remove_nodes_from_allowlist(&self, nodes: &[String]) -> Result<Vec<String>, RpcError> {
        self.net
            .remove_nodes_from_allowlist(nodes)
            .map_err(RpcError::server)
    }
    fn remove_peer(&self, enode: &str, trusted: bool) -> Result<bool, RpcError> {
        let e: Enode = enode
            .parse()
            .map_err(|e: crate::enode::EnodeError| RpcError::invalid_params(e.to_string()))?;
        self.net
            .remove_peer(&e, trusted)
            .map_err(RpcError::server)?;
        Ok(true)
    }
    fn start_http(
        &self,
        host: Option<String>,
        port: Option<u16>,
        cors: Option<String>,
        apis: Option<String>,
        vhosts: Option<String>,
    ) -> Result<bool, RpcError> {
        self.listeners.start_http(host, port, cors, apis, vhosts)
    }
    fn stop_http(&self) -> Result<bool, RpcError> {
        Ok(self.listeners.stop_kind("http"))
    }
    fn start_ws(
        &self,
        host: Option<String>,
        port: Option<u16>,
        origins: Option<String>,
        apis: Option<String>,
    ) -> Result<bool, RpcError> {
        self.listeners.start_ws(host, port, origins, apis)
    }
    fn stop_ws(&self) -> Result<bool, RpcError> {
        Ok(self.listeners.stop_kind("ws"))
    }
    fn export_chain(
        &self,
        path: &str,
        first: Option<u64>,
        last: Option<u64>,
    ) -> Result<bool, RpcError> {
        let mut path = PathBuf::from(path);
        if !path.is_absolute() {
            path = self.core.dir.join(path);
        }
        let (head, _) = self.core.head();
        let first = first.unwrap_or(0);
        let last = last.unwrap_or(head);
        let mut f = File::create(&path)
            .map_err(|e| RpcError::server(format!("export {}: {e}", path.display())))?;
        // the store read lock is held for one chunk at a time, so an import commit waits for one
        // chunk and not for the whole export; the parent link is checked across chunks
        const CHUNK: u64 = 256;
        let mut parent = None;
        let mut from = first;
        loop {
            let to = last.min(from.saturating_add(CHUNK - 1));
            self.core
                .chain
                .with_store(|s| export::export_linked(s, from, to, &mut parent, &mut f))
                .map_err(|e| RpcError::server(e.to_string()))?;
            if to >= last {
                return Ok(true);
            }
            from = to + 1;
        }
    }
    fn import_chain(&self, path: &str) -> Result<bool, RpcError> {
        if self.peer_count() > 0 {
            return Err(RpcError::server(
                "admin_importChain is refused while this node follows the network",
            ));
        }
        let mut path = PathBuf::from(path);
        if !path.is_absolute() {
            path = self.core.dir.join(path);
        }
        let f = File::open(&path)
            .map_err(|e| RpcError::server(format!("import {}: {e}", path.display())))?;
        let mut src = FileSource::new(f);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        while let Some((header, body)) = src
            .next_decoded()
            .map_err(|e| RpcError::server(e.to_string()))?
        {
            if header.number == 0 {
                continue;
            }
            match self.core.import(header, body, now) {
                Ok(Outcome::Known) => {}
                Ok(_) => {}
                Err(e) => return Err(RpcError::server(e.to_string())),
            }
        }
        Ok(true)
    }
    fn emit_peer_event(&self, kind: &str, peer: &str) {
        let ev = serde_json::json!({"type": kind, "peer": peer});
        for h in self
            .core
            .hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            h.publish_peer(&ev);
        }
    }
}

struct RpcConsensus {
    core: Arc<Core>,
    bft_pool: std::sync::Arc<super::producer::BftPool>,
}

impl RpcConsensus {
    fn number_of(&self, hash: B256) -> Result<u64, RpcError> {
        self.core
            .hist
            .read()
            .number_of(hash)
            .ok_or_else(|| RpcError::server("unknown block"))
    }
    fn is_v2(&self, n: u64) -> bool {
        self.core.spec.xdpos.is_v2(n)
    }
}

impl ConsensusApi for RpcConsensus {
    #[cfg(feature = "pq-devnet")]
    fn pq_epoch_proof(&self, epoch: Option<u64>) -> Option<xone_rpc::api::PqEpochProofView> {
        let map = self
            .core
            .pq_epoch_proofs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match epoch {
            Some(e) => map.get(&e).cloned(),
            None => map.values().next_back().cloned(),
        }
    }

    fn reward_by_hash(&self, hash: B256) -> Option<serde_json::Value> {
        let n = self.number_of(hash).ok()?;
        let row = self
            .core
            .chain
            .with_store(|s| s.consensus(xone_db::mdbx::T::Rewards, n))?;
        // a row of a displaced block of the same height is not this hash's
        serde_json::from_slice(row.strip_prefix(hash.as_slice())?).ok()
    }
    fn reward_rows(&self, begin: u64, end: u64) -> Result<Vec<(u64, serde_json::Value)>, RpcError> {
        use xone_db::mdbx::T;
        // an empty table is a node without `--store-reward`, or one that has stored nothing yet
        let store = |from, to| {
            self.core
                .chain
                .with_store(|s| s.consensus_range(T::Rewards, from, to))
                .map_err(|e| RpcError::server(e.to_string()))
        };
        // `consensus_range(0, 0)` reads row 0 and the first row past it: at most two rows, empty only
        // when the table is (`(0, u64::MAX)` read the whole table)
        if store(0, 0)?.is_empty() {
            return Err(RpcError::server(
                "reward folder not configured; start node with --store-reward to enable reward history",
            ));
        }
        let rows = store(begin, end)?;
        let mut out = Vec::new();
        for (n, row) in rows {
            let (Some(h), Some(json)) = (row.get(..32), row.get(32..)) else {
                continue;
            };
            // the reward of a chain that was rolled back names a block that is gone: skipped
            let Ok(number) = self.number_of(B256::from_slice(h)) else {
                continue;
            };
            if number != n {
                return Err(RpcError::server("reward file block number mismatch"));
            }
            if let Ok(v) = serde_json::from_slice(json) {
                out.push((n, v));
            }
        }
        Ok(out)
    }
    fn snapshot(&self, hash: B256) -> Result<Snapshot, RpcError> {
        let n = self.number_of(hash)?;
        if self.is_v2(n) {
            return Err(RpcError::server("not supported in the v2 consensus"));
        }
        self.core
            .hist
            .read()
            .snaps
            .get(&n)
            .cloned()
            .ok_or_else(|| RpcError::server(format!("the snapshot of block {n} is not held")))
    }
    fn masternodes(&self, hash: B256) -> Result<Vec<Address>, RpcError> {
        let n = self.number_of(hash)?;
        let h = self.core.hist.read();
        if self.is_v2(n) {
            let w = h
                .switch_of(n)
                .ok_or_else(|| RpcError::server("no epoch switch"))?;
            return Ok(h.switch_masternodes(w));
        }
        // an Ethereum-rules chain has no epoch (0): an error, not a division by zero
        let cp = n - n
            .checked_rem(self.core.spec.xdpos.epoch)
            .ok_or_else(|| RpcError::server("not an XDPoS chain"))?;
        let s = h
            .header_at(cp)
            .ok_or_else(|| RpcError::server("no checkpoint header"))?;
        masternodes_of(&s.extra_data).map_err(|e| RpcError::server(e.to_string()))
    }
    fn round(&self, hash: B256) -> Result<u64, RpcError> {
        let h = self.core.hist.read();
        let s = h
            .header_by_hash(hash)
            .ok_or_else(|| RpcError::server("unknown block"))?;
        s.extra_fields_v2()
            .map(|f| f.round)
            .map_err(|e| RpcError::server(e.to_string()))
    }
    fn penalties(&self, hash: B256) -> Result<Vec<Address>, RpcError> {
        let n = self.number_of(hash)?;
        let h = self.core.hist.read();
        let w = h
            .switch_of(n)
            .ok_or_else(|| RpcError::server("no epoch switch"))?;
        Ok(h.switch_pen(w))
    }
    fn standbynodes(&self, hash: B256) -> Result<Vec<Address>, RpcError> {
        let n = self.number_of(hash)?;
        let h = self.core.hist.read();
        let w = h
            .switch_of(n)
            .ok_or_else(|| RpcError::server("no epoch switch"))?;
        let pool = h
            .pool(w.number)
            .map_err(|e| RpcError::server(e.to_string()))?;
        Ok(gap_snapshot::standby(
            &pool.candidates,
            &h.switch_masternodes(w),
            &addresses(
                &h.header_at(w.number)
                    .ok_or_else(|| RpcError::server("no switch header"))?
                    .penalties,
            ),
        ))
    }
    fn epoch_info(&self, epoch: u64) -> Result<EpochInfo, RpcError> {
        use super::hist::EpochLookup;
        match self.core.hist.read().epoch_lookup(epoch) {
            EpochLookup::Found(w, next) => Ok(EpochInfo {
                hash: w.hash,
                round: w.round,
                first_block: w.number,
                last_block: next.map(|n| n - 1),
            }),
            // below the first known epoch the history is pruned or not backfilled yet (not "not found")
            EpochLookup::Pruned => Err(RpcError::new(4444, "Pruned history unavailable")),
            // geth-XDC engine_v2/utils.go:454
            EpochLookup::Above(cur) => Err(RpcError::server(format!(
                "input epoch number > current epoch number, targetEpochNum:{epoch}, epochNum:{cur}"
            ))),
            EpochLookup::Missing => Err(RpcError::server("epoch not found")),
        }
    }
    fn epoch_switches_between(&self, begin: B256, end: B256) -> Result<Vec<u64>, RpcError> {
        let (b, e) = (self.number_of(begin)?, self.number_of(end)?);
        Ok(self.core.hist.read().switch_numbers_between(b, e))
    }
    /// geth `EngineV2.CalculateMissingRounds` (`engine_v2/utils.go:306-361`): from the block back to
    /// its epoch switch, each round skipped between a parent and its child is charged to the leader
    /// of that round, `masternodes[round % Epoch % len]`.
    fn missed_rounds(&self, hash: B256) -> Result<MissedRounds, RpcError> {
        let n = self.number_of(hash)?;
        let h = self.core.hist.read();
        let w = h
            .switch_of(n)
            .ok_or_else(|| RpcError::server("no epoch switch"))?;
        let masternodes = h.switch_masternodes(w);
        if masternodes.is_empty() {
            return Err(RpcError::server(format!(
                "masternodes is empty in CalculateMissingRounds, number = {n}, hash {hash:#x}"
            )));
        }
        let epoch = self.core.spec.xdpos.epoch;
        let round_of = |x: &xone_primitives::Header| {
            x.extra_fields_v2()
                .map(|f| f.round)
                .map_err(|e| RpcError::server(e.to_string()))
        };
        let mut missed = Vec::new();
        let (mut cur_hash, mut cur) = (
            hash,
            h.header_by_hash(hash)
                .ok_or_else(|| RpcError::server("unknown block"))?,
        );
        while cur.number > w.number {
            let parent_hash = cur.parent_hash;
            let parent = h.header_by_hash(parent_hash).ok_or_else(|| {
                RpcError::server(format!("fail to get header by hash {parent_hash:#x}: "))
            })?;
            let (pr, cr) = (round_of(&parent)?, round_of(&cur)?);
            for (r, miner) in skipped_leaders(pr, cr, epoch, &masternodes) {
                missed.push(MissedRound {
                    round: r,
                    miner,
                    current_hash: cur_hash,
                    current_number: cur.number,
                    parent_hash,
                    parent_number: parent.number,
                });
            }
            (cur_hash, cur) = (parent_hash, parent);
        }
        Ok(MissedRounds {
            epoch_round: w.round,
            epoch_block_number: w.number,
            missed,
        })
    }
    fn latest_pool_status(&self) -> (u64, u64, u64) {
        self.bft_pool.snapshot()
    }
    fn evidence(&self, from_round: u64) -> Vec<serde_json::Value> {
        self.core.evidence.list(from_round)
    }
    fn validator_liveness(&self) -> Vec<LivenessSight> {
        self.bft_pool
            .liveness()
            .into_iter()
            .map(|o| LivenessSight {
                address: o.address,
                message: o.message.to_string(),
                round: o.round,
                source: o.source.to_string(),
            })
            .collect()
    }
}

/// The rounds strictly between a parent's and its child's round, each with its leader
/// `masternodes[round % epoch % len]` (geth `CalculateMissingRounds`).
fn skipped_leaders(
    parent_round: u64,
    round: u64,
    epoch: u64,
    masternodes: &[Address],
) -> Vec<(u64, Address)> {
    let (epoch, len) = (
        epoch.max(1),
        u64::try_from(masternodes.len()).unwrap_or(u64::MAX).max(1),
    );
    (parent_round.saturating_add(1)..round)
        .filter_map(|r| {
            let i = usize::try_from(r % epoch % len).ok()?;
            masternodes.get(i).map(|a| (r, *a))
        })
        .collect()
}

#[cfg(test)]
mod skipped_leader_tests {
    use super::*;

    #[test]
    fn each_skipped_round_is_charged_to_its_leader() {
        let m: Vec<Address> = (1..=3u8).map(Address::with_last_byte).collect();
        assert!(skipped_leaders(5, 6, 900, &m).is_empty());
        assert_eq!(
            skipped_leaders(5, 9, 900, &m),
            vec![(6, m[0]), (7, m[1]), (8, m[2])]
        );
        // The index wraps by the epoch first: round 901 is index 1 of epoch 900.
        assert_eq!(skipped_leaders(900, 902, 900, &m), vec![(901, m[1])]);
        assert!(skipped_leaders(5, 9, 900, &[]).is_empty());
    }
}

fn key_info(k: crate::keyman::KeyInfo) -> ValidatorKeyInfo {
    ValidatorKeyInfo {
        address: k.address,
        file: k.file,
        enabled: k.enabled,
        has_safety: k.has_safety,
    }
}

/// geth `node.engineAPIBodyLimit`: the request and response size the Engine API port accepts.
const ENGINE_BODY_BYTES: usize = 128 << 20;

/// A warning when the socket's directory is group- or other-writable without the sticky bit. The
/// socket mode (0600) controls `connect`, not rename or unlink: in such a directory another local
/// user can move the socket away and put their own in its place.
fn ipc_parent_warning(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mode = std::fs::metadata(parent).ok()?.permissions().mode();
    (mode & 0o022 != 0 && mode & 0o1000 == 0).then(|| {
        format!(
            "{}: directory {} is group- or other-writable (mode {:o}) without the sticky bit; \
             another local user could replace the socket. Use a directory only the node user can write.",
            path.display(),
            parent.display(),
            mode & 0o7777
        )
    })
}

/// Connections the engine IPC socket takes. A consensus client needs one or two; with the 128 MiB
/// engine body cap each connection's frame buffer can reach that size, so the cap stays small.
const ENGINE_IPC_CONNECTIONS: usize = 4;

/// The Engine API limits, shared by the JWT port and the engine IPC socket. A consensus client is
/// a single trusted caller: the public bucket (burst 400, 2 in-flight C3) 429s Lighthouse during
/// newPayload/FCU bursts (Hoodi follow, 16 Nov 2026), and geth `node.engineAPIBodyLimit` (128 MiB)
/// takes a payload near the EIP-7934 block RLP limit, above the 5 MiB public body cap.
fn engine_limits(lim: &Limits) -> Limits {
    let mut e = lim.clone();
    e.bucket_burst = 1_000_000;
    e.bucket_per_sec = 1_000_000;
    e.global_bucket_burst = 1_000_000;
    e.global_bucket_per_sec = 1_000_000;
    e.class_concurrency = [usize::MAX >> 4, 1024, 256, 256];
    e.body_bytes = e.body_bytes.max(ENGINE_BODY_BYTES);
    e.response_bytes = e.response_bytes.max(ENGINE_BODY_BYTES);
    e.ipc_connections = e.ipc_connections.min(ENGINE_IPC_CONNECTIONS);
    e
}

fn limits(l: &NodeLimits, cache_mb: u32) -> Limits {
    let d = Limits::default();
    Limits {
        http_connections: l.rpc_http_connections as usize,
        http_waiting: l.rpc_http_waiting as usize,
        http_in_flight: l.rpc_http_in_flight as usize,
        ws_connections: l.rpc_ws_connections as usize,
        ipc_connections: l.rpc_ipc_connections as usize,
        body_bytes: usize::try_from(l.rpc_body_bytes).unwrap_or(d.body_bytes),
        batch_items: l.rpc_batch_items as usize,
        response_bytes: usize::try_from(l.rpc_response_bytes).unwrap_or(d.response_bytes),
        call_gas_cap: l.rpc_gas_cap,
        gpo: xone_rpc::server::GasOracle {
            blocks: usize::try_from(l.rpc_gpo_blocks).unwrap_or(20),
            percentile: usize::try_from(l.rpc_gpo_percentile).unwrap_or(60),
            max_price: u128::from(l.rpc_gpo_max_price),
            ignore_price: u128::from(l.rpc_gpo_ignore_price),
        },
        tx_fee_cap: l.rpc_tx_fee_cap,
        allow_unprotected_txs: l.rpc_allow_unprotected_txs,
        evm_timeout: std::time::Duration::from_millis(l.rpc_evm_timeout_ms),
        slow: (l.rpc_slow_ms > 0).then(|| std::time::Duration::from_millis(l.rpc_slow_ms)),
        logs_blocks: l.rpc_range_limit,
        logs_results: usize::try_from(l.rpc_logs_max_results).unwrap_or(d.logs_results),
        trace_items: usize::try_from(l.rpc_trace_max_items).unwrap_or(d.trace_items),
        // geth `--rpc.logquerylimit`: 0 = no cap.
        log_query_limit: match l.rpc_log_query_limit {
            0 => usize::MAX,
            n => usize::try_from(n).unwrap_or(d.log_query_limit),
        },
        filters_max: usize::try_from(l.rpc_filters_max).unwrap_or(d.filters_max),
        subs_per_conn: usize::try_from(l.rpc_subs_per_conn).unwrap_or(d.subs_per_conn),
        http_body_timeout: std::time::Duration::from_millis(l.rpc_http_read_timeout_ms),
        http_header_timeout: std::time::Duration::from_millis(l.rpc_http_read_header_timeout_ms),
        http_write_timeout: std::time::Duration::from_millis(l.rpc_http_write_timeout_ms),
        bucket_burst: l.rpc_bucket_burst,
        bucket_per_sec: l.rpc_bucket_rate,
        bucket_scope: if l.rpc_bucket_scope == "transport" {
            xone_rpc::server::BucketScope::Transport
        } else {
            xone_rpc::server::BucketScope::Client
        },
        global_bucket_burst: l.rpc_bucket_global_burst,
        global_bucket_per_sec: l.rpc_bucket_global_rate,
        class_concurrency: [
            d.class_concurrency[0],
            l.rpc_class_concurrency[0] as usize,
            l.rpc_class_concurrency[1] as usize,
            l.rpc_class_concurrency[2] as usize,
        ],
        receipt_cache_bytes: xone_rpc::receipt_cache::cache_bytes_for(cache_mb),
        ..d
    }
}

/// The receipt cache and the fee cache that every listener shares (`--cache` is spent once).
type RpcCaches = (
    Arc<std::sync::Mutex<xone_rpc::receipt_cache::ReceiptCache>>,
    Arc<std::sync::Mutex<xone_rpc::fee_cache::FeeCache>>,
);

/// The one handle of a fresh listener. A shared handle is an error: the registry, the JWT and the
/// vhost policy would not apply and the listener would serve the default registry (admin, debug).
fn sole_handle<T>(rpc: &mut Arc<T>) -> Result<&mut T, String> {
    Arc::get_mut(rpc).ok_or_else(|| "rpc: listener handle already shared".to_string())
}

/// An `Rpc` that serves only `namespaces` (geth `--http.api`) and checks `Host` against `vhosts` and
/// `Origin` against `origins`. An unknown namespace is a startup error.
#[allow(
    clippy::too_many_arguments,
    reason = "the backend, the limits, the namespaces, the host and origin lists and the transport switches of one listener; a struct would be a redesign of the listener setup"
)]
fn rpc_for(
    be: &Backend,
    lim: &Limits,
    namespaces: &[String],
    policy: Policy,
    (transport, recorder): (&'static str, &Option<Arc<xone_rpc::record::Recorder>>),
    dev: Option<&Arc<crate::devctl::DevControl>>,
    methods: &Arc<xone_rpc::method_stats::MethodStats>,
    caches: &RpcCaches,
    graphql: bool,
) -> Result<Arc<Rpc>, String> {
    // an installed extension namespace is served where the list names it
    let (builtin, extensions) = crate::exex::split_namespaces(namespaces);
    let mut reg = registry(&builtin).map_err(|e| e.to_string())?;
    if !extensions.is_empty() {
        for e in &extensions {
            crate::exex::apply_rpc_extension(&mut reg, e)?;
        }
        xone_rpc::policy::register_modules(&mut reg, namespaces);
    }
    let mut rpc = Rpc::new(be.clone(), lim.clone());
    // `Rpc::new` returns the only handle, so the registry can be replaced before it is shared
    {
        let r = sole_handle(&mut rpc)?;
        r.reg = reg;
        r.policy = policy;
        r.transport = transport;
        r.recorder = recorder.clone();
        r.methods = methods.clone();
        r.receipt_cache = caches.0.clone();
        r.fee_cache = caches.1.clone();
        r.graphql = graphql && transport == "http";
        if let Some(d) = dev {
            crate::devctl::register(&mut r.reg, d);
        }
        // real CPU profiles over RPC in a `profiling` build; else the refusal stays
        #[cfg(feature = "profiling")]
        if r.reg.get("debug_cpuProfile").is_some() {
            crate::observe::pprof::register_rpc(&mut r.reg);
        }
    }
    Ok(rpc)
}

/// `--rpc.jwtsecret`: the file holds 32 bytes in hex, `0x` optional (geth `node.ObtainJWTSecret`).
/// A missing, unreadable or malformed file stops the start; nothing is generated, so a typo never
/// leaves the endpoint open. The secret and the file content never reach an error message.
/// On Unix, a file that the group or other users can read or write is refused.
pub fn load_jwt_secret(path: &Path) -> Result<[u8; 32], String> {
    read_jwt_secret(path, jwt_mode_ok)
}

/// The shared reader of [`load_jwt_secret`] and [`authrpc_jwt_secret`]: `mode_check` gets the
/// path and the Unix mode of the opened file before anything is read, and its error stops the load.
#[cfg_attr(not(unix), allow(unused_variables))]
fn read_jwt_secret(
    path: &Path,
    mode_check: impl FnOnce(&Path, u32) -> Result<(), String>,
) -> Result<[u8; 32], String> {
    // Open once, then fstat and read that same fd, so a path swap cannot
    // bypass the mode check. File::open follows a symlink, as metadata +
    // read_to_string did; a linked JWT path still works.
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("--rpc.jwtsecret {}: {}", path.display(), e.kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("--rpc.jwtsecret {}: {}", path.display(), e.kind()))?;
    #[cfg(unix)]
    mode_check(
        path,
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()),
    )?;
    if meta.len() > 256 {
        return Err(format!(
            "--rpc.jwtsecret {}: not a 32-byte hex secret",
            path.display()
        ));
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut file, &mut text)
        .map_err(|e| format!("--rpc.jwtsecret {}: {}", path.display(), e.kind()))?;
    let t = text.trim();
    let t = t.strip_prefix("0x").unwrap_or(t);
    alloy_primitives::hex::decode(t)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| {
            format!(
                "--rpc.jwtsecret {}: not a 32-byte hex secret",
                path.display()
            )
        })
}

/// on Unix, a JWT secret file that the group or other users can read or write is
/// refused. The error names the path and mode and the fix (`chmod 600`), never the content.
/// Other platforms have no equivalent file mode and skip the check.
#[cfg_attr(not(unix), allow(dead_code))]
fn jwt_mode_ok(path: &Path, mode: u32) -> Result<(), String> {
    if mode & 0o077 == 0 {
        return Ok(());
    }
    Err(format!(
        "--rpc.jwtsecret {} has mode {:o}: users other than its owner can read or write it; run chmod 600 on it",
        path.display(),
        mode & 0o7777
    ))
}

/// A one-secret text file (token, password) read through one handle, trimmed. Like the JWT
/// file, a file that the group or other users can read or write is refused on Unix; the error
/// names `flag`, the path and `chmod 600`, never the content. At most 64 KiB is read.
pub fn read_secret_text(flag: &str, path: &Path) -> Result<String, String> {
    let err = |e: std::io::Error| format!("{flag} {}: {}", path.display(), e.kind());
    let file = std::fs::File::open(path).map_err(err)?;
    #[cfg(unix)]
    {
        let mode =
            std::os::unix::fs::PermissionsExt::mode(&file.metadata().map_err(err)?.permissions());
        jwt_mode_ok(path, mode).map_err(|e| e.replacen("--rpc.jwtsecret", flag, 1))?;
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(file, 64 << 10), &mut text)
        .map_err(err)?;
    Ok(text.trim().to_owned())
}

/// the `extraData` of built Engine API payloads. `--builder.extradata` wins (an explicit
/// empty value stays empty); under Ethereum rules the default names the client as geth
/// (`geth/v1.x/linux`) and reth (`reth/v1.x/linux`) do, so block explorers and client-diversity
/// trackers count xone proposals. At most 32 bytes (the yellow paper `Hx` limit).
pub fn builder_extra(flag: Option<&str>, ethereum_rules: bool) -> Bytes {
    match flag {
        Some(v) => Bytes::from(v.as_bytes().to_vec()),
        None if ethereum_rules => {
            let mut v = format!(
                "xone/v{}/{}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            )
            .into_bytes();
            v.truncate(32);
            Bytes::from(v)
        }
        None => Bytes::new(),
    }
}

/// The authrpc secret path: `--authrpc.jwtsecret`, else under Ethereum rules `<datadir>/jwt.hex` (geth, reth).
/// XDC chains keep the Engine API off without a secret.
pub fn authrpc_jwt_path(cfg: &crate::Config, ethereum_rules: bool) -> Option<PathBuf> {
    cfg.authrpc
        .jwt_secret
        .clone()
        .or_else(|| ethereum_rules.then(|| cfg.datadir.join("jwt.hex")))
}

/// [`load_jwt_secret`] for `--authrpc.jwtsecret` (or `<datadir>/jwt.hex`): the error names that flag.
/// A file that the group or other users can read or write loads, as in geth and reth, because
/// packagers share one secret file between the execution and the consensus client. The node then
/// prints one warning per path (see [`authrpc_jwt_mode_warning`]); a missing, unreadable or
/// malformed file is still refused.
pub fn load_authrpc_jwt_secret(path: &Path) -> Result<[u8; 32], String> {
    let (secret, warning) = authrpc_jwt_secret(path)?;
    if let Some(w) = warning {
        warn_once_per_path(path, &w);
    }
    Ok(secret)
}

/// The authrpc secret and the warning for its mode, if any. Only the mode check differs from
/// [`load_jwt_secret`]: a wide mode gives a warning instead of an error.
fn authrpc_jwt_secret(path: &Path) -> Result<([u8; 32], Option<String>), String> {
    let mut warning = None;
    let secret = read_jwt_secret(path, |p, mode| {
        warning = authrpc_jwt_mode_warning(p, mode);
        Ok(())
    })
    .map_err(|e| e.replacen("--rpc.jwtsecret", "--authrpc.jwtsecret", 1))?;
    Ok((secret, warning))
}

/// The warning for an authrpc secret file that the group or other users can read or write: it
/// names the path and the mode and says to use mode 0600, never the content. `None` when only the
/// owner has bits (0600, 0400).
#[cfg_attr(not(unix), allow(dead_code))]
fn authrpc_jwt_mode_warning(path: &Path, mode: u32) -> Option<String> {
    (mode & 0o077 != 0).then(|| {
        format!(
            "WARNING: --authrpc.jwtsecret {} has mode {:o}: users other than its owner can access it; the node loads it, but use mode 0600 (chmod 600 on it)",
            path.display(),
            mode & 0o7777
        )
    })
}

/// Prints `msg` to stderr the first time it is called for `path` in this process, and says
/// whether it printed. The start loads the authrpc secret more than once (the start check, the
/// listener), so this keeps it to one line.
fn warn_once_per_path(path: &Path, msg: &str) -> bool {
    static WARNED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let first = WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(path.to_path_buf());
    if first {
        eprintln!("{msg}");
    }
    first
}

/// JWT secret mode check before anything starts: every JWT secret this start will load is loaded once, so a
/// `--rpc.jwtsecret` file others can read, or a missing or malformed secret, stops the start at once
/// (an `--authrpc.jwtsecret` file others can read only warns), not hours later
/// when the RPC server starts after a snap download. The error names the flag that gave the file:
/// `--rpc.jwtsecret` for HTTP and WS (checked only when that listener is enabled),
/// `--authrpc.jwtsecret` for the Engine API (`<datadir>/jwt.hex` by default under Ethereum rules;
/// a missing one there is created at start, so only an existing one is checked).
pub fn jwt_preflight(cfg: &crate::Config, ethereum_rules: bool) -> Result<(), String> {
    let rpc = [
        (cfg.http.enabled, &cfg.http.jwt_secret),
        (cfg.ws.enabled, &cfg.ws.jwt_secret),
    ];
    for (_, path) in rpc.iter().filter(|(on, _)| *on) {
        if let Some(p) = path {
            load_jwt_secret(p)?;
        }
    }
    if let Some(p) = authrpc_jwt_path(cfg, ethereum_rules).filter(|p| !ethereum_rules || p.exists())
    {
        load_authrpc_jwt_secret(&p)?;
    }
    Ok(())
}

/// [`load_jwt_secret`] for the authrpc secret of an Ethereum chain: a missing file is created with 32 random
/// bytes in hex and mode 0600 (geth `ObtainJWTSecret`). Only the path is logged, never the secret.
pub fn load_or_create_jwt_secret(path: &Path) -> Result<[u8; 32], String> {
    if !path.exists() {
        let err = |e: String| format!("--authrpc.jwtsecret {}: {e}", path.display());
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| err(e.to_string()))?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| err(e.kind().to_string()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        // create_new: a racing start never overwrites a secret another one just wrote
        match opts.open(path) {
            Ok(mut f) => {
                std::io::Write::write_all(&mut f, alloy_primitives::hex::encode(b).as_bytes())
                    .map_err(|e| err(e.kind().to_string()))?;
                eprintln!("authrpc: created JWT secret {}", path.display());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err(e.kind().to_string())),
        }
    }
    load_authrpc_jwt_secret(path)
}

/// `--debug.engine-record`: attaches the Engine API recorder to an engine transport's `Rpc`.
fn engine_recording(
    rpc: Result<Arc<Rpc>, String>,
    rec: &Option<Arc<xone_rpc::record::Recorder>>,
    skip: &Option<Arc<xone_rpc::server::EngineSkip>>,
) -> Result<Arc<Rpc>, String> {
    let mut rpc = rpc?;
    if rec.is_some() || skip.is_some() {
        let m =
            Arc::get_mut(&mut rpc).ok_or("--debug.engine-*: the engine RPC is already shared")?;
        m.engine_recorder = rec.clone();
        m.engine_skip = skip.clone();
    }
    Ok(rpc)
}

/// `--rpc.record`: one file's size before it rotates, and the files kept.
const RECORD_FILE_BYTES: u64 = 64 << 20;
const RECORD_FILES: usize = 4;

/// Runtime start/stop of HTTP and WS. Shared with `admin_*` handlers.
struct ListenerCtl {
    rt: Handle,
    http_cfg: Http,
    ws_cfg: Ws,
    http_tls: Option<TlsAcceptor>,
    ws_tls: Option<TlsAcceptor>,
    lim: Limits,
    methods: Arc<xone_rpc::method_stats::MethodStats>,
    caches: RpcCaches,
    recorder: Option<Arc<xone_rpc::record::Recorder>>,
    dev: Option<Arc<crate::devctl::DevControl>>,
    core: Arc<Core>,
    be: Mutex<Option<Backend>>,
    http: Mutex<Option<Running>>,
    ws: Mutex<Option<Running>>,
    shared: Mutex<Option<SharedCtl>>,
    acl: std::collections::BTreeMap<String, Vec<String>>,
    graphql: bool,
}

struct Running {
    addr: SocketAddr,
    rpc: Arc<Rpc>,
    task: Option<JoinHandle<()>>,
}

impl ListenerCtl {
    fn set_backend(&self, be: Backend) {
        *self
            .be
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(be);
    }

    /// Live HTTP and WebSocket URLs; `None` when that listener is stopped.
    fn rpc_urls(&self) -> (Option<String>, Option<String>) {
        let url = |kind: &str, addr: std::net::SocketAddr, tls: bool| {
            let scheme = match (kind, tls) {
                ("http", true) => "https",
                ("http", false) => "http",
                ("ws", true) => "wss",
                _ => "ws",
            };
            format!("{scheme}://{addr}")
        };
        if let Some(ctl) = self.shared_live() {
            let addr = self
                .http
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|r| r.addr);
            let Some(addr) = addr else {
                return (None, None);
            };
            let tls = self.http_tls.is_some() || self.ws_tls.is_some();
            return (
                ctl.http_on().then(|| url("http", addr, tls)),
                ctl.ws_on().then(|| url("ws", addr, tls)),
            );
        }
        let live = |slot: &std::sync::Mutex<Option<Running>>, kind: &str, tls: bool| {
            let g = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.as_ref().and_then(|r| {
                let live = r.task.as_ref().is_some_and(|t| !t.is_finished());
                live.then(|| url(kind, r.addr, tls))
            })
        };
        (
            live(&self.http, "http", self.http_tls.is_some()),
            live(&self.ws, "ws", self.ws_tls.is_some()),
        )
    }
    fn seed(&self, http: Option<(SocketAddr, Arc<Rpc>)>, ws: Option<(SocketAddr, Arc<Rpc>)>) {
        if let Some((addr, rpc)) = http {
            *self
                .http
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Running {
                addr,
                rpc,
                task: None,
            });
        }
        if let Some((addr, rpc)) = ws {
            *self
                .ws
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Running {
                addr,
                rpc,
                task: None,
            });
        }
    }
    fn start_seeded(&self) -> Result<(), String> {
        if self.shared_addr() {
            self.spawn_shared()?;
        } else {
            self.spawn("http")?;
            self.spawn("ws")?;
        }
        Ok(())
    }

    /// Both listeners are enabled and configured on the same host:port (port 0 never shares).
    fn shared_addr(&self) -> bool {
        let http = self
            .http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws = self
            .ws
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (http.as_ref(), ws.as_ref()) {
            (Some(h), Some(w)) => h.addr == w.addr && h.addr.port() != 0,
            _ => false,
        }
    }

    fn spawn_shared(&self) -> Result<(), String> {
        self.spawn_shared_flags(true, true)
    }

    fn spawn_shared_flags(&self, http_on: bool, ws_on: bool) -> Result<(), String> {
        let mut http = self
            .http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ws = self
            .ws
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (Some(h), Some(w)) = (http.as_mut(), ws.as_mut()) else {
            return Ok(());
        };
        if h.task.is_some() || w.task.is_some() {
            return Ok(());
        }
        let l = self
            .rt
            .block_on(TcpListener::bind(h.addr))
            .map_err(|e| format!("http+ws listen {}: {e}", h.addr))?;
        let at = l.local_addr().unwrap_or(h.addr);
        eprintln!("rpc: http+ws listening on {at}");
        crate::endpoints::record("http", at);
        crate::endpoints::record("ws", at);
        h.addr = at;
        w.addr = at;
        let tls = self.http_tls.clone().or_else(|| self.ws_tls.clone());
        let ctl = SharedCtl::with(http_on, ws_on);
        *self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ctl.clone());
        let task = self.rt.spawn(serve_http_and_ws_tls(
            h.rpc.clone(),
            w.rpc.clone(),
            l,
            tls,
            ctl,
        ));
        // the one server task lives on the HTTP slot; WS on/off is the SharedCtl flag
        h.task = Some(task);
        Ok(())
    }

    fn shared_live(&self) -> Option<SharedCtl> {
        let http = self
            .http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let live = http
            .as_ref()
            .and_then(|r| r.task.as_ref())
            .is_some_and(|t| !t.is_finished());
        if !live {
            return None;
        }
        self.shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn stop_http_ws(&self) {
        *self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        for slot in [&self.http, &self.ws] {
            if let Some(r) = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
            {
                if let Some(t) = r.task.take() {
                    t.abort();
                }
            }
        }
    }

    /// Break the `ListenerCtl` ↔ `Backend` ↔ `RpcNet` cycle so `Arc<Core>` (and the
    /// datadir lock) can be released when the service stops.
    fn release(&self) {
        self.stop_http_ws();
        *self
            .http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .ws
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .be
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
    fn spawn(&self, kind: &str) -> Result<(), String> {
        let slot = if kind == "http" { &self.http } else { &self.ws };
        let mut g = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(r) = g.as_mut() else {
            return Ok(());
        };
        if r.task.is_some() {
            return Ok(());
        }
        let l = self
            .rt
            .block_on(TcpListener::bind(r.addr))
            .map_err(|e| format!("{kind} listen {}: {e}", r.addr))?;
        let at = l.local_addr().unwrap_or(r.addr);
        eprintln!("rpc: {kind} listening on {at}");
        crate::endpoints::record(kind, at);
        r.addr = at;
        let rpc = r.rpc.clone();
        r.task = Some(if kind == "http" {
            self.rt.spawn(serve_http_tls(rpc, l, self.http_tls.clone()))
        } else {
            self.rt.spawn(serve_ws_tls(rpc, l, self.ws_tls.clone()))
        });
        Ok(())
    }
    fn start_http(
        &self,
        host: Option<String>,
        port: Option<u16>,
        cors: Option<String>,
        apis: Option<String>,
        vhosts: Option<String>,
    ) -> Result<bool, RpcError> {
        self.start_kind("http", host, port, cors, apis, vhosts)
    }
    fn start_ws(
        &self,
        host: Option<String>,
        port: Option<u16>,
        origins: Option<String>,
        apis: Option<String>,
    ) -> Result<bool, RpcError> {
        self.start_kind("ws", host, port, origins, apis, None)
    }
    fn start_kind(
        &self,
        kind: &str,
        host: Option<String>,
        port: Option<u16>,
        cors_or_origins: Option<String>,
        apis: Option<String>,
        vhosts: Option<String>,
    ) -> Result<bool, RpcError> {
        if let Some(ctl) = self.shared_live() {
            let on = if kind == "http" {
                ctl.http_on()
            } else {
                ctl.ws_on()
            };
            if on {
                return Err(RpcError::server(format!("{kind} server already running")));
            }
            // the shared listener keeps its settings: new ones would be dropped unseen
            if host.is_some()
                || port.is_some()
                || cors_or_origins.is_some()
                || apis.is_some()
                || vhosts.is_some()
            {
                return Err(RpcError::server(format!(
                    "{kind} shares its port with the other listener, whose settings it keeps; stop both to start with new settings"
                )));
            }
            if kind == "http" {
                ctl.start_http();
            } else {
                ctl.start_ws();
            }
            return Ok(true);
        }
        let slot = if kind == "http" { &self.http } else { &self.ws };
        {
            let g = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.as_ref().is_some_and(|r| r.task.is_some()) {
                return Err(RpcError::server(format!("{kind} server already running")));
            }
        }
        let (addr, rpc) = self.build(kind, host, port, cors_or_origins, apis, vhosts)?;
        let old = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(Running {
                addr,
                rpc,
                task: None,
            });
        // A replaced listener's hub stays while one of its connections still holds its `Rpc`, so
        // its subscriptions keep receiving blocks; once only `core.hubs` holds a hub, it goes.
        drop(old);
        self.core
            .hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|h| Arc::strong_count(h) > 1);
        if self.shared_addr() {
            self.spawn_shared_flags(kind == "http", kind == "ws")
                .map_err(RpcError::server)?;
        } else {
            self.spawn(kind).map_err(RpcError::server)?;
        }
        Ok(true)
    }
    fn stop_kind(&self, kind: &str) -> bool {
        if let Some(ctl) = self.shared_live() {
            let was = if kind == "http" {
                ctl.stop_http()
            } else {
                ctl.stop_ws()
            };
            if ctl.both_off() {
                self.stop_http_ws();
            }
            return was;
        }
        let slot = if kind == "http" { &self.http } else { &self.ws };
        let mut g = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match g.as_mut() {
            Some(r) => r.task.take().map(|t| t.abort()).is_some(),
            None => false,
        }
    }
    fn build(
        &self,
        kind: &str,
        host: Option<String>,
        port: Option<u16>,
        cors_or_origins: Option<String>,
        apis: Option<String>,
        vhosts: Option<String>,
    ) -> Result<(SocketAddr, Arc<Rpc>), RpcError> {
        let be = self
            .be
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| RpcError::server("rpc backend is not ready"))?;
        let parse = |s: &str| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
        };
        let (addr_s, port_d, api_d, policy) = if kind == "http" {
            let c = &self.http_cfg;
            let host = host.unwrap_or_else(|| c.addr.clone());
            let port = port.unwrap_or(c.port);
            let cors = cors_or_origins
                .map(|s| parse(&s))
                .unwrap_or_else(|| c.cors.clone());
            let vhosts = vhosts
                .map(|s| parse(&s))
                .unwrap_or_else(|| c.vhosts.clone());
            let apis = apis.map(|s| parse(&s)).unwrap_or_else(|| c.api.clone());
            let jwt = c
                .jwt_secret
                .as_deref()
                .map(load_jwt_secret)
                .transpose()
                .map_err(RpcError::server)?;
            let policy = Policy {
                engine: false,
                vhosts,
                origins: vec![],
                cors,
                jwt,
                prefix: c.rpc_prefix.clone(),
                acl: self.acl.clone(),
            };
            (host, port, apis, policy)
        } else {
            let c = &self.ws_cfg;
            let host = host.unwrap_or_else(|| c.addr.clone());
            let port = port.unwrap_or(c.port);
            let origins = cors_or_origins
                .map(|s| parse(&s))
                .unwrap_or_else(|| c.origins.clone());
            let apis = apis.map(|s| parse(&s)).unwrap_or_else(|| c.api.clone());
            let jwt = c
                .jwt_secret
                .as_deref()
                .map(load_jwt_secret)
                .transpose()
                .map_err(RpcError::server)?;
            let policy = Policy {
                engine: false,
                vhosts: vec![],
                origins,
                cors: vec![],
                jwt,
                prefix: c.rpc_prefix.clone(),
                acl: self.acl.clone(),
            };
            (host, port, apis, policy)
        };
        let addr = listen_addr(&addr_s, port_d).map_err(RpcError::server)?;
        let rpc = rpc_for(
            &be,
            &self.lim,
            &api_d,
            policy,
            (if kind == "http" { "http" } else { "ws" }, &self.recorder),
            self.dev.as_ref(),
            &self.methods,
            &self.caches,
            kind == "http" && self.graphql,
        )
        .map_err(RpcError::server)?;
        self.core
            .hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(rpc.hub.clone());
        Ok((addr, rpc))
    }
}

pub struct RpcService {
    rt: Handle,
    listeners: Arc<ListenerCtl>,
    /// The extra listeners of `rpc_endpoints`: kind, address, and their own `Rpc`.
    extra: Vec<(&'static str, SocketAddr, Arc<Rpc>)>,
    /// The regular IPC socket, then the Engine API one (`--authrpc.ipc`).
    ipc: Vec<(PathBuf, Arc<Rpc>)>,
    /// This service bound the IPC sockets: only then does `stop` remove their paths, so a stop after
    /// a failed start never removes the socket of another running node.
    ipc_bound: Vec<PathBuf>,
    tasks: Vec<JoinHandle<()>>,
}

impl RpcService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: &Config,
        rt: Handle,
        core: Arc<Core>,
        progress: Arc<Progress>,
        pool: Arc<PoolShared>,
        net: NetHandle,
        dev: Option<Arc<crate::devctl::DevControl>>,
        methods: Arc<xone_rpc::method_stats::MethodStats>,
        gas: std::sync::Arc<super::producer::GasTargets>,
        mining: std::sync::Arc<super::producer::MiningCtl>,
        bft_pool: std::sync::Arc<super::producer::BftPool>,
        metrics: Option<Arc<dyn crate::observe::metrics::MetricsSource>>,
        quit: crate::Shutdown,
    ) -> Result<Self, String> {
        let mut lim = limits(&cfg.limits, cfg.sync.cache_mb);
        xone_executor::call::set_call_memory_limit(cfg.limits.rpc_call_memory_bytes);
        if cfg.trace_flags_ignored() {
            tracing::warn!(
                "--rpc.trace-workers and --rpc.trace-parallel-min-txs are deprecated and do nothing: JavaScript tracers were removed"
            );
        }
        lim.ws_compression = cfg.ws.compression;
        lim.deny_submission = cfg.rpc_validator;
        if let Some(path) = &cfg.builder_disallow {
            lim.builder_disallow = xone_rpc::flashbots::load_disallow(path)?;
        }
        if let Some(path) = &cfg.rpc_send_policy {
            let journal = cfg
                .rpc_send_policy_journal
                .clone()
                .unwrap_or_else(|| xone_rpc::send_policy::SendPolicy::default_journal(path));
            let sp = std::sync::Arc::new(xone_rpc::send_policy::SendPolicy::open(
                path,
                &journal,
                cfg.rpc_send_policy_warn_only,
            )?);
            spawn_send_policy_hook(path.clone(), sp.clone());
            lim.send_policy = Some(sp);
        }
        lim.xdc_prefix = cfg.limits.rpc_xdc_prefix && !core.spec.ethereum_rules;
        if let Some(url) = &cfg.rpc_historical {
            lim.historical = xone_rpc::historical::Historical(Some(Arc::new(
                super::historical::Archive::new(url)?,
            )));
            eprintln!("rpc: reads below the local floor are forwarded to the historical endpoint");
        }
        if let Some(url) = &cfg.rpc_txforward {
            lim.txforward = xone_rpc::txforward::TxForward(
                Some(Arc::new(super::historical::Archive::for_flag(
                    url,
                    "--rpc.txforward",
                )?)),
                Default::default(),
            );
            lim.txforward_local = cfg.rpc_txforward_local;
            eprintln!(
                "rpc: accepted raw transactions are also forwarded to the upstream endpoint{}",
                if cfg.rpc_txforward_local {
                    ""
                } else {
                    " (forward-only: not added to the local pool)"
                }
            );
        }
        eprintln!(
            "rpc: eth_getLogs range limit {} results limit {}; bucket scope {:?} burst {} rate {}/s, global bucket burst {} rate {}/s; class concurrency {:?}",
            lim.logs_blocks,
            lim.logs_results,
            lim.bucket_scope,
            lim.bucket_burst,
            lim.bucket_per_sec,
            lim.global_bucket_burst,
            lim.global_bucket_per_sec,
            lim.class_concurrency
        );
        let acl = match cfg.rpc_acl.as_deref() {
            Some(p) => {
                Policy::load_acl(p).map_err(|e| format!("--rpc.acl {}: {e}", p.display()))?
            }
            None => Default::default(),
        };
        let rec = cfg
            .rpc_record
            .as_deref()
            .map(|d| {
                xone_rpc::record::Recorder::open(d, RECORD_FILE_BYTES, RECORD_FILES)
                    .map(Arc::new)
                    .map_err(|e| format!("--rpc.record {}: {e}", d.display()))
            })
            .transpose()?;
        let engine_rec = cfg
            .debug_engine_record
            .then(|| {
                let d = cfg.datadir.join("engine-record");
                xone_rpc::record::Recorder::open_file(
                    &d,
                    xone_rpc::record::ENGINE_FILE,
                    RECORD_FILE_BYTES,
                    RECORD_FILES,
                )
                .map(Arc::new)
                .map_err(|e| format!("--debug.engine-record {}: {e}", d.display()))
            })
            .transpose()?;
        let engine_skip = (cfg.debug_engine_skip_fcu > 0
            || cfg.debug_engine_skip_new_payload > 0
            || cfg.debug_engine_reorg_every > 0)
            .then(|| {
                Arc::new(
                    xone_rpc::server::EngineSkip::new(
                        cfg.debug_engine_skip_fcu,
                        cfg.debug_engine_skip_new_payload,
                    )
                    .with_reorg(cfg.debug_engine_reorg_every, cfg.debug_engine_reorg_depth),
                )
            });
        let caches = RpcCaches::default();
        let listeners = Arc::new(ListenerCtl {
            rt: rt.clone(),
            http_cfg: cfg.http.clone(),
            ws_cfg: cfg.ws.clone(),
            http_tls: cfg.http_tls()?,
            ws_tls: cfg.ws_tls()?,
            lim: lim.clone(),
            methods: methods.clone(),
            caches: caches.clone(),
            recorder: rec.clone(),
            dev: dev.clone(),
            core: core.clone(),
            be: Mutex::new(None),
            http: Mutex::new(None),
            ws: Mutex::new(None),
            shared: Mutex::new(None),
            acl: acl.clone(),
            graphql: cfg.graphql,
        });
        let rpc_state = Arc::new(RpcState {
            core: core.clone(),
            pool: Some(pool.clone()),
            gas_cap: lim.call_gas_cap,
            witnesses: (cfg.sync.witness_precompute > 0 || cfg.sync.witness_keep > 0)
                .then(|| Arc::new(WitnessCache::new(cfg.sync.witness_precompute.max(1)))),
            witness_keep: cfg.sync.witness_keep,
        });
        let be = Backend {
            chain: Arc::new(RpcChain {
                core: core.clone(),
                progress,
                peers: net.peers.clone(),
                pool: pool.clone(),
                mining: mining.clone(),
                engine_choice: Mutex::new(saved_choice(&core)),
                engine_invalid: Mutex::new(InvalidTips::default()),
                last_state_size: Mutex::new(None),
                builder: EngineBuilder::new(
                    core.clone(),
                    pool.clone(),
                    gas.clone(),
                    builder_extra(
                        cfg.mining.builder_extradata.as_deref(),
                        core.spec.ethereum_rules,
                    ),
                )
                .with_max_blobs(cfg.mining.builder_max_blobs),
            }),
            state: rpc_state.clone(),
            pool,
            net: Arc::new(RpcNet {
                net,
                core: core.clone(),
                listeners: listeners.clone(),
                gas,
                mining,
                metrics,
                max_head_age: cfg.readyz_max_head_age_secs,
                verifying: Arc::new(AtomicBool::new(false)),
                exporting: Arc::new(AtomicBool::new(false)),
                importing: Arc::new(AtomicBool::new(false)),
                era_network: cfg.ethereum_chain.map_or("ethereum", |n| n.name()),
                quit,
                quitting: Arc::new(AtomicBool::new(false)),
                config: Arc::new(crate::config_values::values(cfg)),
            }),
            consensus: Arc::new(RpcConsensus {
                core: core.clone(),
                bft_pool,
            }),
        };
        listeners.set_backend(be.clone());
        // `set_backend` closes ListenerCtl ↔ Backend ↔ RpcNet. If this constructor
        // returns Err after that, break the cycle so the datadir lock can be released.
        struct BreakCycle<'a>(&'a ListenerCtl, bool);
        impl Drop for BreakCycle<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.release();
                }
            }
        }
        let mut cycle = BreakCycle(&listeners, true);
        let addr =
            |key: &str, a: &str, p: u16| listen_addr(a, p).map_err(|e| format!("--{key} {e}"));
        let http = (cfg.http.enabled || cfg.graphql)
            .then(|| {
                Ok::<_, String>((
                    addr("http.addr", &cfg.http.addr, cfg.http.port)?,
                    rpc_for(
                        &be,
                        &lim,
                        &cfg.http.api,
                        Policy {
                            engine: false,
                            vhosts: cfg.http.vhosts.clone(),
                            origins: vec![],
                            cors: cfg.http.cors.clone(),
                            jwt: cfg
                                .http
                                .jwt_secret
                                .as_deref()
                                .map(load_jwt_secret)
                                .transpose()?,
                            prefix: cfg.http.rpc_prefix.clone(),
                            acl: acl.clone(),
                        },
                        ("http", &rec),
                        dev.as_ref(),
                        &methods,
                        &caches,
                        cfg.graphql,
                    )?,
                ))
            })
            .transpose()?;
        let ws = cfg
            .ws
            .enabled
            .then(|| {
                Ok::<_, String>((
                    addr("ws.addr", &cfg.ws.addr, cfg.ws.port)?,
                    rpc_for(
                        &be,
                        &lim,
                        &cfg.ws.api,
                        Policy {
                            engine: false,
                            vhosts: vec![],
                            origins: cfg.ws.origins.clone(),
                            cors: vec![],
                            jwt: cfg
                                .ws
                                .jwt_secret
                                .as_deref()
                                .map(load_jwt_secret)
                                .transpose()?,
                            prefix: cfg.ws.rpc_prefix.clone(),
                            acl: acl.clone(),
                        },
                        ("ws", &rec),
                        dev.as_ref(),
                        &methods,
                        &caches,
                        false,
                    )?,
                ))
            })
            .transpose()?;
        // each extra listener is its own `Rpc`, so its namespaces, hosts, origins and quota
        // buckets are its own: a saturated one takes nothing from another
        let mut extra = vec![];
        for (i, e) in cfg.rpc_endpoints.iter().enumerate() {
            let (kind, at) = e.checked(i)?;
            let policy = Policy {
                engine: false,
                vhosts: if kind == "http" {
                    e.vhosts.clone()
                } else {
                    vec![]
                },
                origins: if kind == "ws" {
                    e.origins.clone()
                } else {
                    vec![]
                },
                cors: if kind == "http" {
                    e.origins.clone()
                } else {
                    vec![]
                },
                jwt: None,
                prefix: e.rpc_prefix.clone(),
                acl: acl.clone(),
            };
            extra.push((
                kind,
                at,
                rpc_for(
                    &be,
                    &lim,
                    &e.api,
                    policy,
                    (kind, &rec),
                    None,
                    &methods,
                    &caches,
                    false,
                )?,
            ));
        }
        // Engine API on authrpc when a JWT secret is set. Hive rpc-compat
        // talks to :8551. A live consensus client (Lighthouse) also calls
        // eth_syncing on this port for its execution-engine upcheck; geth serves
        // `eth,engine` here too.
        if cfg.debug_rpc_consensus_url.is_some() && !core.spec.ethereum_rules {
            return Err(
                "--debug.rpc-consensus-url is for Ethereum-rules chains; XDC chains use XDPoS"
                    .into(),
            );
        }
        // One set of Engine API limits for the JWT port and the engine IPC socket.
        let mut engine_lim = engine_limits(&lim);
        engine_lim.vops_profiles = cfg.engine_vops_profiles;
        if let Some(path) = authrpc_jwt_path(cfg, core.spec.ethereum_rules) {
            let jwt = if core.spec.ethereum_rules {
                load_or_create_jwt_secret(&path)?
            } else {
                load_authrpc_jwt_secret(&path)?
            };
            let at = addr("authrpc.addr", &cfg.authrpc.addr, cfg.authrpc.port)?;
            let policy = Policy {
                vhosts: cfg.authrpc.vhosts.clone(),
                origins: vec![],
                cors: vec![],
                jwt: Some(jwt),
                prefix: None,
                acl: acl.clone(),
                engine: true,
            };
            if let Some(url) = &cfg.debug_rpc_consensus_url {
                crate::rpc_follow::spawn(url, at, jwt)?;
            }
            // HTTP and WebSocket on the one Engine API port, both behind the JWT, as geth
            // (`node/node.go` initAuth) and reth (`rpc-builder/src/auth.rs`) do: Nimbus and
            // Lodestar accept a `ws://` execution URL
            extra.push((
                "http+ws",
                at,
                engine_recording(
                    rpc_for(
                        &be,
                        &engine_lim,
                        &["engine".to_owned(), "eth".to_owned()],
                        policy,
                        ("http", &rec),
                        None,
                        &methods,
                        &caches,
                        false,
                    ),
                    &engine_rec,
                    &engine_skip,
                )?,
            ));
        }
        let mut ipc: Vec<(PathBuf, Arc<Rpc>)> = (!cfg.ipc.disabled)
            .then(|| {
                Ok::<_, String>((
                    cfg.ipc
                        .path
                        .clone()
                        .unwrap_or_else(|| cfg.datadir.join("xone.ipc")),
                    // the IPC endpoint is local (socket mode 0600); `--ipc.api` replaces
                    // the default list, and an unknown namespace is a startup error as on HTTP
                    rpc_for(
                        &be,
                        &lim,
                        &cfg.ipc_api(),
                        Policy::default(),
                        ("ipc", &rec),
                        dev.as_ref(),
                        &methods,
                        &caches,
                        false,
                    )?,
                ))
            })
            .transpose()?
            .into_iter()
            .collect();
        // Engine API over IPC, off by default. No JWT: the socket is mode 0600 (`bind_ipc`), as reth
        // `--auth-ipc` (`rpc-builder/src/auth.rs`); the path differs from the regular socket
        // (`Config::check_values`).
        if cfg.authrpc.ipc {
            // also checked here, not only in `Config::check_values`: a caller of `build` that skips
            // it must not open the engine socket on an XDC chain
            if !core.spec.ethereum_rules {
                return Err(
                    "--authrpc.ipc is for Ethereum-rules chains; XDC chains use XDPoS".into(),
                );
            }
            ipc.push((
                cfg.authrpc.engine_ipc_path(&cfg.datadir),
                engine_recording(
                    rpc_for(
                        &be,
                        &engine_lim,
                        &["engine".to_owned(), "eth".to_owned()],
                        Policy {
                            engine: true,
                            ..Policy::default()
                        },
                        ("engine-ipc", &rec),
                        None,
                        &methods,
                        &caches,
                        false,
                    ),
                    &engine_rec,
                    &engine_skip,
                )?,
            ));
        }
        // every transport's hub receives the canonical blocks: WebSocket and IPC push them to
        // subscriptions, and the polling filters of all three read them (`xone_rpc::filters`)
        let new_hubs: Vec<_> = http
            .iter()
            .map(|(_, r)| r.hub.clone())
            .chain(ws.iter().map(|(_, r)| r.hub.clone()))
            .chain(extra.iter().map(|(_, _, r)| r.hub.clone()))
            .chain(ipc.iter().map(|(_, r)| r.hub.clone()))
            .collect();
        if cfg.sync.witness_precompute > 0 {
            new_hubs.iter().for_each(|h| h.enable_witness_stream());
        }
        core.hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(new_hubs);
        listeners.seed(http, ws);
        cycle.1 = false;
        drop(cycle);
        // spawned after the last fallible step: an Err above leaves no task holding `core`
        let mut witness_task = None;
        if rpc_state.witnesses.is_some() {
            // each new head's witness is made off the runtime threads, newest head only
            let st = rpc_state.clone();
            let be = be.clone();
            let hubs_core = core.clone();
            let mut head = core.head.subscribe();
            witness_task = Some(rt.spawn(async move {
                while head.changed().await.is_ok() {
                    let (n, h) = *head.borrow_and_update();
                    let st = st.clone();
                    let be = be.clone();
                    let hubs_core = hubs_core.clone();
                    let r = tokio::task::spawn_blocking(move || {
                        st.precompute_witness(n, h)?;
                        // the `executionWitnesses` stream: the input of the head just made
                        let hubs = hubs_core
                            .hubs
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if !hubs.iter().any(|h| h.has_witness_subs()) {
                            return Ok(());
                        }
                        let Some(b) = be.chain.block(h) else {
                            return Ok(());
                        };
                        // a block the input does not cover (before Amsterdam) is not an error
                        if let Ok(serde_json::Value::String(hex)) =
                            xone_rpc::stateless_input::build(&be, &b, &AtomicBool::new(false))
                        {
                            for hub in &hubs {
                                hub.publish_witness(n, &hex);
                            }
                        }
                        Ok::<(), RpcError>(())
                    })
                    .await;
                    if let Ok(Err(e)) = r {
                        eprintln!("rpc: witness of block {n} not precomputed: {}", e.message);
                    }
                }
            }));
            eprintln!(
                "rpc: precomputing the execution witness of each new head, keeping the last {} in memory{}",
                cfg.sync.witness_precompute.max(1),
                match cfg.sync.witness_keep {
                    0 => String::new(),
                    n => format!(" and the last {n} in the datadir"),
                }
            );
        }
        Ok(Self {
            rt,
            listeners,
            extra,
            ipc,
            ipc_bound: Vec::new(),
            tasks: witness_task.into_iter().collect(),
        })
    }
}

impl Service for RpcService {
    fn name(&self) -> &str {
        "rpc"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let err = |e: String| ServiceError(e);
        self.listeners.start_seeded().map_err(err)?;
        for (kind, addr, rpc) in &self.extra {
            let l = match self.rt.block_on(TcpListener::bind(*addr)) {
                Ok(l) => l,
                Err(e) => {
                    self.listeners.release();
                    for t in self.tasks.drain(..) {
                        t.abort();
                    }
                    return Err(err(format!("{kind} listen {addr}: {e}")));
                }
            };
            let at = l.local_addr().unwrap_or(*addr);
            eprintln!("rpc: {kind} listening on {at}");
            crate::endpoints::record(if *kind == "http+ws" { "http" } else { kind }, at);
            self.tasks.push(if *kind == "http+ws" {
                self.rt.spawn(serve_http_and_ws_tls(
                    rpc.clone(),
                    rpc.clone(),
                    l,
                    self.listeners.http_tls.clone(),
                    SharedCtl::with(true, true),
                ))
            } else if *kind == "http" {
                self.rt.spawn(serve_http_tls(
                    rpc.clone(),
                    l,
                    self.listeners.http_tls.clone(),
                ))
            } else {
                self.rt
                    .spawn(serve_ws_tls(rpc.clone(), l, self.listeners.ws_tls.clone()))
            });
        }
        for (path, rpc) in self.ipc.clone() {
            // Bound here, not in the task: an unusable path fails the start, and the listeners
            // already started are stopped, so no partial RPC service reports success.
            if let Some(w) = ipc_parent_warning(&path) {
                eprintln!("rpc: warning: {w}");
            }
            let bound = {
                let _rt = self.rt.enter();
                bind_ipc(&path)
            };
            let l = match bound {
                Ok(l) => l,
                Err(e) => {
                    self.listeners.stop_http_ws();
                    for t in self.tasks.drain(..) {
                        t.abort();
                    }
                    return Err(err(format!("ipc listen {}: {e}", path.display())));
                }
            };
            self.ipc_bound.push(path.clone());
            // `ipc` or `engine-ipc`, so the start summary tells the two sockets apart
            let kind = rpc.transport;
            eprintln!("rpc: {kind} listening on {}", path.display());
            crate::endpoints::record(kind, path.display());
            self.tasks.push(self.rt.spawn(async move {
                if let Err(e) = serve_ipc_on(rpc, l).await {
                    eprintln!("rpc: {kind} stopped: {e}");
                }
            }));
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.listeners.release();
        for t in self.tasks.drain(..) {
            t.abort();
        }
        self.extra.clear();
        for path in self.ipc_bound.drain(..) {
            let _ = std::fs::remove_file(path);
        }
        self.ipc.clear();
    }
}

/// The `admin_peers` entry for one connected peer (geth `p2p.PeerInfo`).
fn peer_info(p: xone_net::peers::PeerSnapshot) -> PeerInfo {
    let id = alloy_primitives::hex::encode(p.id);
    PeerInfo {
        enode: match p.remote {
            Some(a) => format!("enode://{id}@{a}"),
            None => format!("enode://{id}"),
        },
        id,
        name: p.name,
        remote: p.remote.map_or_else(String::new, |a| a.to_string()),
        inbound: p.inbound,
        trusted: p.trusted,
        caps: p.caps,
        eth_version: p.eth_version,
        snap_version: p.snap_version,
        r#static: p.r#static,
        asn: p.asn,
        enr_client: p.client.map(|c| (c.name, c.version)),
    }
}

/// The listen address of an RPC listener: an IPv4 or IPv6 literal, bracketed or not
/// (`::1`, `[::1]`), or `localhost` (IPv4 loopback, as before). Anything else is refused before a
/// listener is created.
pub(crate) fn listen_addr(a: &str, port: u16) -> Result<SocketAddr, String> {
    if a == "localhost" {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    let bare = a
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(a);
    bare.parse::<std::net::IpAddr>()
        .map(|ip| SocketAddr::new(ip, port))
        .map_err(|_| format!("{a}: not an IP address or localhost"))
}

#[cfg(test)]
mod quit_tests {
    use super::{quit_refusal, RestartWindowInfo, QUIT_MIN_IDLE_SECS};

    fn window(validator: bool, idle_seconds: u64) -> RestartWindowInfo {
        RestartWindowInfo {
            pid: 1,
            validator,
            signer: None,
            head_number: 0,
            current_round: None,
            next_own_turn: None,
            next_own_turn_seconds: None,
            next_epoch_switch: 0,
            next_epoch_switch_seconds: 0,
            idle_seconds,
        }
    }

    /// Admin_quit refuses inside a validator's signing window unless forced; a follower or a
    /// validator with time to spare stops at once.
    #[test]
    fn admin_quit_refuses_inside_the_signing_window_unless_forced() {
        let close = window(true, QUIT_MIN_IDLE_SECS - 1);
        let why = quit_refusal(&close, false).expect("refused");
        assert!(
            why.contains("signing window") && why.contains("force"),
            "{why}"
        );
        assert_eq!(quit_refusal(&close, true), None, "forced");
        assert_eq!(quit_refusal(&window(true, QUIT_MIN_IDLE_SECS), false), None);
        assert_eq!(quit_refusal(&window(false, 0), false), None, "follower");
    }

    /// The log names the class of the caller's address, never the address.
    #[test]
    fn admin_quit_logs_the_class_of_the_remote_address() {
        use super::addr_class;
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert_eq!(addr_class("ipc", None), "ipc");
        assert_eq!(addr_class("http", None), "unknown");
        assert_eq!(addr_class("http", ip("127.0.0.1")), "loopback");
        assert_eq!(addr_class("ws", ip("::1")), "loopback");
        assert_eq!(addr_class("http", ip("::ffff:127.0.0.1")), "loopback");
        for p in [
            "10.1.2.3",
            "192.168.0.9",
            "172.16.5.5",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
        ] {
            assert_eq!(addr_class("http", ip(p)), "private", "{p}");
        }
        for p in ["8.8.8.8", "2001:4860::8888", "::ffff:8.8.8.8"] {
            assert_eq!(addr_class("http", ip(p)), "public", "{p}");
        }
    }
}

#[cfg(test)]
mod listen_addr_tests {
    use super::listen_addr;

    #[test]
    fn ipv6_literals_bind_with_or_without_brackets() {
        assert_eq!(listen_addr("::1", 8545).unwrap().to_string(), "[::1]:8545");
        assert_eq!(
            listen_addr("[::1]", 8546).unwrap().to_string(),
            "[::1]:8546"
        );
        assert_eq!(listen_addr("::", 1).unwrap().to_string(), "[::]:1");
        assert_eq!(listen_addr("0.0.0.0", 1).unwrap().to_string(), "0.0.0.0:1");
        assert_eq!(
            listen_addr("localhost", 2).unwrap().to_string(),
            "127.0.0.1:2"
        );
        for bad in ["", "example.com", "[::1", "1.2.3"] {
            assert!(listen_addr(bad, 1).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod peer_info_tests {
    use super::*;

    #[test]
    fn peer_info_carries_the_live_metadata() {
        let snap = xone_net::peers::PeerSnapshot {
            id: alloy_primitives::B512::repeat_byte(0xab),
            name: "XDC/v2.6.8".into(),
            caps: vec!["eth/100".into(), "eth/101".into()],
            eth_version: 100,
            snap_version: 1,
            remote: Some("10.0.0.7:30303".parse().expect("addr")),
            inbound: true,
            trusted: true,
            r#static: true,
            asn: Some(64_512),
            client: None,
        };
        let p = peer_info(snap.clone());
        assert_eq!(p.asn, Some(64_512));
        assert_eq!(p.enr_client, None, "no entry in the record");
        let p = peer_info(xone_net::peers::PeerSnapshot {
            client: Some(xone_net::enr_client::ClientEntry {
                name: "Geth".into(),
                version: "1.10.0".into(),
            }),
            ..snap.clone()
        });
        assert_eq!(p.enr_client, Some(("Geth".into(), "1.10.0".into())));
        let p = peer_info(snap.clone());
        assert_eq!(p.name, "XDC/v2.6.8");
        assert_eq!(p.remote, "10.0.0.7:30303");
        assert!(p.inbound && p.trusted);
        assert_eq!(p.caps, ["eth/100", "eth/101"]);
        assert_eq!(p.eth_version, 100);
        assert_eq!(p.snap_version, 1);
        assert!(p.r#static);
        assert!(p.enode.ends_with("@10.0.0.7:30303"), "{}", p.enode);
        let p = peer_info(xone_net::peers::PeerSnapshot {
            remote: None,
            ..snap
        });
        assert_eq!(p.remote, "");
        assert!(!p.enode.contains('@'));
    }
}

fn parse_ancient_kind(kind: &str) -> Result<xone_db::Segment, RpcError> {
    match kind {
        "headers" | "header" => Ok(xone_db::Segment::Headers),
        "bodies" | "body" => Ok(xone_db::Segment::Bodies),
        "receipts" | "receipt" => Ok(xone_db::Segment::Receipts),
        _ => Err(RpcError::invalid_params(format!(
            "unknown ancient kind {kind:?}; expected headers, bodies, or receipts"
        ))),
    }
}

/// A walk over slots in key order: it calls its callback until the callback returns `false`.
type SlotWalk<'a> = dyn FnMut(&mut dyn FnMut(B256, U256) -> bool) -> Result<(), RpcError> + 'a;

/// The first `want` non-zero slots of account `ha` at or above `start`, in key order: the slots
/// `walk` reads from the base state, with the transaction `diffs` (oldest first) laid over them.
/// `walk` calls its callback in key order until the callback returns `false`.
fn page_slots(
    diffs: Option<&[xone_state::StateDiff]>,
    ha: B256,
    start: B256,
    want: usize,
    walk: &mut SlotWalk<'_>,
) -> Result<Vec<(B256, U256)>, RpcError> {
    let mut over: std::collections::BTreeMap<B256, U256> = Default::default();
    let mut cleared = false;
    for d in diffs.unwrap_or_default() {
        let h = d.hashed();
        if h.wiped.contains(&ha) || matches!(h.accounts.get(&ha), Some(None)) {
            cleared = true;
            over.clear();
        }
        for ((a, hs), v) in &h.storage {
            if *a == ha {
                over.insert(*hs, *v);
            }
        }
    }
    over.retain(|hs, _| *hs >= start);
    let mut slots: Vec<(B256, U256)> = Vec::new();
    if !cleared {
        // hidden base keys are skipped, not kept, so `want` kept slots always cover the page
        let limit = want;
        walk(&mut |k, v| {
            if !over.contains_key(&k) {
                slots.push((k, v));
            }
            slots.len() < limit
        })?;
    }
    slots.extend(over.into_iter().filter(|(_, v)| !v.is_zero()));
    slots.sort_by_key(|(k, _)| *k);
    Ok(slots)
}

#[cfg(test)]
mod page_slots_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use xone_state::StateDiff;

    fn hs(n: u8) -> B256 {
        keccak256(B256::with_last_byte(n))
    }

    /// The base slots 1 to 4, sorted by hashed key, walked from `start` until the callback stops.
    fn base_walk(
        start: B256,
        reads: &std::cell::Cell<usize>,
    ) -> impl FnMut(&mut dyn FnMut(B256, U256) -> bool) -> Result<(), RpcError> + '_ {
        let mut base: Vec<(B256, U256)> = (1..=4u8).map(|n| (hs(n), U256::from(n))).collect();
        base.sort_by_key(|(k, _)| *k);
        move |f| {
            for (k, v) in base.iter().filter(|(k, _)| *k >= start) {
                reads.set(reads.get() + 1);
                if !f(*k, *v) {
                    break;
                }
            }
            Ok(())
        }
    }

    fn sorted(mut v: Vec<(B256, U256)>) -> Vec<(B256, U256)> {
        v.sort_by_key(|(k, _)| *k);
        v
    }

    fn diff(a: Address, slots: &[(u8, u64)], wiped: bool) -> StateDiff {
        let mut d = StateDiff::default();
        for (n, v) in slots {
            d.storage
                .insert((a, B256::with_last_byte(*n)), U256::from(*v));
        }
        if wiped {
            d.wiped.insert(a);
        }
        d
    }

    #[test]
    fn a_page_reads_only_what_it_returns_and_lays_the_transaction_diffs_over_the_base() {
        let a = Address::repeat_byte(0x42);
        let ha = keccak256(a);
        let reads = std::cell::Cell::new(0);

        // no diffs: the first three of four slots, three reads plus none beyond the want
        let got = page_slots(None, ha, B256::ZERO, 3, &mut base_walk(B256::ZERO, &reads)).unwrap();
        let mut all: Vec<_> = (1..=4u8).map(|n| (hs(n), U256::from(n))).collect();
        all = sorted(all);
        assert_eq!(got, all[..3].to_vec());
        assert_eq!(reads.get(), 3, "the walk stops at the page");

        // slot 2 cleared, slot 5 added, slot 1 changed
        let d = [diff(a, &[(2, 0), (5, 5), (1, 10)], false)];
        let got = page_slots(
            Some(&d),
            ha,
            B256::ZERO,
            10,
            &mut base_walk(B256::ZERO, &reads),
        )
        .unwrap();
        let want = sorted(vec![
            (hs(1), U256::from(10u64)),
            (hs(3), U256::from(3u64)),
            (hs(4), U256::from(4u64)),
            (hs(5), U256::from(5u64)),
        ]);
        assert_eq!(got, want);

        // a wipe drops the base, and slots written after it stay
        let d = [diff(a, &[(1, 7)], false), diff(a, &[(6, 6)], true)];
        let got = page_slots(
            Some(&d),
            ha,
            B256::ZERO,
            10,
            &mut base_walk(B256::ZERO, &reads),
        )
        .unwrap();
        assert_eq!(got, vec![(hs(6), U256::from(6u64))]);

        // another account's diff changes nothing, and `start` is honoured
        let other = [diff(Address::repeat_byte(0x43), &[(1, 99)], false)];
        let start = all[2].0;
        let got = page_slots(Some(&other), ha, start, 10, &mut base_walk(start, &reads)).unwrap();
        assert_eq!(got, all[2..].to_vec());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        /// P8: a debug state page reads at most `want` plus two slots per overlaid key (one kept, one hidden)
        /// from the store, however large the account is, and returns the same first `want`
        /// slots as a model that applies the diffs to the whole account.
        #[test]
        fn a_page_reads_at_most_want_plus_overlay_slots_and_matches_the_model(
            base_n in 0usize..40,
            want in 1usize..6,
            start_n in 0usize..40,
            diffs in proptest::collection::vec(
                (proptest::collection::vec((0u8..48, 0u64..3), 0..4), proptest::bool::weighted(0.1)),
                0..3,
            ),
        ) {
            let a = Address::repeat_byte(0x42);
            let ha = keccak256(a);
            let mut base: Vec<(B256, U256)> =
                (1..=base_n as u8).map(|n| (hs(n), U256::from(100u64 + u64::from(n)))).collect();
            base.sort_by_key(|(k, _)| *k);
            let start = base.get(start_n).map_or(B256::ZERO, |(k, _)| *k);
            let ds: Vec<StateDiff> = diffs.iter().map(|(w, wipe)| diff(a, w, *wipe)).collect();

            let mut model: std::collections::BTreeMap<B256, U256> = Default::default();
            let mut keys = std::collections::BTreeSet::new();
            for (k, v) in &base {
                model.insert(*k, *v);
            }
            for (w, wipe) in &diffs {
                if *wipe {
                    model.clear();
                }
                for (n, v) in w {
                    let k = keccak256(B256::with_last_byte(*n));
                    keys.insert(k);
                    model.insert(k, U256::from(*v));
                }
            }
            let want_page: Vec<_> = model
                .into_iter()
                .filter(|(k, v)| *k >= start && !v.is_zero())
                .take(want)
                .collect();

            let reads = std::cell::Cell::new(0usize);
            let mut walk = |f: &mut dyn FnMut(B256, U256) -> bool| -> Result<(), RpcError> {
                for (k, v) in base.iter().filter(|(k, _)| *k >= start) {
                    reads.set(reads.get() + 1);
                    if !f(*k, *v) {
                        break;
                    }
                }
                Ok(())
            };
            let got = page_slots(Some(&ds), ha, start, want, &mut walk).unwrap();
            proptest::prop_assert!(reads.get() <= want + keys.len(), "{} reads", reads.get());
            proptest::prop_assert_eq!(&got[..want.min(got.len())], &want_page[..]);
        }
    }
}

#[cfg(test)]
mod head_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use xone_chainspec::Network;

    fn first_block() -> (xone_primitives::Header, xone_consensus::verify::Body) {
        use std::io::BufRead;

        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/vectors/replay/apothem-0-1800.jsonl.gz"
        );
        let file = std::fs::File::open(path).unwrap();
        let line = std::io::BufReader::new(flate2::read::GzDecoder::new(file))
            .lines()
            .nth(1)
            .unwrap()
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["n"], 1);
        let raw = alloy_primitives::hex::decode(value["raw"].as_str().unwrap()).unwrap();
        let block = <xone_net::eth::Block as alloy_rlp::Decodable>::decode(&mut &raw[..]).unwrap();
        let header = block.header;
        let body = xone_consensus::verify::Body {
            transactions: block
                .transactions
                .iter()
                .map(crate::services::from_wire)
                .collect(),
            uncles: block.uncles,
            withdrawals: None,
        };
        (header, body)
    }

    /// The node side of builder block validation (`flashbots_validateBuilderSubmissionV*`): before it runs
    /// anything, `validate_block` refuses an unknown parent, a parent outside the validation window, a
    /// gas limit that does not move toward the registered one, and a cancelled request. Apothem block 1
    /// on its genesis, no network; the checks after the run are in `rpc_builder_tests.rs`.
    #[test]
    fn validate_block_refuses_parent_window_gas_limit_and_cancel_before_running() {
        let net = Network::Apothem;
        let dir = std::env::temp_dir().join(format!(
            "xone-node-rpc-validate-block-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let (header, body) = first_block();
        core.import(header.clone(), body.clone(), crate::services::core::now())
            .unwrap();
        let state = RpcState::new(core.clone());
        // the builder rule moves the gas limit at most 1/1024 of the parent's per block; Apothem
        // block 1 jumps from the genesis limit, so the checked header keeps its parent's limit
        let parent_limit = core
            .hist
            .read()
            .header_by_hash(header.parent_hash)
            .unwrap()
            .into_owned()
            .gas_limit;
        let mut header = header;
        header.gas_limit = parent_limit;
        let go = AtomicBool::new(false);
        let check = |window: u64, registered: u64| xone_rpc::api::BlockCheckArgs {
            registered_gas_limit: registered,
            window,
            fee_recipient: header.coinbase,
        };
        let err =
            |r: Result<xone_rpc::api::BlockChecked, RpcError>| format!("{:?}", r.unwrap_err());

        let mut orphan = header.clone();
        orphan.parent_hash = B256::repeat_byte(0x99);
        let e = err(state.validate_block(&orphan, &body, &check(1, parent_limit), &go));
        assert!(e.contains("parent block not found"), "{e}");

        // the head is block 1 and the parent block 0: a window of 0 refuses it
        let e = err(state.validate_block(&header, &body, &check(0, parent_limit), &go));
        assert!(e.contains("outside validation window"), "{e}");

        // a registered limit four times the parent's: the expected limit moves up one step
        let e = err(state.validate_block(&header, &body, &check(1, parent_limit * 4), &go));
        assert!(e.contains("block gas limit mismatch"), "{e}");

        let e = err(state.validate_block(
            &header,
            &body,
            &check(1, parent_limit),
            &AtomicBool::new(true),
        ));
        assert!(e.contains("request cancelled"), "{e}");

        drop(state);
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn latest_and_header_lookup_share_history() {
        let net = Network::Apothem;
        let dir =
            std::env::temp_dir().join(format!("xone-node-rpc-head-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let (header, body) = first_block();
        core.import(header, body, crate::services::core::now())
            .unwrap();
        let rpc = RpcChain {
            core: core.clone(),
            progress: Arc::new(Progress::default()),
            peers: xone_net::peers::Peers::new(
                xone_net::peers::Config::new("rpc-head-test", core.spec.chain_id, core.genesis),
                secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
            )
            .0,
            pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
            mining: super::super::producer::MiningCtl::new(None, Default::default()),
            engine_choice: Mutex::new((None, None)),
            engine_invalid: Mutex::new(InvalidTips::default()),
            last_state_size: Mutex::new(None),
            builder: EngineBuilder::new(
                core.clone(),
                Arc::new(PoolShared::new(core.clone()).unwrap()),
                super::super::producer::GasTargets::new(60_000_000, None),
                Bytes::new(),
            ),
        };
        core.chain.set_head(0).unwrap();
        let (number, hash) = rpc.head();
        assert_eq!(number, 1);
        assert_eq!(rpc.hash_by_number(number), Some(hash));
        assert_ne!(core.head(), (number, hash));
        // while the tip's commit is in flight `chain_view` agrees with `head()`
        *rpc.last_state_size.lock().unwrap() = Some((hash, Default::default()));
        core.hist.mark_unpublished(1);
        assert!(rpc.state_size(hash, &AtomicBool::new(false)).is_err());
        assert_eq!(rpc.head().0, 0);
        assert_eq!(rpc.chain_view(None).head, rpc.head());
        assert!(rpc.chain_view(Some((1, 1))).hashes.is_empty());
        core.hist.mark_unpublished(u64::MAX);
        assert!(rpc.syncing().is_none());
        drop(rpc);
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `chain_view` must not wait on `engine_choice` while it holds the store
    /// read lock, because `set_engine_forkchoice` holds `engine_choice` while it takes
    /// the store write lock.
    #[test]
    fn engine_forkchoice_and_chain_view_do_not_deadlock() {
        let net = Network::Apothem;
        let dir = std::env::temp_dir().join(format!(
            "xone-node-rpc-engine-lock-order-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rpc = Arc::new(RpcChain {
            core: core.clone(),
            progress: Arc::new(Progress::default()),
            peers: xone_net::peers::Peers::new(
                xone_net::peers::Config::new(
                    "rpc-lock-order-test",
                    core.spec.chain_id,
                    core.genesis,
                ),
                secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
            )
            .0,
            pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
            mining: super::super::producer::MiningCtl::new(None, Default::default()),
            engine_choice: Mutex::new((None, None)),
            engine_invalid: Mutex::new(InvalidTips::default()),
            last_state_size: Mutex::new(None),
            builder: EngineBuilder::new(
                core.clone(),
                Arc::new(PoolShared::new(core.clone()).unwrap()),
                super::super::producer::GasTargets::new(60_000_000, None),
                Bytes::new(),
            ),
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let (r, t) = (rpc.clone(), tx.clone());
        // the forkchoice side: hold `engine_choice`, let a reader start, then take the
        // store write lock as `set_engine_forkchoice` does
        std::thread::spawn(move || {
            let g = r.engine_choice.lock().unwrap();
            let (r2, t2) = (r.clone(), t.clone());
            std::thread::spawn(move || {
                let v = r2.chain_view(Some((0, 0)));
                let _ = t2.send(("view", v.head.0));
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            r.core.chain.with_store_mut(|_| ());
            drop(g);
            let _ = t.send(("forkchoice", 0));
        });
        drop(tx);
        let mut done = Vec::new();
        for _ in 0..2 {
            match rx.recv_timeout(std::time::Duration::from_secs(5)) {
                Ok((who, _)) => done.push(who),
                Err(_) => panic!("lock-order deadlock: finished only {done:?}"),
            }
        }
        assert!(done.contains(&"view") && done.contains(&"forkchoice"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
#[path = "rpc_builder_tests.rs"]
mod builder_tests;

#[cfg(test)]
mod invalid_tips_tests {
    use super::*;

    fn invalid(st: Option<EngineStatus>) -> Option<Option<B256>> {
        match st {
            Some(EngineStatus::Invalid { latest_valid, .. }) => Some(latest_valid),
            _ => None,
        }
    }

    /// a refused payload sent again, and a child of it, are INVALID with the latest
    /// valid ancestor; an unrelated payload is not touched.
    #[test]
    fn a_refused_payload_and_its_descendants_stay_invalid() {
        let (good, bad, child, grandchild) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
            B256::repeat_byte(4),
        );
        let mut t = InvalidTips::default();
        t.note(bad, Some(good), "wrong state root".into());
        assert_eq!(invalid(t.status_of(bad, good)), Some(Some(good)));
        assert_eq!(invalid(t.status_of(child, bad)), Some(Some(good)));
        // the child was noted, so its own child is refused too
        assert_eq!(invalid(t.status_of(grandchild, child)), Some(Some(good)));
        assert!(t.status_of(B256::repeat_byte(9), good).is_none());
    }

    #[test]
    fn the_oldest_refused_payload_leaves_first() {
        let mut t = InvalidTips::default();
        for (_, i) in (0..=INVALID_TIPS).zip(0u64..) {
            t.note(B256::left_padding_from(&i.to_be_bytes()), None, "x".into());
        }
        assert_eq!(t.by_hash.len(), INVALID_TIPS);
        assert!(t.status_of(B256::ZERO, B256::repeat_byte(0xee)).is_none());
    }

    /// A refused root's hit count leaves with the root: distinct refused payloads, each hit once,
    /// keep at most [`INVALID_TIPS`] counts.
    #[test]
    fn hit_counts_leave_with_their_evicted_root() {
        let mut t = InvalidTips::default();
        for i in 0..4 * INVALID_TIPS as u64 {
            let h = B256::left_padding_from(&i.to_be_bytes());
            t.note(h, None, "x".into());
            assert!(invalid(t.status_of(h, B256::ZERO)).is_some());
        }
        assert_eq!(t.by_hash.len(), INVALID_TIPS);
        assert!(t.hits.len() <= INVALID_TIPS, "{} hit counts", t.hits.len());
    }

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// Property: after any run of refused payloads (three payloads share a root) and
        /// status queries, both maps stay within [`INVALID_TIPS`] and every hit count belongs to
        /// a root that is still noted.
        #[test]
        fn hit_counts_never_outlive_their_root(
            ops in proptest::collection::vec((0u64..1_600, any::<bool>()), 1..2_500),
        ) {
            let id = |i: u64| B256::left_padding_from(&i.to_be_bytes());
            let mut t = InvalidTips::default();
            for (h, hit) in ops {
                if hit {
                    let _ = t.status_of(id(h), B256::ZERO);
                } else {
                    t.note_from(id(h), None, "x".into(), id(10_000 + h / 3));
                }
                prop_assert!(t.by_hash.len() <= INVALID_TIPS);
                prop_assert!(t.hits.len() <= INVALID_TIPS, "{} hit counts", t.hits.len());
            }
            let roots: std::collections::HashSet<B256> = t.by_hash.values().map(|v| v.2).collect();
            prop_assert!(t.hits.keys().all(|r| roots.contains(r)));
        }
    }
}

#[cfg(test)]
mod jwt_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// a missing authrpc secret is created (32 bytes hex, 0600) under Ethereum rules; the default path is
    /// `<datadir>/jwt.hex` there and unset on XDC chains.
    #[test]
    fn builder_extradata_defaults_to_the_client_stamp_under_ethereum_rules() {
        let d = builder_extra(None, true);
        let want = format!(
            "xone/v{}/{}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        );
        assert_eq!(d.as_ref(), &want.as_bytes()[..want.len().min(32)]);
        assert!(d.len() <= 32);
        assert_eq!(
            builder_extra(Some("my-validator"), true).as_ref(),
            b"my-validator"
        );
        assert!(
            builder_extra(Some(""), true).is_empty(),
            "explicit empty stays empty"
        );
        assert!(builder_extra(None, false).is_empty(), "XDC unchanged");
    }

    /// JWT secret mode check up front: the start checks every secret it will load before anything opens, and
    /// the refusal names the flag that gave the file.
    #[cfg(unix)]
    #[test]
    fn jwt_preflight_names_the_flag_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-jwt-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jwt.hex");
        std::fs::write(&path, "55".repeat(32)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut cfg = crate::Config {
            datadir: dir.join("data"),
            ..crate::Config::default()
        };
        // --rpc.jwtsecret: refused only when HTTP or WS will load it
        cfg.http.jwt_secret = Some(path.clone());
        cfg.ws.jwt_secret = Some(path.clone());
        jwt_preflight(&cfg, false).expect("HTTP and WS off: the secret is not loaded");
        cfg.http.enabled = true;
        let e = jwt_preflight(&cfg, false).expect_err("0644 --rpc.jwtsecret");
        assert!(
            e.starts_with("--rpc.jwtsecret ") && e.contains("chmod 600"),
            "{e}"
        );
        cfg.http.enabled = false;
        cfg.ws.enabled = true;
        let e = jwt_preflight(&cfg, false).expect_err("0644 --rpc.jwtsecret on WS");
        assert!(e.starts_with("--rpc.jwtsecret "), "{e}");
        cfg.ws.enabled = false;
        // --authrpc.jwtsecret, on an XDC chain and under Ethereum rules: a 0644 file loads (it
        // warns), a malformed one is refused and the error names the flag
        cfg.authrpc.jwt_secret = Some(path.clone());
        for eth in [false, true] {
            jwt_preflight(&cfg, eth).expect("0644 --authrpc.jwtsecret loads");
        }
        let bad = dir.join("bad.hex");
        std::fs::write(&bad, "not hex").unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o644)).unwrap();
        cfg.authrpc.jwt_secret = Some(bad.clone());
        for eth in [false, true] {
            let e = jwt_preflight(&cfg, eth).expect_err("malformed --authrpc.jwtsecret");
            assert!(e.starts_with("--authrpc.jwtsecret "), "{e}");
        }
        // the default <datadir>/jwt.hex of an Ethereum chain is created at start when missing
        cfg.authrpc.jwt_secret = None;
        jwt_preflight(&cfg, true).expect("a missing default secret is created later");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        cfg.http.enabled = true;
        cfg.authrpc.jwt_secret = Some(path.clone());
        jwt_preflight(&cfg, false).expect("0600 loads");
        assert!(load_authrpc_jwt_secret(&dir.join("missing"))
            .unwrap_err()
            .starts_with("--authrpc.jwtsecret "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a secret readable or writable by the group or others is refused, with a
    /// clear error that names the path, the mode, and `chmod 600`, never the secret.
    /// Mode 0600 and 0400 still load.
    #[cfg(unix)]
    #[test]
    fn audit_gap1341_a_wide_jwt_secret_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-gap1341-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jwt.hex");
        let hex = "11".repeat(32);
        std::fs::write(&path, &hex).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_jwt_secret(&path).expect_err("0644 must be refused");
        assert!(err.contains("644") && err.contains("jwt.hex"), "{err}");
        assert!(err.contains("chmod 600"), "{err}");
        assert!(!err.contains(&hex), "the secret is never printed");
        for m in [0o100640, 0o100604, 0o100620, 0o100660, 0o100222] {
            let e = jwt_mode_ok(&path, m).expect_err("wide mode");
            assert!(e.contains("chmod 600"), "{m:o}: {e}");
            assert!(!e.contains(&hex), "{m:o}: {e}");
        }
        for m in [0o100600, 0o100400] {
            jwt_mode_ok(&path, m).unwrap_or_else(|e| panic!("{m:o}: {e}"));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_jwt_secret(&path).unwrap(), [0x11u8; 32]);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(load_jwt_secret(&path).unwrap(), [0x11u8; 32]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The authrpc secret (`--authrpc.jwtsecret`, `<datadir>/jwt.hex`) that the group or other
    /// users can read loads, as in geth and reth, with one warning per path that names the path
    /// and the mode and says to use 0600, never the secret. 0600 and 0400 load without a warning.
    /// Malformed content is still refused, and `--rpc.jwtsecret` still refuses a readable file.
    #[cfg(unix)]
    #[test]
    fn a_readable_authrpc_secret_loads_with_one_warning() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::Builder::new()
            .prefix("xone-authrpc-warn")
            .tempdir()
            .unwrap();
        let dir = tmp.path();
        let path = dir.join("jwtsecret");
        let hex = "11".repeat(32);
        std::fs::write(&path, &hex).unwrap();
        for m in [0o644, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
            let (secret, warning) =
                authrpc_jwt_secret(&path).unwrap_or_else(|e| panic!("{m:o}: {e}"));
            assert_eq!(secret, [0x11u8; 32], "{m:o}");
            let w = warning.unwrap_or_else(|| panic!("{m:o}: no warning"));
            assert!(
                w.contains(&format!(
                    "--authrpc.jwtsecret {} has mode {m:o}:",
                    path.display()
                )),
                "{w}"
            );
            assert!(w.contains("use mode 0600"), "{w}");
            assert!(!w.contains(&hex), "the secret is never printed");
            assert_eq!(
                load_authrpc_jwt_secret(&path).unwrap(),
                [0x11u8; 32],
                "{m:o}"
            );
            assert_eq!(
                load_or_create_jwt_secret(&path).unwrap(),
                [0x11u8; 32],
                "{m:o}"
            );
            // --rpc.jwtsecret keeps the refusal
            let e = load_jwt_secret(&path).expect_err("--rpc.jwtsecret 0644/0666");
            assert!(
                e.starts_with("--rpc.jwtsecret ") && e.contains("chmod 600"),
                "{e}"
            );
        }
        for m in [0o100640, 0o100604, 0o100620, 0o100602, 0o100660] {
            assert!(authrpc_jwt_mode_warning(&path, m).is_some(), "{m:o}");
        }
        for m in [0o600, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
            let (secret, warning) =
                authrpc_jwt_secret(&path).unwrap_or_else(|e| panic!("{m:o}: {e}"));
            assert_eq!(secret, [0x11u8; 32], "{m:o}");
            assert_eq!(warning, None, "{m:o}");
        }
        // malformed content is refused at every mode
        let bad = dir.join("bad");
        for (content, m) in [("not hex", 0o644), ("11", 0o666), ("zz", 0o600)] {
            std::fs::write(&bad, content).unwrap();
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(m)).unwrap();
            let e = load_authrpc_jwt_secret(&bad).expect_err("malformed");
            assert!(
                e.contains("not a 32-byte hex secret") && e.starts_with("--authrpc.jwtsecret "),
                "{m:o}: {e}"
            );
        }
        // one line per path
        let once = dir.join("once");
        assert!(warn_once_per_path(&once, "test warning"));
        assert!(!warn_once_per_path(&once, "test warning"));
    }

    /// A symlink is followed, as before: the mode check is on the opened
    /// target fd, not on the link. A 0600 target still loads; a 0644 target
    /// is refused.
    #[cfg(unix)]
    #[test]
    fn audit_gap1341_a_symlink_to_the_secret_uses_the_opened_fd() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-gap1341-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("jwt.hex");
        let link = dir.join("jwt.link");
        let hex = "11".repeat(32);
        std::fs::write(&target, &hex).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(load_jwt_secret(&link).unwrap(), [0x11u8; 32]);
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_jwt_secret(&link).expect_err("0644 target must be refused");
        assert!(err.contains("644") && err.contains("jwt.link"), "{err}");
        assert!(err.contains("chmod 600"), "{err}");
        assert!(!err.contains(&hex), "the secret is never printed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// snapshot-serve and Influx token files get the same 0600 rule as the JWT.
    #[cfg(unix)]
    #[test]
    fn a_wide_secret_text_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-hunt027-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, "s3cret-token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_secret_text("--snapshot.serve-token-file", &path).expect_err("0644");
        assert!(err.contains("--snapshot.serve-token-file"), "{err}");
        assert!(
            err.contains("chmod 600") && !err.contains("s3cret"),
            "{err}"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_text("x", &path).unwrap(), "s3cret-token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// every owner-readable mode: the file is read exactly when group and other have no bits, and the
    /// error never carries the content.
    #[cfg(unix)]
    #[test]
    fn a_secret_text_file_is_read_only_at_owner_only_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-secret-modes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, "dummy-token\n").unwrap();
        for mode in (0o400..=0o777u32).filter(|m| m & 0o400 != 0) {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let got = read_secret_text("--x", &path);
            if mode & 0o077 == 0 {
                assert_eq!(got.as_deref(), Ok("dummy-token"), "mode {mode:o}");
            } else {
                let e = got.expect_err(&format!("mode {mode:o} must be refused"));
                assert!(e.contains("--x") && !e.contains("dummy"), "{e}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authrpc_secret_is_created_under_ethereum_rules() {
        let dir = std::env::temp_dir().join(format!("xone-jwt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = crate::Config {
            datadir: dir.clone(),
            ..crate::Config::default()
        };
        assert_eq!(
            authrpc_jwt_path(&cfg, false),
            None,
            "XDC: authrpc stays off"
        );
        let path = authrpc_jwt_path(&cfg, true).unwrap();
        assert_eq!(path, dir.join("jwt.hex"));
        assert!(
            load_jwt_secret(&path).is_err(),
            "the plain loader never creates"
        );
        let first = load_or_create_jwt_secret(&path).unwrap();
        assert_ne!(first, [0u8; 32]);
        assert_eq!(std::fs::read_to_string(&path).unwrap().len(), 64);
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&path).unwrap().permissions()
            ) & 0o777,
            0o600
        );
        assert_eq!(load_or_create_jwt_secret(&path).unwrap(), first, "reused");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod service_new_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::services::producer::{BftPool, GasTargets, MiningCtl};
    use xone_chainspec::Network;

    struct Harness {
        core: Arc<Core>,
        dir: std::path::PathBuf,
        _keep: (tokio::runtime::Runtime, super::super::net::NetService),
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// An `RpcService` over a fresh Apothem datadir; `before` is the `core` count just before `new`.
    fn service(
        tag: &str,
        edit: impl FnOnce(&mut Config),
    ) -> (Harness, usize, Result<RpcService, String>) {
        let net = Network::Apothem;
        let dir = std::env::temp_dir().join(format!("xone-node-rpc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let mut cfg = Config {
            datadir: dir.clone(),
            ..Config::default()
        };
        cfg.p2p.no_discover = true;
        cfg.ipc.disabled = true;
        edit(&mut cfg);
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let pc = xone_net::peers::Config::new("rpc-new-test", core.spec.chain_id, core.genesis);
        let (peers, _events) = xone_net::peers::Peers::new(pc.clone(), key);
        let runtime = || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        };
        let net_svc =
            super::super::net::NetService::new(&cfg, runtime(), peers, key, &pc, false).unwrap();
        let rt = runtime();
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let before = Arc::strong_count(&core);
        let r = RpcService::new(
            &cfg,
            rt.handle().clone(),
            core.clone(),
            Arc::new(Progress::default()),
            pool,
            net_svc.handle(),
            None,
            Arc::new(Default::default()),
            GasTargets::new(60_000_000, None),
            MiningCtl::new(None, Default::default()),
            BftPool::new(),
            None,
            crate::Shutdown::default(),
        );
        (
            Harness {
                core,
                dir,
                _keep: (rt, net_svc),
            },
            before,
            r,
        )
    }

    /// an `RpcService::new` that fails leaves no witness task holding `core`.
    #[test]
    fn failed_rpc_service_new_releases_the_core() {
        let (h, before, r) = service("new-fails", |cfg| {
            cfg.sync.witness_precompute = 2;
            // fails after the witness cache is made: an unknown namespace is a startup error
            cfg.http.enabled = true;
            cfg.http.api = vec!["nosuch".into()];
        });
        assert!(r.is_err());
        // the pool made for `new` was dropped with it
        assert!(Arc::strong_count(&h.core) < before);
        assert_eq!(Arc::strong_count(&h.core), 1);
    }

    /// stop and start cycles do not grow `core.hubs`, and new settings on a
    /// shared HTTP+WS port are refused instead of dropped.
    #[test]
    fn stop_start_http_keeps_core_hubs_and_refuses_shared_port_settings() {
        let (h, _, r) = service("stop-start", |cfg| {
            cfg.http.enabled = true;
            cfg.http.port = 0;
        });
        let svc = r.unwrap();
        svc.listeners.start_seeded().unwrap();
        let hubs = || h.core.hubs.lock().unwrap().len();
        let n = hubs();
        let cycle = || {
            assert!(svc.listeners.stop_kind("http"));
            assert!(svc
                .listeners
                .start_kind("http", None, None, None, None, None)
                .unwrap());
        };
        // a live connection of the first listener holds its `Rpc`
        let live = svc
            .listeners
            .http
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .rpc
            .clone();
        for _ in 0..3 {
            cycle();
        }
        // so its subscriptions still get blocks
        assert!(h
            .core
            .hubs
            .lock()
            .unwrap()
            .iter()
            .any(|x| Arc::ptr_eq(x, &live.hub)));
        drop(live);
        // with no connection left, the replaced hubs go (an aborted accept loop drops its `Rpc`
        // shortly after the abort)
        let mut settled = false;
        for _ in 0..100 {
            cycle();
            if hubs() == n {
                settled = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(settled, "core.hubs stays at {} (expected {n})", hubs());
        svc.listeners.release();
        drop(svc);

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (_h, _, r) = service("shared", |cfg| {
            cfg.http.enabled = true;
            cfg.ws.enabled = true;
            cfg.http.port = port;
            cfg.ws.port = port;
        });
        let svc = r.unwrap();
        svc.listeners.start_seeded().unwrap();
        assert!(svc.listeners.stop_kind("http"));
        let narrowed = svc
            .listeners
            .start_kind("http", None, None, None, Some("eth".into()), None);
        assert!(narrowed.is_err(), "{narrowed:?}");
        assert!(svc
            .listeners
            .start_kind("http", None, None, None, None, None)
            .unwrap());
        svc.listeners.release();
    }
}

#[cfg(test)]
mod task_flag_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// a history task that panics still frees its kind for the next call.
    #[test]
    fn a_panicking_history_task_releases_its_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        spawn_task(&flag, "x", "panicking-task", || panic!("boom")).unwrap();
        let started = Instant::now();
        while flag.load(Ordering::SeqCst) {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "flag still held"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        spawn_task(&flag, "x", "next-task", || Ok(String::new())).unwrap();
    }
}

#[cfg(test)]
mod witness_cache_tests {
    use super::*;
    use xone_rpc::exec_witness::ExecutionWitness;

    fn w(tag: u8) -> ExecutionWitness {
        ExecutionWitness {
            codes: vec![Bytes::from(vec![tag])],
            ..Default::default()
        }
    }

    /// the cache keeps the last `cap` heads, answers only for the hash it holds at a
    /// number, and a lower head (a reorg) drops what is above it.
    #[test]
    fn keeps_the_last_heads_and_drops_reorged_ones() {
        let c = WitnessCache::new(3);
        let h = |i: u8| B256::repeat_byte(i);
        for n in 1..=5u8 {
            c.put(u64::from(n), h(n), w(n));
        }
        assert_eq!(c.len(), 3);
        assert_eq!(c.get(2, h(2)), None);
        assert_eq!(c.get(5, h(5)), Some(w(5)));
        // another block at a held number is not answered from the cache
        assert_eq!(c.get(4, h(9)), None);
        // a reorg to a new block 4 drops the old 4 and 5
        c.put(4, h(40), w(40));
        assert_eq!((c.get(5, h(5)), c.get(4, h(4))), (None, None));
        assert_eq!(c.get(4, h(40)), Some(w(40)));
        assert_eq!(c.get(3, h(3)), Some(w(3)));
        assert_eq!(c.hits.load(Ordering::Relaxed), 3);
        assert_eq!(c.made.load(Ordering::Relaxed), 6);
    }
}

#[cfg(test)]
mod engine_ipc_tests {
    use super::*;

    /// The engine IPC socket and the JWT port share one set of limits: the public bucket and C3
    /// concurrency are lifted, the body and response caps are the Engine API's, and the socket
    /// takes only a few connections.
    #[test]
    fn engine_limits_lift_the_public_caps() {
        let public = Limits::default();
        let e = engine_limits(&public);
        assert!(e.body_bytes >= ENGINE_BODY_BYTES && e.body_bytes > public.body_bytes);
        assert!(e.response_bytes >= ENGINE_BODY_BYTES);
        assert!(e.bucket_burst > public.bucket_burst);
        assert!(e.bucket_per_sec > public.bucket_per_sec);
        assert!(e.class_concurrency[3] > public.class_concurrency[3]);
        assert_eq!(
            e.ipc_connections,
            ENGINE_IPC_CONNECTIONS.min(public.ipc_connections)
        );
    }

    /// `--rpc.trace.maxitems` reaches the RPC limits, and its default is the 1,000-item cap.
    #[test]
    fn trace_item_cap_reaches_the_rpc_limits() {
        let mut cfg = crate::config::Config::default();
        assert_eq!(limits(&cfg.limits, cfg.sync.cache_mb).trace_items, 1_000);
        cfg.set("rpc.trace.maxitems", "25").unwrap();
        assert_eq!(limits(&cfg.limits, cfg.sync.cache_mb).trace_items, 25);
        cfg.set("rpc.trace.maxitems", "0").unwrap();
        assert_eq!(limits(&cfg.limits, cfg.sync.cache_mb).trace_items, 0);
        assert!(cfg.set("rpc.trace.maxitems", "-1").is_err());
    }

    /// The RPC cap flags reach the RPC limits, their defaults are today's values, and a zero is refused.
    #[test]
    fn rpc_cap_flags_reach_the_rpc_limits() {
        use std::time::Duration;
        let mut cfg = crate::config::Config::default();
        let d = Limits::default();
        let l = |c: &crate::config::Config| limits(&c.limits, c.sync.cache_mb);
        let (g, w) = (l(&cfg), &d);
        assert_eq!(
            (g.log_query_limit, g.filters_max, g.subs_per_conn),
            (w.log_query_limit, w.filters_max, w.subs_per_conn)
        );
        assert_eq!(
            (
                g.http_header_timeout,
                g.http_body_timeout,
                g.http_write_timeout
            ),
            (
                w.http_header_timeout,
                w.http_body_timeout,
                w.http_write_timeout
            )
        );
        assert_eq!(cfg.limits.rpc_call_memory_bytes, 0);
        for (k, v) in [
            ("rpc.logquerylimit", "7"),
            ("rpc.max-filters", "8"),
            ("rpc.max-subscriptions-per-connection", "9"),
            ("http.readtimeout", "11s"),
            ("http.readheadertimeout", "12s"),
            ("http.writetimeout", "13s"),
            ("rpc.evm-memory-limit", "65536"),
        ] {
            cfg.set(k, v).unwrap();
        }
        let g = l(&cfg);
        assert_eq!(
            (g.log_query_limit, g.filters_max, g.subs_per_conn),
            (7, 8, 9)
        );
        assert_eq!(g.http_body_timeout, Duration::from_secs(11));
        assert_eq!(g.http_header_timeout, Duration::from_secs(12));
        assert_eq!(g.http_write_timeout, Duration::from_secs(13));
        assert_eq!(cfg.limits.rpc_call_memory_bytes, 65536);
        cfg.set("rpc.logquerylimit", "0").unwrap();
        assert_eq!(l(&cfg).log_query_limit, usize::MAX);
        for k in [
            "rpc.max-filters",
            "rpc.max-subscriptions-per-connection",
            "http.readtimeout",
            "http.readheadertimeout",
            "http.writetimeout",
        ] {
            assert!(cfg.set(k, "0").is_err(), "{k}");
        }
    }

    /// A group- or other-writable directory without the sticky bit is warned about; an owner-only
    /// or sticky one is not.
    #[test]
    fn ipc_parent_warning_flags_an_open_directory() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("xone-ipcdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let set =
            |m: u32| std::fs::set_permissions(&base, std::fs::Permissions::from_mode(m)).unwrap();
        let sock = base.join("engine.ipc");
        set(0o700);
        assert!(ipc_parent_warning(&sock).is_none());
        set(0o777);
        assert!(ipc_parent_warning(&sock).unwrap().contains("sticky"));
        set(0o1777);
        assert!(ipc_parent_warning(&sock).is_none());
        set(0o700);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod sole_handle_tests {
    use super::*;

    /// a shared handle must stop the listener setup, not fall back to the default registry
    #[test]
    fn a_shared_handle_is_an_error() {
        let mut one = Arc::new(0u8);
        assert!(sole_handle(&mut one).is_ok());
        let _other = one.clone();
        assert_eq!(
            sole_handle(&mut one).unwrap_err(),
            "rpc: listener handle already shared"
        );
    }
}
