//! `newHeads`, `logs` and `newPendingTransactions` (geth `eth/filters/api.go`). The hub fans an event
//! out to the out-queue of each subscribing connection. The queue is bounded by message count
//! (ADR-007 Q13, 1,024 messages) and by [`crate::outbox::MAX_QUEUE_BYTES`] bytes; a subscriber
//! whose queue is full is dropped, never waited for. There is no replay: events published while
//! a client is disconnected are gone (the documented event gap).

use crate::{
    json::{decode_receipts, h256, header_json, log_index, log_json, Loc},
    outbox::Outbox,
    types::{parse_address, parse_hash, RpcError},
    unix_time_ms,
};
use alloy_primitives::{Address, Bytes, B256};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Condvar, Mutex, PoisonError,
    },
    time::Duration,
};
use tokio::sync::mpsc::error::TrySendError;
use xone_primitives::Header;

/// geth `filters.FilterCriteria` for logs: any of `addresses` and, per position, any of the topics.
/// geth `maxTopics`: LOG0 to LOG4.
pub const MAX_TOPICS: usize = 4;
/// geth `maxSubTopics`.
pub const MAX_SUB_TOPICS: usize = 1000;
/// geth-XDC `ethconfig.Defaults.LogQueryLimit`: addresses, and alternatives per position.
pub const LOG_QUERY_LIMIT: usize = 1000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub addresses: Vec<Address>,
    pub topics: Vec<Vec<B256>>,
}

impl LogFilter {
    /// Parses `{"address": a | [a], "topics": [null | h | [h | null]]}` as geth-XDC
    /// `FilterCriteria.UnmarshalJSON` and `GetLogs` do; `xdc` addresses are accepted. Shape errors
    /// fail here, before any storage read:
    /// - `blockHash` together with `fromBlock` or `toBlock`;
    /// - `topics` that is not an array, more than [`MAX_TOPICS`] positions, a position that is
    ///   not null, a hash or an array of them, or more than [`MAX_SUB_TOPICS`] alternatives;
    /// - more than [`LOG_QUERY_LIMIT`] addresses or alternatives in one position.
    ///
    /// A null among alternatives makes the position a wildcard, and geth stops reading that
    /// position there.
    pub fn parse(o: &serde_json::Map<String, Value>) -> Result<Self, RpcError> {
        Self::parse_with(o, LOG_QUERY_LIMIT)
    }

    /// [`Self::parse`] with `limit` as the most addresses, and alternatives per topic position
    /// (`--rpc.logquerylimit`).
    pub fn parse_with(o: &serde_json::Map<String, Value>, limit: usize) -> Result<Self, RpcError> {
        let set = |k: &str| o.get(k).is_some_and(|v| !v.is_null());
        if set("blockHash") && (set("fromBlock") || set("toBlock")) {
            return Err(RpcError::invalid_params(
                "cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other",
            ));
        }
        let mut f = Self::default();
        match o.get("address") {
            Some(Value::String(s)) => f.addresses.push(parse_address(s)?),
            Some(Value::Array(a)) => {
                for x in a {
                    let s = x
                        .as_str()
                        .ok_or_else(|| RpcError::invalid_params("invalid address"))?;
                    f.addresses.push(parse_address(s)?);
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => return Err(RpcError::invalid_params("invalid addresses in query")),
        }
        let ts = match o.get("topics") {
            Some(Value::Array(ts)) => ts.as_slice(),
            Some(Value::Null) | None => &[],
            Some(_) => return Err(RpcError::invalid_params("invalid topic(s)")),
        };
        if ts.len() > MAX_TOPICS {
            return Err(RpcError::invalid_params("exceed max topics"));
        }
        for t in ts {
            f.topics.push(match t {
                Value::Null => vec![],
                Value::String(s) => vec![parse_hash(s)?],
                Value::Array(a) => {
                    if a.len() > MAX_SUB_TOPICS {
                        return Err(RpcError::invalid_params("exceed max topics"));
                    }
                    let mut alts = vec![];
                    for x in a {
                        match x {
                            // null component: match all
                            Value::Null => {
                                alts.clear();
                                break;
                            }
                            Value::String(s) => alts.push(parse_hash(s)?),
                            _ => return Err(RpcError::invalid_params("invalid topic(s)")),
                        }
                    }
                    alts
                }
                _ => return Err(RpcError::invalid_params("invalid topic(s)")),
            });
        }
        if f.addresses.len() > limit || f.topics.iter().any(|t| t.len() > limit) {
            return Err(RpcError::invalid_params(
                "exceed max addresses or topics per search position",
            ));
        }
        Ok(f)
    }

    /// geth `bloomFilter`: false when the block bloom rules out every log this filter matches.
    /// A true answer is no proof: [`Self::matches`] still decides each log.
    pub fn may_match(&self, bloom: &alloy_primitives::Bloom) -> bool {
        use alloy_primitives::BloomInput;
        let has = |b: &[u8]| bloom.contains_input(BloomInput::Raw(b));
        (self.addresses.is_empty() || self.addresses.iter().any(|a| has(a.as_slice())))
            && self
                .topics
                .iter()
                .all(|alts| alts.is_empty() || alts.iter().any(|t| has(t.as_slice())))
    }

    /// geth `filterLogs`.
    pub fn matches(&self, address: Address, topics: &[B256]) -> bool {
        if !self.addresses.is_empty() && !self.addresses.contains(&address) {
            return false;
        }
        if self.topics.len() > topics.len() {
            return false;
        }
        self.topics
            .iter()
            .zip(topics)
            .all(|(want, have)| want.is_empty() || want.contains(have))
    }
}

#[derive(Debug, Clone)]
pub enum Kind {
    NewHeads,
    Logs(LogFilter),
    /// geth `NewPendingTransactions(fullTx *bool)`: hashes, or `newRPCPendingTransaction` objects.
    PendingTransactions {
        full: bool,
    },
    /// geth `DownloaderAPI.Syncing`; the transport feeds it ([`syncing_status`]).
    Syncing,
    /// `admin_peerEvents`: `{type, peer}` when a peer is added or dropped.
    PeerEvents,
    /// The block is on the device (store durability is `Durable`).
    Persisted,
    /// The highest QC-committed V2 block moved (the `finalized` tag).
    Finalized,
    /// Transaction lifecycle stream (`txLifecycle`): hashes and reasons only.
    TxLifecycle,
    /// `xdposEvents`: XDPoS V2 consensus events seen in canonical blocks; the mask holds
    /// the selected [`XDPOS_KINDS`] bits.
    Xdpos(u8),
    /// geth `debug_subscribe("traceChain", start, end, config?)`: a per-subscription feed
    /// (the transport's `trace_feeds`) sends one notification per block; no publisher fans to it.
    TraceChain {
        start: u64,
        end: u64,
        config: Option<Value>,
    },
    /// geth `transactionReceipts`: per new canonical block, the receipts (as
    /// `eth_getTransactionReceipt`) of its transactions, or of the listed ones only. `chain_id`
    /// is the listener's, set by the transport.
    Receipts {
        hashes: Vec<B256>,
        chain_id: u64,
    },
    /// `executionWitnesses` (Erigon's name): per new canonical block, its EIP-8025 `StatelessInput`
    /// as hex SSZ, from the witness `--witness.precompute` made ([`Hub::publish_witness`]).
    ExecutionWitnesses,
}

/// Inputs one `executionWitnesses` subscriber may have queued; a full queue drops the oldest.
pub const WITNESS_QUEUE: usize = 16;

/// `executionWitnesses` inputs dropped from a full queue (`xone_witness_stream_evicted_total`).
pub static WITNESS_EVICTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// geth `maxTxHashes` of one `transactionReceipts` subscription.
pub const MAX_RECEIPT_HASHES: usize = 200;

/// geth `eth/downloader/api.go` `SyncingResult` (`{"syncing": true, "status": SyncProgress}`, the
/// progress struct without JSON tags: Go field names, decimal numbers) while syncing, `false` once in
/// sync. The fields xOne does not track are 0.
pub fn syncing_status(s: Option<(u64, u64, u64)>) -> Value {
    let Some((start, cur, high)) = s else {
        return json!(false);
    };
    let mut st = serde_json::Map::new();
    for k in [
        "StartingBlock",
        "CurrentBlock",
        "HighestBlock",
        "PulledStates",
        "KnownStates",
        "SyncedAccounts",
        "SyncedAccountBytes",
        "SyncedBytecodes",
        "SyncedBytecodeBytes",
        "SyncedStorage",
        "SyncedStorageBytes",
        "HealedTrienodes",
        "HealedTrienodeBytes",
        "HealedBytecodes",
        "HealedBytecodeBytes",
        "HealingTrienodes",
        "HealingBytecode",
        "SyncedAccessLists",
        "TotalAccessLists",
        "TrieGenProgress",
        "TxIndexFinishedBlocks",
        "TxIndexRemainingBlocks",
        "StateIndexRemaining",
        "TrienodeIndexRemaining",
        "HistoryBackfillFinishedBlocks",
        "HistoryBackfillRemainingBlocks",
    ] {
        st.insert(k.into(), json!(0));
    }
    st.insert("StartingBlock".into(), json!(start));
    st.insert("CurrentBlock".into(), json!(cur));
    st.insert("HighestBlock".into(), json!(high));
    json!({"syncing": true, "status": st})
}

/// A log to publish: the filter fields and the full JSON.
pub struct LogEvent {
    pub address: Address,
    pub topics: Vec<B256>,
    pub json: Value,
}

struct Sub {
    id: String,
    conn: u64,
    kind: Kind,
    tx: Outbox,
    /// Notifications start once the `eth_subscribe` reply is queued ([`Hub::activate`]).
    active: bool,
    /// `executionWitnesses` only: (number, input) not yet sent, oldest first, at most [`WITNESS_QUEUE`].
    queue: std::collections::VecDeque<(u64, String)>,
    /// Notifications raised while the subscription is inactive, sent in order on activation (geth's
    /// `Notifier` buffers them the same way); at most the connection outbox's own message and byte
    /// caps, then the subscription is dropped as a slow consumer.
    pending: Vec<String>,
    pending_bytes: usize,
}

/// Why [`Hub::subscribe_bounded`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubRefused {
    PerConnection(usize),
    Total(usize),
    /// `executionWitnesses` without `--witness.precompute`.
    WitnessOff,
}

#[derive(Default)]
pub struct Hub {
    subs: Mutex<(u64, Vec<Sub>)>,
    /// Blocks published so far; [`Hub::wait_block`] sleeps until it moves.
    ticks: (Mutex<u64>, Condvar),
    /// Requests inside `eth_sendRawTransactionSync`, see [`Hub::sync_slot`].
    sync_waiters: AtomicUsize,
    /// `--rpc.xdc-prefix`: geth-XDC writes pushed logs, heads and transactions with `xdc` too.
    xdc_prefix: bool,
    /// `--witness.precompute` is on: `executionWitnesses` can be served ([`Hub::enable_witness_stream`]).
    witness_stream: std::sync::atomic::AtomicBool,
}

/// One waiting `eth_sendRawTransactionSync` request; the slot frees on drop.
pub struct SyncSlot<'a>(&'a AtomicUsize);

impl Drop for SyncSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Hub {
    pub fn with_xdc_prefix(xdc_prefix: bool) -> Self {
        Self {
            xdc_prefix,
            ..Self::default()
        }
    }

    /// The number of blocks published so far.
    pub fn ticks(&self) -> u64 {
        *self.ticks.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the waiters: a block was published.
    fn tick(&self) {
        *self.ticks.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.ticks.1.notify_all();
    }

    /// Blocks until a block is published after `seen` or `max` passes; returns the tick count.
    pub fn wait_block(&self, seen: u64, max: Duration) -> u64 {
        let g = self.ticks.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (g, _) = self
            .ticks
            .1
            .wait_timeout_while(g, max, |t| *t <= seen)
            .unwrap_or_else(PoisonError::into_inner);
        *g
    }

    /// A slot for a request that waits for a receipt, `None` when `max` requests already wait.
    /// These waits do not hold a class permit, so this bound keeps them from filling the pool of
    /// handler threads.
    pub fn sync_slot(&self, max: usize) -> Option<SyncSlot<'_>> {
        let n = self.sync_waiters.fetch_add(1, Ordering::AcqRel);
        if n >= max {
            self.sync_waiters.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(SyncSlot(&self.sync_waiters))
    }

    /// Registers a subscription that writes notifications to `tx`; returns its id (a hex quantity).
    pub fn subscribe(&self, conn: u64, kind: Kind, tx: Outbox) -> String {
        let mut g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        g.0 += 1;
        let id = format!("{:#034x}", u128::from(g.0) << 64 | u128::from(conn));
        g.1.push(Sub {
            id: id.clone(),
            conn,
            kind,
            tx,
            active: true,
            queue: Default::default(),
            pending: vec![],
            pending_bytes: 0,
        });
        id
    }

    /// Registers an inactive subscription when the connection holds fewer than `per_conn` and the
    /// hub fewer than `total`; [`Hub::activate`] starts its notifications. Unsubscribing or closing
    /// the connection frees the capacity.
    pub fn subscribe_bounded(
        &self,
        conn: u64,
        kind: Kind,
        tx: Outbox,
        per_conn: usize,
        total: usize,
    ) -> Result<String, SubRefused> {
        if matches!(kind, Kind::ExecutionWitnesses) && !self.witness_stream.load(Ordering::Relaxed)
        {
            return Err(SubRefused::WitnessOff);
        }
        let mut g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        if g.1.len() >= total {
            return Err(SubRefused::Total(total));
        }
        if g.1.iter().filter(|s| s.conn == conn).count() >= per_conn {
            return Err(SubRefused::PerConnection(per_conn));
        }
        g.0 += 1;
        let id = format!("{:#034x}", u128::from(g.0) << 64 | u128::from(conn));
        g.1.push(Sub {
            id: id.clone(),
            conn,
            kind,
            tx,
            active: false,
            queue: Default::default(),
            pending: vec![],
            pending_bytes: 0,
        });
        Ok(id)
    }

    /// Queues `reply` on `tx` and starts the notifications of `ids`, under the lock every
    /// notification is sent under: no event of `ids` precedes the reply, and the events buffered
    /// meanwhile follow it. A full queue removes the subscription it fails for and returns `false`
    /// (the connection is a slow consumer).
    pub fn reply_then_activate(
        &self,
        conn: u64,
        ids: &[String],
        tx: &Outbox,
        reply: Option<String>,
    ) -> bool {
        let mut g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = reply {
            if tx.try_send(r).is_err() {
                g.1.retain(|s| !(s.conn == conn && ids.contains(&s.id)));
                return false;
            }
        }
        let mut ok = true;
        g.1.retain_mut(|s| {
            if s.conn != conn || !ids.contains(&s.id) {
                return true;
            }
            s.active = true;
            s.pending_bytes = 0;
            for m in std::mem::take(&mut s.pending) {
                if s.tx.try_send(m).is_err() {
                    ok = false;
                    return false;
                }
            }
            true
        });
        ok
    }

    /// Allow `executionWitnesses` subscriptions: the node precomputes each head's witness.
    pub fn enable_witness_stream(&self) {
        self.witness_stream.store(true, Ordering::Relaxed);
    }

    pub fn has_witness_subs(&self) -> bool {
        let g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        g.1.iter()
            .any(|s| matches!(s.kind, Kind::ExecutionWitnesses))
    }

    /// The `StatelessInput` (`input`, hex) of the canonical block `number` to every
    /// `executionWitnesses` subscriber. Queued inputs at or above `number` belong to orphaned
    /// blocks (a reorg) and go; a full queue drops its oldest ([`WITNESS_EVICTED`]); then as much
    /// of the queue as the connection takes goes out. A closed connection is removed. A queue the
    /// connection leaves full waits for the next block.
    pub fn publish_witness(&self, number: u64, input: &str) {
        let mut g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        g.1.retain_mut(|s| {
            if !s.active || !matches!(s.kind, Kind::ExecutionWitnesses) {
                return true;
            }
            s.queue.retain(|(n, _)| *n < number);
            if s.queue.len() >= WITNESS_QUEUE {
                s.queue.pop_front();
                WITNESS_EVICTED.fetch_add(1, Ordering::Relaxed);
            }
            s.queue.push_back((number, input.to_owned()));
            while let Some((_, r)) = s.queue.front() {
                let msg = json!({"jsonrpc": "2.0", "method": "eth_subscription", "params": {"subscription": s.id, "result": r}});
                match s.tx.try_send(unmarked(&msg)) {
                    Ok(()) => {
                        s.queue.pop_front();
                    }
                    Err(TrySendError::Full(_)) => break,
                    Err(TrySendError::Closed(_)) => return false,
                }
            }
            true
        });
    }

    pub fn unsubscribe(&self, conn: u64, id: &str) -> bool {
        let mut g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        let n = g.1.len();
        g.1.retain(|s| !(s.conn == conn && s.id == id));
        g.1.len() != n
    }

    /// A closed connection cancels all of its subscriptions: no worker or filter outlives it.
    pub fn drop_conn(&self, conn: u64) {
        self.subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .retain(|s| s.conn != conn);
    }

    pub fn len(&self) -> usize {
        self.subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .len()
    }

    /// Whether `id` is a live `syncing` subscription.
    pub fn is_syncing(&self, id: &str) -> bool {
        self.subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .iter()
            .any(|s| s.id == id && matches!(s.kind, Kind::Syncing))
    }

    /// The range and config of `id` when it is a live `traceChain` subscription.
    pub fn trace_chain(&self, id: &str) -> Option<(u64, u64, Option<Value>)> {
        self.subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .iter()
            .find(|s| s.id == id)
            .and_then(|s| match &s.kind {
                Kind::TraceChain { start, end, config } => Some((*start, *end, config.clone())),
                _ => None,
            })
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sends `result` to every subscription `pick` selects. A full queue drops the subscription and
    /// its id is returned (the slow consumers); a closed queue is removed silently.
    fn fan(&self, pick: impl Fn(&Kind) -> Option<Value>) -> Vec<String> {
        let mut dropped = vec![];
        let mut g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
        g.1.retain_mut(|s| {
            let Some(mut result) = pick(&s.kind) else { return true };
            if self.xdc_prefix {
                crate::json::xdc_prefix_result("eth_subscribe", &mut result);
            }
            let msg = json!({"jsonrpc": "2.0", "method": "eth_subscription", "params": {"subscription": s.id, "result": result}});
            if !s.active {
                let (cap_msgs, cap_bytes) = s.tx.caps();
                let m = unmarked(&msg);
                if s.pending.len() >= cap_msgs || s.pending_bytes + m.len() > cap_bytes {
                    dropped.push(s.id.clone());
                    return false;
                }
                s.pending_bytes += m.len();
                s.pending.push(m);
                return true;
            }
            match s.tx.try_send(unmarked(&msg)) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    dropped.push(s.id.clone());
                    false
                }
                Err(TrySendError::Closed(_)) => false,
            }
        });
        dropped
    }

    /// `header` is the `RPCMarshalHeader` object, validators and penalties included.
    pub fn publish_head(&self, header: &Value) -> Vec<String> {
        self.tick();
        self.fan(|k| matches!(k, Kind::NewHeads).then(|| header.clone()))
    }

    /// A block whose store commit is durable (`newPersistedHeads`).
    pub fn publish_persisted(&self, header: &Value) -> Vec<String> {
        self.fan(|k| matches!(k, Kind::Persisted).then(|| header.clone()))
    }

    /// The finalized (QC-committed) head moved (`newFinalizedHeads`).
    pub fn publish_finalized(&self, header: &Value) -> Vec<String> {
        self.fan(|k| matches!(k, Kind::Finalized).then(|| header.clone()))
    }

    /// geth `adminAPI.PeerEvents`.
    pub fn publish_peer(&self, ev: &Value) -> Vec<String> {
        self.tick();
        self.fan(|k| matches!(k, Kind::PeerEvents).then(|| ev.clone()))
    }

    /// One lifecycle event (replacement, eviction, mining, …). Slow subscribers are dropped.
    pub fn publish_tx_lifecycle(&self, ev: &Value) -> Vec<String> {
        self.fan(|k| matches!(k, Kind::TxLifecycle).then(|| ev.clone()))
    }

    /// The XDPoS V2 events one canonical block shows, in this order: `timeout` when the
    /// block's round skips past its QC round (a timeout certificate opened it), `qc` for the
    /// certificate the block carries, `epoch` when it is an epoch-switch block. Blocks at or below
    /// the V2 switch and chains without V2 publish nothing. `commit` comes from
    /// [`Hub::publish_xdpos_commit`].
    pub fn publish_xdpos_block(
        &self,
        spec: &xone_chainspec::ChainSpec,
        header: &Header,
        hash: B256,
    ) -> Vec<String> {
        let Some(v2) = spec.xdpos.v2.as_ref() else {
            return vec![];
        };
        if spec.ethereum_rules || header.number <= v2.switch_block {
            return vec![];
        }
        let Ok(f) = header.extra_fields_v2() else {
            return vec![];
        };
        let now = unix_time_ms();
        let qc = &f.quorum_cert;
        let info = &qc.proposed_block_info;
        let mut evs = vec![];
        if f.round > info.round.saturating_add(1) {
            evs.push((XDPOS_TIMEOUT, json!({"kind": "timeout", "round": format!("{:#x}", f.round - 1),
                "highQcRound": format!("{:#x}", info.round), "blockNumber": format!("{:#x}", header.number),
                "blockHash": h256(hash), "observedAtMs": now})));
        }
        evs.push((
            XDPOS_QC,
            json!({"kind": "qc", "round": format!("{:#x}", info.round),
            "blockHash": h256(info.hash), "blockNumber": format!("{:#x}", info.number),
            "signatures": qc.signatures.len(), "gapNumber": format!("{:#x}", qc.gap_number),
            "carriedBy": h256(hash), "observedAtMs": now}),
        ));
        if !header.validators.is_empty() {
            let masternodes: Vec<String> = header
                .validators
                .as_chunks::<20>()
                .0
                .iter()
                .map(|c| format!("{:#x}", Address::from(*c)))
                .collect();
            let epoch = f.round / spec.xdpos.epoch.max(1);
            evs.push((
                XDPOS_EPOCH,
                json!({"kind": "epoch", "epoch": format!("{epoch:#x}"),
                "round": format!("{:#x}", f.round), "switchBlock": format!("{:#x}", header.number),
                "blockHash": h256(hash), "masternodes": masternodes, "observedAtMs": now}),
            ));
        }
        let mut dropped = vec![];
        for (bit, ev) in &evs {
            dropped.extend(
                self.fan(|k| matches!(k, Kind::Xdpos(m) if m & bit != 0).then(|| ev.clone())),
            );
        }
        dropped
    }

    /// `commit`: the QC-committed (finalized) block moved to `number`/`hash` at `round`.
    pub fn publish_xdpos_commit(&self, number: u64, hash: B256, round: u64) -> Vec<String> {
        let ev = json!({"kind": "commit", "blockNumber": format!("{number:#x}"), "blockHash": h256(hash),
            "round": format!("{round:#x}"), "observedAtMs": unix_time_ms()});
        self.fan(|k| matches!(k, Kind::Xdpos(m) if m & XDPOS_COMMIT != 0).then(|| ev.clone()))
    }

    /// `removed` is true for the logs of blocks a reorg took off the canonical chain; they are sent
    /// before the logs of the new branch (geth `filters.go` `rmLogsCh` before `logsCh`).
    pub fn publish_logs(&self, logs: &[LogEvent], removed: bool) -> Vec<String> {
        let mut dropped = vec![];
        for l in logs {
            let mut j = l.json.clone();
            j["removed"] = json!(removed);
            dropped.extend(self.fan(|k| match k {
                Kind::Logs(f) if f.matches(l.address, &l.topics) => Some(j.clone()),
                _ => None,
            }));
        }
        dropped
    }

    /// One block that became canonical (geth `handleChainEvent`, `eth/filters/filter_system.go:453`,
    /// and the `logsFeed` of `core/blockchain.go:2447-2454`): its header to `newHeads`, its logs to
    /// `logs`. With `removed` the block left the canonical chain: only its logs are sent, marked
    /// removed (geth `RemovedLogsEvent`, `core/blockchain.go:3572-3653`). `txs` are the consensus
    /// encodings of the body, `receipts` the stored receipts. Returns the dropped slow subscriptions.
    pub fn publish_block(
        &self,
        spec: &xone_chainspec::ChainSpec,
        header: &Header,
        hash: B256,
        txs: &[Bytes],
        receipts: &[Bytes],
        removed: bool,
    ) -> Result<Vec<String>, RpcError> {
        self.tick();
        if self.is_empty() {
            return Ok(vec![]);
        }
        let mut dropped = if removed {
            vec![]
        } else {
            self.publish_head(&Value::Object(header_json(header, hash)))
        };
        let mut logs = vec![];
        let mut idx = 0u64;
        for (i, r) in decode_receipts(receipts)?.iter().enumerate() {
            let at = Loc {
                block: hash,
                number: header.number,
                time: header.timestamp,
                index: u64::try_from(i).unwrap_or(u64::MAX),
                base_fee: header.base_fee,
                blob_base_fee: crate::json::loc_blob_fee(
                    spec,
                    header.timestamp,
                    header.excess_blob_gas,
                ),
            };
            let tx = txs
                .get(i)
                .map(|t| xone_executor::tx::tx_hash(t))
                .ok_or_else(|| RpcError::internal("receipt without transaction"))?;
            for (j, l) in r.logs.iter().enumerate() {
                logs.push(LogEvent {
                    address: l.address,
                    topics: l.data.topics().to_vec(),
                    json: log_json(
                        l,
                        &at,
                        tx,
                        at.index,
                        log_index(spec, at.time, idx, u64::try_from(j).unwrap_or(u64::MAX)),
                        removed,
                    ),
                });
                idx += 1;
            }
        }
        dropped.extend(self.publish_logs(&logs, removed));
        if !removed {
            dropped.extend(self.publish_receipts(spec, header, hash, txs, receipts)?);
        }
        Ok(dropped)
    }

    /// The `transactionReceipts` notifications of one canonical block: one array per subscriber,
    /// only when it matches at least one receipt (geth `eth/filters/api.go` `TransactionReceipts`).
    fn publish_receipts(
        &self,
        spec: &xone_chainspec::ChainSpec,
        header: &Header,
        hash: B256,
        txs: &[Bytes],
        receipts: &[Bytes],
    ) -> Result<Vec<String>, RpcError> {
        let listened = {
            let g = self.subs.lock().unwrap_or_else(PoisonError::into_inner);
            g.1.iter().any(|s| matches!(s.kind, Kind::Receipts { .. }))
        };
        if !listened {
            return Ok(vec![]);
        }
        let decoded = decode_receipts(receipts)?;
        let loc = Loc {
            block: hash,
            number: header.number,
            time: header.timestamp,
            index: 0,
            base_fee: header.base_fee,
            blob_base_fee: crate::json::loc_blob_fee(
                spec,
                header.timestamp,
                header.excess_blob_gas,
            ),
        };
        let mut all = Vec::with_capacity(txs.len());
        let mut sum_before = 0u64;
        let per_tx = spec.is_eip8116_at(header.timestamp);
        for (i, raw) in txs.iter().enumerate().take(decoded.len()) {
            let at = Loc {
                index: u64::try_from(i).unwrap_or(u64::MAX),
                ..loc
            };
            let first_log: usize = decoded[..i].iter().map(|r| r.logs.len()).sum();
            all.push((
                xone_executor::tx::tx_hash(raw),
                crate::json::receipt_json_at(raw, &decoded, i, first_log, sum_before, &at, spec)?,
            ));
            if per_tx {
                sum_before = sum_before.saturating_add(decoded[i].cumulative_gas_used);
            }
        }
        Ok(self.fan(|k| match k {
            Kind::Receipts { hashes, .. } => {
                let v: Vec<Value> = all
                    .iter()
                    .filter(|(h, _)| hashes.is_empty() || hashes.contains(h))
                    .map(|(_, j)| j.clone())
                    .collect();
                (!v.is_empty()).then_some(Value::Array(v))
            }
            _ => None,
        }))
    }

    /// One transaction the pool made executable (geth `NewTxsEvent`): its hash to every
    /// `newPendingTransactions` subscription, the full object to those that asked for it. `raw` is
    /// the consensus encoding; the object is built once, and only when a subscriber wants it.
    pub fn publish_pending(&self, tx_hash: B256, raw: &[u8], chain_id: u64) -> Vec<String> {
        let wants_full = self
            .subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .iter()
            .any(|s| matches!(s.kind, Kind::PendingTransactions { full: true }));
        // a transaction the decoder refuses goes out as its hash
        let full = wants_full
            .then(|| crate::json::tx_json(raw, chain_id, None))
            .and_then(Result::ok);
        let hash = h256(tx_hash);
        self.fan(|k| match k {
            Kind::PendingTransactions { full: true } => {
                Some(full.clone().unwrap_or_else(|| hash.clone()))
            }
            Kind::PendingTransactions { full: false } => Some(hash.clone()),
            _ => None,
        })
    }
}

/// The JSON type name `encoding/json` reports in an unmarshal error.
fn go_json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// geth `TransactionReceiptsQuery`: null or `{transactionHashes: [..]}`, at most 200 hashes.
fn parse_receipts_query(v: Option<&Value>) -> Result<Kind, RpcError> {
    let mut hashes = vec![];
    match v {
        None | Some(Value::Null) => {}
        Some(Value::Object(o)) => {
            if let Some(list) = o.get("transactionHashes").filter(|v| !v.is_null()) {
                let list = list
                    .as_array()
                    .ok_or_else(|| RpcError::invalid_params("invalid transactionHashes"))?;
                for h in list {
                    let h = h
                        .as_str()
                        .ok_or_else(|| RpcError::invalid_params("invalid transaction hash"))?;
                    hashes.push(parse_hash(h)?);
                }
            }
        }
        Some(_) => return Err(RpcError::invalid_params("invalid filter")),
    }
    if hashes.len() > MAX_RECEIPT_HASHES {
        return Err(RpcError::server(
            "exceed max number of transaction hashes allowed per transactionReceipts subscription",
        ));
    }
    Ok(Kind::Receipts {
        hashes,
        chain_id: 0,
    })
}

/// `eth_subscribe` params to a [`Kind`].
pub fn parse_kind(params: &[Value]) -> Result<Kind, RpcError> {
    parse_kind_with(params, LOG_QUERY_LIMIT)
}

/// [`parse_kind`] with `limit` as the log filter cap (`--rpc.logquerylimit`).
pub fn parse_kind_with(params: &[Value], limit: usize) -> Result<Kind, RpcError> {
    match params.first().and_then(Value::as_str) {
        Some("newHeads") => Ok(Kind::NewHeads),
        Some("newPersistedHeads") | Some("persisted") => Ok(Kind::Persisted),
        Some("newFinalizedHeads") | Some("finalized") => Ok(Kind::Finalized),
        Some("txLifecycle") => Ok(Kind::TxLifecycle),
        Some("xdposEvents") => parse_xdpos_kinds(params.get(1)),
        Some("syncing") => Ok(Kind::Syncing),
        Some("newPendingTransactions") => match params.get(1) {
            None | Some(Value::Null) => Ok(Kind::PendingTransactions { full: false }),
            Some(Value::Bool(full)) => Ok(Kind::PendingTransactions { full: *full }),
            // geth's decoding error for a `*bool` argument
            Some(v) => Err(RpcError::invalid_params(format!(
                "invalid argument 1: json: cannot unmarshal {} into Go value of type bool",
                go_json_kind(v)
            ))),
        },
        Some("executionWitnesses") => Ok(Kind::ExecutionWitnesses),
        Some("transactionReceipts") => parse_receipts_query(params.get(1)),
        Some("logs") => match params.get(1) {
            None | Some(Value::Null) => Ok(Kind::Logs(LogFilter::default())),
            Some(Value::Object(o)) => Ok(Kind::Logs(LogFilter::parse_with(o, limit)?)),
            Some(_) => Err(RpcError::invalid_params("invalid filter")),
        },
        Some(other) => Err(RpcError::new(
            -32601,
            format!("no \"{other}\" subscription in eth namespace"),
        )),
        None => Err(RpcError::invalid_params(
            "missing value for required argument 0",
        )),
    }
}

const XDPOS_QC: u8 = 1;
const XDPOS_COMMIT: u8 = 2;
const XDPOS_TIMEOUT: u8 = 4;
const XDPOS_EPOCH: u8 = 8;
/// The `xdposEvents` kinds and their mask bits.
pub const XDPOS_KINDS: [(&str, u8); 4] = [
    ("qc", XDPOS_QC),
    ("commit", XDPOS_COMMIT),
    ("timeout", XDPOS_TIMEOUT),
    ("epoch", XDPOS_EPOCH),
];

/// `{"kinds": [..]}` or nothing (every kind).
fn parse_xdpos_kinds(arg: Option<&Value>) -> Result<Kind, RpcError> {
    let all = XDPOS_KINDS.iter().fold(0, |m, (_, b)| m | b);
    let list = match arg {
        None | Some(Value::Null) => return Ok(Kind::Xdpos(all)),
        Some(Value::Object(o)) => match o.get("kinds") {
            None | Some(Value::Null) => return Ok(Kind::Xdpos(all)),
            Some(Value::Array(a)) => a,
            Some(_) => return Err(RpcError::invalid_params("kinds must be an array")),
        },
        Some(_) => return Err(RpcError::invalid_params("invalid xdposEvents options")),
    };
    let mut mask = 0;
    for k in list {
        let Some((_, b)) = XDPOS_KINDS.iter().find(|(n, _)| Some(*n) == k.as_str()) else {
            return Err(RpcError::invalid_params(format!(
                "unknown xdposEvents kind {k}, want qc, commit, timeout or epoch"
            )));
        };
        mask |= b;
    }
    if mask == 0 {
        return Err(RpcError::invalid_params("kinds is empty"));
    }
    Ok(Kind::Xdpos(mask))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::{Inbox, Overflow, MAX_QUEUE_BYTES};

    fn queue(cap: usize) -> (Outbox, Inbox) {
        Outbox::channel(cap, MAX_QUEUE_BYTES, Overflow::Refuse)
    }

    #[test]
    fn no_notification_precedes_the_reply_and_bounds_hold() {
        let hub = Hub::default();
        let (tx, rx) = queue(8);
        let a = hub
            .subscribe_bounded(1, Kind::NewHeads, tx.clone(), 2, 3)
            .unwrap();
        let head = json!({"number": "0x1"});
        // inactive: the head is buffered, not sent
        hub.publish_head(&head);
        assert!(rx.try_recv().is_err());
        assert!(hub.reply_then_activate(1, std::slice::from_ref(&a), &tx, Some("reply".into())));
        hub.publish_head(&head);
        assert_eq!(rx.try_recv().unwrap(), "reply");
        // the buffered head follows the reply
        assert!(rx.try_recv().unwrap().contains("eth_subscription"));
        assert!(rx.try_recv().unwrap().contains("eth_subscription"));
        // two per connection, three in all; unsubscribe frees the place
        let _b = hub
            .subscribe_bounded(1, Kind::NewHeads, tx.clone(), 2, 3)
            .unwrap();
        assert_eq!(
            hub.subscribe_bounded(1, Kind::NewHeads, tx.clone(), 2, 3),
            Err(SubRefused::PerConnection(2))
        );
        let _c = hub
            .subscribe_bounded(2, Kind::NewHeads, tx.clone(), 2, 3)
            .unwrap();
        assert_eq!(
            hub.subscribe_bounded(3, Kind::NewHeads, tx.clone(), 2, 3),
            Err(SubRefused::Total(3))
        );
        assert!(hub.unsubscribe(1, &a));
        assert!(hub.subscribe_bounded(1, Kind::NewHeads, tx, 2, 3).is_ok());
    }

    #[test]
    fn pending_subscriptions_get_hashes_or_full_objects_as_asked() {
        assert!(matches!(
            parse_kind(&[json!("newPendingTransactions")]),
            Ok(Kind::PendingTransactions { full: false })
        ));
        assert!(matches!(
            parse_kind(&[json!("newPendingTransactions"), json!(false)]),
            Ok(Kind::PendingTransactions { full: false })
        ));
        assert!(matches!(
            parse_kind(&[json!("newPendingTransactions"), json!(true)]),
            Ok(Kind::PendingTransactions { full: true })
        ));
        let e = parse_kind(&[json!("newPendingTransactions"), json!("yes")]).unwrap_err();
        assert_eq!(
            e.message,
            "invalid argument 1: json: cannot unmarshal string into Go value of type bool"
        );
        let hub = Hub::default();
        let (htx, hrx) = queue(4);
        let (ftx, frx) = queue(4);
        let (xtx, xrx) = queue(4);
        hub.subscribe(1, Kind::PendingTransactions { full: false }, htx);
        hub.subscribe(2, Kind::PendingTransactions { full: true }, ftx);
        hub.subscribe(3, Kind::NewHeads, xtx);
        // a legacy transfer signed for chain 1 (EIP-155)
        let raw = alloy_primitives::hex::decode(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
        )
        .unwrap();
        let h = alloy_primitives::keccak256(&raw);
        assert!(hub.publish_pending(h, &raw, 1).is_empty());
        let got = |rx: &Inbox| -> Value {
            serde_json::from_str::<Value>(&rx.try_recv().unwrap()).unwrap()["params"]["result"]
                .clone()
        };
        assert_eq!(got(&hrx), json!(format!("{h:#x}")));
        let full = got(&frx);
        assert_eq!(full["hash"], json!(format!("{h:#x}")));
        assert_eq!(full["blockHash"], Value::Null);
        assert_eq!(full["nonce"], json!("0x9"));
        assert!(xrx.try_recv().is_err());
    }

    #[test]
    fn slow_consumer_is_dropped_and_others_keep_receiving() {
        let hub = Hub::default();
        let (slow_tx, slow_rx) = queue(2);
        let (fast_tx, fast_rx) = queue(8);
        let slow = hub.subscribe(1, Kind::NewHeads, slow_tx);
        hub.subscribe(2, Kind::NewHeads, fast_tx);
        assert!(hub.publish_head(&json!({"number": "0x1"})).is_empty());
        assert!(hub.publish_head(&json!({"number": "0x2"})).is_empty());
        // The third event finds the slow queue full: its subscription is dropped, not waited for.
        assert_eq!(hub.publish_head(&json!({"number": "0x3"})), vec![slow]);
        assert_eq!(hub.len(), 1);
        assert!(
            slow_rx.try_recv().is_ok() && slow_rx.try_recv().is_ok() && slow_rx.try_recv().is_err()
        );
        for _ in 0..3 {
            assert!(fast_rx.try_recv().is_ok());
        }
    }

    #[test]
    fn execution_witnesses_refuse_without_precompute_then_queue_evict_and_reorg() {
        let hub = Hub::default();
        let (tx, _rx) = queue(1);
        let go = |conn, cap| {
            let (tx, rx) = queue(cap);
            let id = hub
                .subscribe_bounded(conn, Kind::ExecutionWitnesses, tx.clone(), 9, 9)
                .unwrap();
            assert!(hub.reply_then_activate(conn, &[id], &tx, None));
            rx
        };
        let got = |rx: &Inbox| -> String {
            let m: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
            m["params"]["result"].as_str().unwrap().to_owned()
        };
        // refused while --witness.precompute is off
        let off = hub.subscribe_bounded(1, Kind::ExecutionWitnesses, tx, 9, 9);
        assert_eq!(off, Err(SubRefused::WitnessOff));
        hub.enable_witness_stream();
        // push order
        let rx = go(1, 8);
        for n in 1..=3 {
            hub.publish_witness(n, &format!("{n}"));
        }
        assert_eq!([got(&rx), got(&rx), got(&rx)], ["1", "2", "3"]);
        // bound: a consumer that takes one message queues at most WITNESS_QUEUE, oldest dropped
        let slow = go(2, 1);
        let before = WITNESS_EVICTED.load(Ordering::Relaxed);
        let last = u64::try_from(WITNESS_QUEUE).unwrap() + 3;
        for n in 1..=last {
            hub.publish_witness(n, &format!("{n}"));
        }
        assert_eq!(WITNESS_EVICTED.load(Ordering::Relaxed) - before, 2);
        assert_eq!(got(&slow), "1");
        hub.publish_witness(last + 1, "x");
        assert_eq!(got(&slow), "5"); // 2, 3 and 4 were dropped
                                     // reorg: the queued inputs of orphaned blocks go, the new canonical one follows
        let re = go(3, 1);
        for (n, v) in [
            (10, "a10"),
            (11, "a11"),
            (12, "a12"),
            (11, "b11"),
            (12, "b12"),
        ] {
            hub.publish_witness(n, v);
        }
        assert_eq!(got(&re), "a10");
        hub.publish_witness(13, "b13");
        assert_eq!(got(&re), "b11");
        hub.publish_witness(14, "b14");
        assert_eq!(got(&re), "b12");
    }

    #[test]
    fn log_filter_semantics() {
        let a = Address::repeat_byte(1);
        let (t1, t2) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let f = LogFilter {
            addresses: vec![a],
            topics: vec![vec![], vec![t2]],
        };
        assert!(f.matches(a, &[t1, t2]));
        assert!(!f.matches(a, &[t1]));
        assert!(!f.matches(Address::ZERO, &[t1, t2]));
        assert!(!f.matches(a, &[t1, t1]));
    }

    #[test]
    fn closed_connection_removes_subscriptions_and_removed_flag_is_set() {
        let hub = Hub::default();
        let (tx, rx) = queue(8);
        hub.subscribe(7, Kind::Logs(LogFilter::default()), tx);
        let ev = LogEvent {
            address: Address::ZERO,
            topics: vec![],
            json: json!({"logIndex": "0x0"}),
        };
        hub.publish_logs(&[ev], true);
        let m: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(m["params"]["result"]["removed"], json!(true));
        hub.drop_conn(7);
        assert!(hub.is_empty());
    }

    /// `--rpc.xdc-prefix`: a pushed log or head has the `xdc` addresses geth-XDC writes; with the
    /// flag off the push is byte-identical to before.
    #[test]
    fn pushes_follow_the_xdc_prefix_flag() {
        let a = "0x00000000000000000000000000000000000000ab";
        let push = |on: bool| {
            let hub = Hub::with_xdc_prefix(on);
            let (tx, rx) = queue(8);
            hub.subscribe(1, Kind::Logs(LogFilter::default()), tx.clone());
            hub.subscribe(1, Kind::NewHeads, tx);
            let ev = LogEvent {
                address: Address::ZERO,
                topics: vec![],
                json: json!({"address": a, "topics": []}),
            };
            hub.publish_logs(&[ev], false);
            let _ = hub.publish_head(&json!({"miner": a, "hash": a}));
            (rx.try_recv().unwrap(), rx.try_recv().unwrap())
        };
        let (l_off, h_off) = push(false);
        let (l_on, h_on) = push(true);
        assert!(!l_off.contains("xdc") && !h_off.contains("xdc"));
        assert_eq!(l_on.replace("\"xdc", "\"0x"), l_off);
        assert!(l_on.contains(&a.replacen("0x", "xdc", 1)));
        // only `miner` is an address key of a header; `hash` stays
        assert_eq!(h_on.replacen("\"miner\":\"xdc", "\"miner\":\"0x", 1), h_off);
    }
}

#[cfg(test)]
mod bloom_tests {
    use super::*;
    use alloy_primitives::{logs_bloom, Log, LogData};

    #[test]
    fn bloom_never_rules_out_a_matching_log() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let (t1, t2) = (B256::repeat_byte(3), B256::repeat_byte(4));
        let log = Log {
            address: a,
            data: LogData::new_unchecked(vec![t1, t2], Default::default()),
        };
        let bloom = logs_bloom([&log]);
        let f = |addresses: Vec<Address>, topics: Vec<Vec<B256>>| LogFilter { addresses, topics };
        for (flt, want) in [
            (f(vec![], vec![]), true),
            (f(vec![a], vec![]), true),
            (f(vec![b, a], vec![vec![], vec![t2]]), true),
            (f(vec![], vec![vec![t2, t1]]), true),
            (f(vec![b], vec![]), false),
            (f(vec![a], vec![vec![B256::repeat_byte(9)]]), false),
        ] {
            assert_eq!(flt.may_match(&bloom), want, "{flt:?}");
            if flt.matches(log.address, log.data.topics()) {
                assert!(flt.may_match(&bloom));
            }
        }
    }
}

#[cfg(test)]
mod grammar_tests {
    use super::*;
    use crate::outbox::{Inbox, Overflow, MAX_QUEUE_BYTES};
    use serde_json::json;

    fn queue(cap: usize) -> (Outbox, Inbox) {
        Outbox::channel(cap, MAX_QUEUE_BYTES, Overflow::Refuse)
    }

    fn parse(v: Value) -> Result<LogFilter, RpcError> {
        LogFilter::parse(v.as_object().expect("object"))
    }

    /// geth checks the raw alternative count against `MAX_SUB_TOPICS` and a null makes the position
    /// a wildcard, whatever `--rpc.logquerylimit` is.
    #[test]
    fn a_null_alternative_is_a_wildcard_under_a_small_limit() {
        let h = format!("{:#x}", B256::repeat_byte(1));
        let mut alts: Vec<Value> = vec![json!(h); 6];
        alts.push(Value::Null);
        let v = json!({"topics": [alts]});
        assert!(LogFilter::parse_with(v.as_object().expect("object"), 5).is_ok());
        let v = json!({"topics": [vec![json!(h); 6]]});
        assert!(LogFilter::parse_with(v.as_object().expect("object"), 5).is_err());
    }

    /// `--rpc.logquerylimit`: N addresses or alternatives pass and N+1 are refused, for random N.
    #[test]
    fn the_log_query_limit_is_the_given_one() {
        let h = format!("{:#x}", B256::repeat_byte(1));
        let a = format!("{:#x}", Address::ZERO);
        for n in [1usize, 2, 7, 50] {
            let at = |k: usize| {
                let t: Vec<String> = vec![h.clone(); k];
                let ad: Vec<String> = vec![a.clone(); k];
                (json!({"topics": [t]}), json!({"address": ad}))
            };
            let p = |v: Value| LogFilter::parse_with(v.as_object().expect("object"), n);
            let (t, ad) = at(n);
            assert!(p(t).is_ok() && p(ad).is_ok());
            let (t, ad) = at(n + 1);
            assert!(p(t).is_err() && p(ad).is_err());
        }
    }

    #[test]
    fn filter_shapes_follow_geth_xdc() {
        let h = format!("{:#x}", B256::repeat_byte(1));
        let h2 = format!("{:#x}", B256::repeat_byte(2));
        assert!(parse(json!({"blockHash": h, "fromBlock": "0x1"})).is_err());
        assert!(parse(json!({"blockHash": h, "toBlock": "latest"})).is_err());
        assert!(parse(json!({"blockHash": h, "fromBlock": null})).is_ok());
        assert!(parse(json!({"topics": h})).is_err());
        assert!(parse(json!({"topics": 1})).is_err());
        assert!(parse(json!({"topics": null})).is_ok());
        assert!(parse(json!({"topics": [null, null, null, null, null]})).is_err());
        assert!(parse(json!({"topics": [[1]]})).is_err());
        assert!(parse(json!({"topics": [{}]})).is_err());
        // null among alternatives: the position is a wildcard
        let f = parse(json!({"topics": [[h, null, h2], [h2]]})).expect("null alternative");
        assert_eq!(f.topics, vec![vec![], vec![B256::repeat_byte(2)]]);
        let many: Vec<String> = (0..1001).map(|_| h.clone()).collect();
        assert!(parse(json!({"topics": [many]})).is_err());
        let addrs: Vec<String> = (0..1001).map(|_| format!("{:#x}", Address::ZERO)).collect();
        assert!(parse(json!({"address": addrs})).is_err());
    }

    #[test]
    fn a_published_block_wakes_a_waiter_and_the_wait_is_bounded() {
        let hub = std::sync::Arc::new(Hub::default());
        let seen = hub.ticks();
        // nothing published: the wait ends at its bound with the same count
        let t = std::time::Instant::now();
        assert_eq!(hub.wait_block(seen, Duration::from_millis(40)), seen);
        assert!(t.elapsed() >= Duration::from_millis(40));
        let h = hub.clone();
        let w = std::thread::spawn(move || h.wait_block(seen, Duration::from_secs(30)));
        std::thread::sleep(Duration::from_millis(30));
        let _ = hub.publish_head(&json!({"number": "0x1"}));
        assert!(w.join().unwrap() > seen);
    }

    #[test]
    fn sync_slots_are_bounded_and_free_on_drop() {
        let hub = Hub::default();
        let a = hub.sync_slot(2);
        let b = hub.sync_slot(2);
        assert!(a.is_some() && b.is_some());
        assert!(hub.sync_slot(2).is_none());
        drop(a);
        assert!(hub.sync_slot(2).is_some());
    }

    #[test]
    fn persisted_and_finalized_are_distinct_from_canonical_heads() {
        assert!(matches!(
            parse_kind(&[json!("newPersistedHeads")]).unwrap(),
            Kind::Persisted
        ));
        assert!(matches!(
            parse_kind(&[json!("newFinalizedHeads")]).unwrap(),
            Kind::Finalized
        ));
        let hub = Hub::default();
        let (ptx, prx) = queue(4);
        let (ftx, frx) = queue(4);
        let (htx, hrx) = queue(4);
        hub.subscribe(1, Kind::Persisted, ptx);
        hub.subscribe(2, Kind::Finalized, ftx);
        hub.subscribe(3, Kind::NewHeads, htx);
        let persisted = json!({"number": "0xa", "kind": "persisted"});
        let finalized = json!({"number": "0x8", "kind": "finalized"});
        let head = json!({"number": "0xa", "kind": "canonical"});
        hub.publish_persisted(&persisted);
        hub.publish_finalized(&finalized);
        hub.publish_head(&head);
        let got = |rx: &Inbox| -> Value {
            serde_json::from_str::<Value>(&rx.try_recv().unwrap()).unwrap()["params"]["result"]
                .clone()
        };
        assert_eq!(got(&prx), persisted);
        assert_eq!(got(&frx), finalized);
        assert_eq!(got(&hrx), head);
        assert!(prx.try_recv().is_err());
        assert!(frx.try_recv().is_err());
    }

    #[test]
    fn tx_lifecycle_events_reach_only_lifecycle_subscribers() {
        assert!(matches!(
            parse_kind(&[json!("txLifecycle")]).unwrap(),
            Kind::TxLifecycle
        ));
        let hub = Hub::default();
        let (ltx, lrx) = queue(4);
        let (htx, hrx) = queue(4);
        hub.subscribe(1, Kind::TxLifecycle, ltx);
        hub.subscribe(2, Kind::NewHeads, htx);
        let ev = json!({"hash": "0x01", "event": "replaced", "oldHash": "0x00"});
        hub.publish_tx_lifecycle(&ev);
        let got = |rx: &Inbox| -> Value {
            serde_json::from_str::<Value>(&rx.try_recv().unwrap()).unwrap()["params"]["result"]
                .clone()
        };
        assert_eq!(got(&lrx), ev);
        assert!(hrx.try_recv().is_err());
    }

    #[test]
    fn xdpos_events_follow_the_block_and_the_kind_mask() {
        use alloy_rlp::Encodable;
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let spec = xone_chainspec::mainnet();
        let switch = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let f = ExtraFieldsV2 {
            round: 12,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(9),
                    round: 9,
                    number: switch + 9,
                },
                signatures: vec![Bytes::from(vec![1u8; 65]); 3],
                gap_number: 450,
            },
        };
        let mut extra = vec![2u8];
        f.encode(&mut extra);
        let h = Header {
            number: switch + 10,
            extra_data: extra.into(),
            validators: [[0xaa; 20], [0xbb; 20]].concat().into(),
            ..Header::default()
        };
        assert!(matches!(
            parse_kind(&[json!("xdposEvents")]).unwrap(),
            Kind::Xdpos(15)
        ));
        assert!(parse_kind(&[json!("xdposEvents"), json!({"kinds": ["vote"]})]).is_err());
        assert!(parse_kind(&[json!("xdposEvents"), json!({"kinds": []})]).is_err());
        let hub = Hub::default();
        let (atx, arx) = queue(8);
        let (qtx, qrx) = queue(8);
        let (stx, _srx) = queue(1);
        hub.subscribe(1, parse_kind(&[json!("xdposEvents")]).unwrap(), atx);
        let k = parse_kind(&[json!("xdposEvents"), json!({"kinds": ["qc", "commit"]})]).unwrap();
        hub.subscribe(2, k, qtx);
        hub.subscribe(3, Kind::Xdpos(15), stx);
        let dropped = hub.publish_xdpos_block(&spec, &h, B256::repeat_byte(1));
        hub.publish_xdpos_commit(switch + 8, B256::repeat_byte(8), 8);
        let next = |rx: &Inbox| -> Value {
            serde_json::from_str::<Value>(&rx.try_recv().unwrap()).unwrap()["params"]["result"]
                .clone()
        };
        let all: Vec<_> = (0..4).map(|_| next(&arx)).collect();
        let kinds: Vec<_> = all
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(kinds, ["timeout", "qc", "epoch", "commit"]);
        assert_eq!(all[0]["round"], "0xb");
        assert_eq!(all[0]["highQcRound"], "0x9");
        assert_eq!(all[1]["signatures"], 3);
        assert_eq!(all[2]["masternodes"].as_array().unwrap().len(), 2);
        assert_eq!(all[2]["epoch"], format!("{:#x}", 12 / spec.xdpos.epoch));
        assert_eq!(next(&qrx)["kind"], "qc");
        assert_eq!(next(&qrx)["kind"], "commit");
        assert!(qrx.try_recv().is_err());
        // the one-slot subscriber lags on the second event and is dropped
        assert_eq!(dropped.len(), 1);
        assert_eq!(hub.len(), 2);
        // blocks at the switch publish nothing
        let at = Header {
            number: switch,
            ..h
        };
        hub.publish_xdpos_block(&spec, &at, B256::ZERO);
        assert!(arx.try_recv().is_err());
    }

    /// A busy block during a batch must not silently cancel a returned id.
    #[test]
    fn busy_block_during_batch_does_not_cancel_the_new_subscription() {
        let hub = Hub::default();
        let (tx, rx) = queue(1024);
        let id = hub
            .subscribe_bounded(1, Kind::Logs(LogFilter::default()), tx.clone(), 2, 3)
            .unwrap();
        let logs: Vec<LogEvent> = (0..300u64)
            .map(|i| LogEvent {
                address: Address::ZERO,
                topics: vec![],
                json: json!({ "logIndex": format!("{i:#x}") }),
            })
            .collect();
        let dropped = hub.publish_logs(&logs, false);
        assert!(
            dropped.is_empty(),
            "{id} dropped with an empty outbox: {dropped:?}"
        );
        tx.try_send("reply".into()).unwrap();
        assert!(hub.reply_then_activate(1, std::slice::from_ref(&id), &tx, None));
        let _ = rx.try_recv();
        let mut n = 0;
        while rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 300);
    }
}

/// A notification as text, with [`crate::json::bigint`] marks restored to numbers.
fn unmarked(msg: &Value) -> String {
    String::from_utf8_lossy(&crate::json::unmark(msg.to_string().into_bytes())).into_owned()
}
