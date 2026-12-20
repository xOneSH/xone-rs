//! Polling filters (geth `eth/filters/api.go`): `eth_newFilter`, `eth_newBlockFilter`,
//! `eth_newPendingTransactionFilter`, `eth_getFilterChanges`, `eth_getFilterLogs` and
//! `eth_uninstallFilter`, on every transport.
//!
//! Block and log filters subscribe to the transport's event hub ([`Hub`]), which the node feeds
//! with each canonical block and, on a reorg, the removed logs (`removed: true`). Each filter's
//! buffer is the hub queue, bounded to [`BUFFER`] events and [`crate::outbox::MAX_QUEUE_BYTES`]
//! bytes, and all filters of a transport share [`crate::outbox::MAX_SHARED_BYTES`]: when a cap
//! is exceeded the hub drops the filter and releases the buffered messages at once (on the shared
//! cap, filters polled less recently than the one sent to go first, least recent first, so
//! filters that are not polled cannot close a polled one). The next
//! poll answers an error, never a silent gap. The pending filter reads the hub's `newPendingTransactions` events, so a transaction mined or dropped between two polls is
//! still reported (geth keeps every `NewTxsEvent` hash until the next poll). Its queue holds
//! [`PENDING_BUFFER`] events and drops the oldest when full instead of closing, so a busy pool
//! between two polls does not kill the filter. Under `--rpc.pending-block empty` and `none` the
//! node publishes no `newPendingTransactions` event, so a pending filter installs and polls `[]`.
//!
//! A filter not polled for [`TIMEOUT`] is removed (geth's 5-minute deadline); the table is swept
//! on every filter call. At most [`MAX_FILTERS`] filters exist per transport. Filter ids are 16
//! random bytes, so one client cannot guess another's filter. Filters belong to the transport
//! (HTTP, WebSocket or IPC endpoint) that installed them.

use crate::{
    eth::get_logs,
    outbox::{Budget, Inbox, Outbox, Overflow, MAX_QUEUE_BYTES, MAX_SHARED_BYTES},
    server::{Cost, Ctx, Registry},
    subscriptions::{Hub, Kind, LogFilter},
    types::{parse_quantity, Params, RpcError, R},
};
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio::sync::mpsc::error::TryRecvError;

/// geth `filters.FilterAPI` timeout (`eth/filters/api.go`, `--rpc.filtertimeout` default).
pub const TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Events a block or log filter holds between polls (the ADR-007 Q13 queue size).
pub const BUFFER: usize = 1024;
/// Events a pending-transaction filter holds between polls; past it (or [`MAX_QUEUE_BYTES`])
/// the oldest are dropped and the filter stays installed, as geth's never fails on a busy pool.
/// In practice the byte cap binds first: each queued event is the full subscription envelope
/// (about 170 bytes for a hash), so about 24k hashes, fewer with full transactions.
pub const PENDING_BUFFER: usize = 64 * 1024;
/// Filters per transport.
pub const MAX_FILTERS: usize = 1024;
/// The hub connection id of the filters: no client connection has it, so a closed connection
/// never removes a filter.
const FILTER_CONN: u64 = u64::MAX;
/// geth `maxTopics`.
const MAX_TOPICS: usize = 4;

/// The hub subscription id and its queue.
struct Feed {
    sub: String,
    rx: Inbox,
}

enum Ty {
    Blocks,
    /// The criteria object as given (for `eth_getFilterLogs`) and the absolute block bounds.
    Logs {
        crit: Map<String, Value>,
        from: Option<u64>,
        to: Option<u64>,
    },
    Pending,
}

struct Filter {
    ty: Ty,
    feed: Feed,
    polled: Instant,
}

pub struct Filters {
    table: Mutex<HashMap<String, Filter>>,
    /// The bytes every filter queue holds together.
    budget: Arc<Budget>,
}

impl Default for Filters {
    fn default() -> Self {
        Self {
            table: Mutex::default(),
            budget: Budget::new(MAX_SHARED_BYTES),
        }
    }
}

fn not_found() -> RpcError {
    RpcError::server("filter not found")
}

fn new_id() -> Result<String, RpcError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| RpcError::internal(format!("filter id: {e}")))?;
    Ok(format!("0x{}", alloy_primitives::hex::encode(b)))
}

impl Filters {
    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<String, Filter>> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Removes the filters idle for [`TIMEOUT`] at `now`, and their hub subscriptions.
    fn sweep(&self, hub: &Hub, now: Instant) {
        let mut t = self.table();
        t.retain(|_, f| {
            let live = now.saturating_duration_since(f.polled) < TIMEOUT;
            if !live {
                hub.unsubscribe(FILTER_CONN, &f.feed.sub);
            }
            live
        });
    }

    fn install(&self, hub: &Hub, ty: Ty, feed: Feed, now: Instant, max: usize) -> R {
        self.sweep(hub, now);
        let mut t = self.table();
        if t.len() >= max {
            hub.unsubscribe(FILTER_CONN, &feed.sub);
            return Err(RpcError::limit(json!(format!(
                "too many filters (at most {max})"
            ))));
        }
        let id = new_id()?;
        t.insert(
            id.clone(),
            Filter {
                ty,
                feed,
                polled: now,
            },
        );
        Ok(json!(id))
    }

    fn subscribe(&self, hub: &Hub, kind: Kind) -> Feed {
        let (cap, overflow) = match &kind {
            Kind::PendingTransactions { .. } => (PENDING_BUFFER, Overflow::DropOldest),
            _ => (BUFFER, Overflow::DrainAndClose),
        };
        let (tx, rx) = Outbox::channel_in(
            cap,
            MAX_QUEUE_BYTES,
            overflow,
            Some(Arc::clone(&self.budget)),
        );
        let sub = hub.subscribe(FILTER_CONN, kind, tx);
        Feed { sub, rx }
    }

    pub fn uninstall(&self, hub: &Hub, id: &str, now: Instant) -> bool {
        self.sweep(hub, now);
        match self.table().remove(id) {
            Some(f) => {
                hub.unsubscribe(FILTER_CONN, &f.feed.sub);
                true
            }
            None => false,
        }
    }

    /// `eth_getFilterChanges`: what arrived since the previous poll.
    fn changes(&self, c: &Ctx, id: &str, now: Instant) -> R {
        self.sweep(c.hub, now);
        let mut t = self.table();
        let f = t.get_mut(id).ok_or_else(not_found)?;
        f.polled = now;
        let rx = &mut f.feed.rx;
        let mut items = Vec::new();
        let overflow = loop {
            match rx.try_recv() {
                Ok(msg) => items.push(msg),
                Err(TryRecvError::Empty) => break false,
                // the hub dropped the filter: its buffer was full
                Err(TryRecvError::Disconnected) => break true,
            }
        };
        if overflow {
            t.remove(id);
            return Err(RpcError::server(format!(
                "filter buffer overflow: more than {BUFFER} events (pending filters: oldest dropped instead) or {MAX_QUEUE_BYTES} buffered bytes between polls, or all filters over {MAX_SHARED_BYTES} bytes; install a new filter"
            )));
        }
        Ok(Value::Array(
            items
                .iter()
                .filter_map(|m| serde_json::from_str::<Value>(m).ok())
                .filter_map(|m| m.get("params")?.get("result").cloned())
                .filter_map(|r| match &f.ty {
                    Ty::Blocks => r.get("hash").cloned(),
                    Ty::Logs { from, to, .. } => in_range(&r, *from, *to).then_some(r),
                    // the hash, or the object when the filter asked for full transactions
                    Ty::Pending => Some(r),
                })
                .collect(),
        ))
    }

    /// Whether `id` is a live log filter.
    pub(crate) fn is_log_filter(
        &self,
        hub: &Hub,
        id: &str,
        now: Instant,
    ) -> Result<bool, RpcError> {
        self.sweep(hub, now);
        let t = self.table();
        match t.get(id).map(|f| &f.ty) {
            Some(Ty::Logs { .. }) => Ok(true),
            Some(_) => Ok(false),
            None => Err(not_found()),
        }
    }

    /// The stored criteria of log filter `id`.
    fn criteria(&self, hub: &Hub, id: &str, now: Instant) -> Result<Map<String, Value>, RpcError> {
        self.sweep(hub, now);
        let t = self.table();
        match t.get(id).map(|f| &f.ty) {
            Some(Ty::Logs { crit, .. }) => Ok(crit.clone()),
            _ => Err(not_found()),
        }
    }

    pub fn len(&self) -> usize {
        self.table().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// geth `filterLogs`: only absolute block numbers bound a live log filter.
fn in_range(log: &Value, from: Option<u64>, to: Option<u64>) -> bool {
    let Some(n) = log
        .get("blockNumber")
        .and_then(Value::as_str)
        .and_then(|s| parse_quantity(s).ok())
    else {
        return true;
    };
    from.is_none_or(|f| n >= f) && to.is_none_or(|t| n <= t)
}

/// A log-filter block bound. A hex quantity is absolute; the tags `latest`,
/// `earliest`, `safe` and `finalized` are open (the caller supplies the default);
/// missing and `null` are also open. `pending` and a non-string value are `-32602`.
/// Shared with `eth_getLogs` and the proof/overlay variants.
pub(crate) fn bound(o: &Map<String, Value>, k: &str) -> Result<Option<u64>, RpcError> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => match s.as_str() {
            "pending" => Err(RpcError::invalid_params("pending logs are not supported")),
            "latest" | "earliest" | "safe" | "finalized" | "committed" => Ok(None),
            s => parse_quantity(s).map(Some),
        },
        Some(_) => Err(RpcError::invalid_params("invalid block range params")),
    }
}

fn new_filter(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?.clone();
    if o.get("topics")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
        > MAX_TOPICS
    {
        return Err(RpcError::invalid_params("exceed max topics"));
    }
    let has_range = o.get("fromBlock").is_some_and(|v| !v.is_null())
        || o.get("toBlock").is_some_and(|v| !v.is_null());
    if o.get("blockHash").is_some_and(|v| !v.is_null()) && has_range {
        return Err(RpcError::invalid_params(
            "invalid argument 0: cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other",
        ));
    }
    let lf = LogFilter::parse_with(&o, c.limits.log_query_limit)
        .map_err(|e| crate::types::arg_err(0, e))?;
    let (from, to) = (bound(&o, "fromBlock")?, bound(&o, "toBlock")?);
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(RpcError::invalid_params("invalid block range params"));
        }
    }
    let feed = c.filters.subscribe(c.hub, Kind::Logs(lf));
    c.filters.install(
        c.hub,
        Ty::Logs { crit: o, from, to },
        feed,
        Instant::now(),
        c.limits.filters_max,
    )
}

fn new_block_filter(c: &Ctx, _: &Params) -> R {
    let feed = c.filters.subscribe(c.hub, Kind::NewHeads);
    c.filters.install(
        c.hub,
        Ty::Blocks,
        feed,
        Instant::now(),
        c.limits.filters_max,
    )
}

fn new_pending_filter(c: &Ctx, p: &Params) -> R {
    let full = p.opt(0).and_then(Value::as_bool).unwrap_or(false);
    let feed = c
        .filters
        .subscribe(c.hub, Kind::PendingTransactions { full });
    c.filters.install(
        c.hub,
        Ty::Pending,
        feed,
        Instant::now(),
        c.limits.filters_max,
    )
}

fn get_filter_logs_with_proof(c: &Ctx, p: &Params) -> R {
    let crit = c.filters.criteria(c.hub, p.str(0)?, Instant::now())?;
    let v = [Value::Object(crit)];
    crate::eth::get_logs_with_proof(
        c,
        &Params {
            v: &v,
            head: p.head,
            head_hash: p.head_hash,
            finalized: p.finalized,
            safe: p.safe,
            earliest: p.earliest,
        },
    )
}

fn get_filter_changes_with_proof(c: &Ctx, p: &Params) -> R {
    let id = p.str(0)?;
    if !c.filters.is_log_filter(c.hub, id, Instant::now())? {
        return Err(RpcError::invalid_params("filter is not a log filter"));
    }
    let logs = c.filters.changes(c, id, Instant::now())?;
    crate::proof::logs_with_attached_proofs(c, logs)
}

fn get_filter_logs(c: &Ctx, p: &Params) -> R {
    let crit = c.filters.criteria(c.hub, p.str(0)?, Instant::now())?;
    let v = [Value::Object(crit)];
    get_logs(
        c,
        &Params {
            v: &v,
            head: p.head,
            head_hash: p.head_hash,
            finalized: p.finalized,
            safe: p.safe,
            earliest: p.earliest,
        },
    )
}

pub fn register(r: &mut Registry) {
    r.add("eth_newFilter", Cost::C1, new_filter);
    r.add("eth_newBlockFilter", Cost::C1, new_block_filter);
    r.add(
        "eth_newPendingTransactionFilter",
        Cost::C1,
        new_pending_filter,
    );
    r.add("eth_getFilterChanges", Cost::C1, |c, p| {
        c.filters.changes(c, p.str(0)?, Instant::now())
    });
    r.add("eth_getFilterLogs", Cost::C2, get_filter_logs);
    r.add(
        "eth_getFilterLogsWithProof",
        Cost::C2,
        get_filter_logs_with_proof,
    );
    r.add(
        "eth_getFilterChangesWithProof",
        Cost::C2,
        get_filter_changes_with_proof,
    );
    r.add("eth_uninstallFilter", Cost::C1, |c, p| {
        Ok(json!(c.filters.uninstall(c.hub, p.str(0)?, Instant::now())))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_filters_expire_after_the_timeout() {
        let hub = Hub::default();
        let f = Filters::default();
        let t0 = Instant::now();
        let feed = f.subscribe(&hub, Kind::NewHeads);
        let id = f.install(&hub, Ty::Blocks, feed, t0, MAX_FILTERS).ok();
        let id = id
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(String::new);
        assert_eq!((f.len(), hub.len()), (1, 1));
        // just before the deadline it is kept, at the deadline it is gone with its subscription
        f.sweep(&hub, t0 + TIMEOUT - Duration::from_secs(1));
        assert_eq!(f.len(), 1);
        f.sweep(&hub, t0 + TIMEOUT);
        assert_eq!((f.len(), hub.len()), (0, 0));
        assert!(!f.uninstall(&hub, &id, t0 + TIMEOUT));
    }

    #[test]
    fn the_filter_count_is_capped() {
        let hub = Hub::default();
        let f = Filters::default();
        let now = Instant::now();
        for _ in 0..MAX_FILTERS {
            let feed = f.subscribe(&hub, Kind::NewHeads);
            assert!(f.install(&hub, Ty::Blocks, feed, now, MAX_FILTERS).is_ok());
        }
        let feed = f.subscribe(&hub, Kind::NewHeads);
        let e = f.install(&hub, Ty::Blocks, feed, now, MAX_FILTERS);
        assert_eq!(e.err().map(|e| e.code), Some(-32005));
        assert_eq!((f.len(), hub.len()), (MAX_FILTERS, MAX_FILTERS));
    }

    /// `--rpc.max-filters`: N filters install, the N+1st is refused.
    #[test]
    fn the_filter_cap_is_the_given_one() {
        let hub = Hub::default();
        let f = Filters::default();
        let now = Instant::now();
        for _ in 0..3 {
            let feed = f.subscribe(&hub, Kind::NewHeads);
            assert!(f.install(&hub, Ty::Blocks, feed, now, 3).is_ok());
        }
        let feed = f.subscribe(&hub, Kind::NewHeads);
        assert!(f.install(&hub, Ty::Blocks, feed, now, 3).is_err());
        assert_eq!(f.len(), 3);
    }

    #[test]
    fn idle_filters_together_stay_within_the_shared_byte_budget() {
        let hub = Hub::default();
        let f = Filters::default();
        let now = Instant::now();
        // 32 filters, each sent ~3.8 MiB (under its own 4 MiB cap): 120 MiB without a shared cap
        for _ in 0..32 {
            let feed = f.subscribe(&hub, Kind::NewHeads);
            assert!(f.install(&hub, Ty::Blocks, feed, now, MAX_FILTERS).is_ok());
        }
        let head = json!({"extraData": "a".repeat(128 * 1024)});
        for _ in 0..30 {
            let _ = hub.publish_head(&head);
        }
        let held: usize = f.table().values().map(|x| x.feed.rx.queued_bytes()).sum();
        assert!(held <= MAX_SHARED_BYTES, "{held} > {MAX_SHARED_BYTES}");
        assert_eq!(held, f.budget.used());
        // the filters that overflowed the budget were closed; the others still hold their events
        assert!(held > MAX_SHARED_BYTES / 2);
        drop(f);
    }

    #[test]
    fn range_bounds_only_absolute_numbers() {
        let l = json!({"blockNumber": "0x10"});
        assert!(in_range(&l, None, None));
        assert!(in_range(&l, Some(0x10), Some(0x10)));
        assert!(!in_range(&l, Some(0x11), None));
        assert!(!in_range(&l, None, Some(0xf)));
    }
}
