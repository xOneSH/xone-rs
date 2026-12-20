//! The JSON-RPC 2.0 core: parsing, batches, the registry and the ADR-007 section 4 quotas.
//!
//! Method names are exact: `XDPoS_getSigners` and nothing else (geth `rpc/service.go` registers
//! the namespace as written; `xdpos_getSigners` is `-32601`). A method outside the registry, in
//! any namespace, is `-32601` with geth's message (`rpc/errors.go:78-82`).

use crate::{
    api::Backend,
    subscriptions::Hub,
    types::{Params, RpcError, R},
};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv6Addr};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, PoisonError,
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// ADR-007 section 4 cost classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cost {
    C0,
    C1,
    C2,
    C3,
}

impl Cost {
    pub fn units(self) -> u64 {
        match self {
            Cost::C0 => 1,
            Cost::C1 => 5,
            Cost::C2 => 20,
            Cost::C3 => 100,
        }
    }
    pub(crate) fn index(self) -> usize {
        match self {
            Cost::C0 => 0,
            Cost::C1 => 1,
            Cost::C2 => 2,
            Cost::C3 => 3,
        }
    }
}

/// Methods the consensus client and sync probes use. They must not wait behind a long `eth_*`
/// or import job on the shared `spawn_blocking` pool.
pub(crate) fn is_live_method(method: &str) -> bool {
    method.starts_with("engine_")
        || matches!(
            method,
            "eth_syncing"
                | "eth_blockNumber"
                | "net_peerCount"
                | "web3_clientVersion"
                | "eth_chainId"
        )
}

fn all_live(methods: &[&str]) -> bool {
    !methods.is_empty() && methods.iter().all(|m| is_live_method(m))
}

/// Methods that read only the head snapshot or a constant: answered on the transport task, with
/// no worker-pool hop (the two cross-thread wake-ups cost more than the call).
/// The least time an Engine API call may run before it is answered "request timed out": above the
/// 8 s the consensus client waits for `forkchoiceUpdated` and `newPayload` (execution-apis
/// `paris.md`, timeouts), so the client, not this server, decides when a call is too slow.
pub const ENGINE_DEADLINE: Duration = Duration::from_secs(12);

fn is_inline_method(method: &str) -> bool {
    matches!(
        method,
        "eth_blockNumber" | "eth_chainId" | "net_version" | "web3_clientVersion" | "eth_syncing"
    )
}

/// A bounded worker pool: a full queue is refused, never grown. The queue is a lock-free
/// MPMC channel, so idle workers do not contend on one receiver lock.
struct LiveRpcPool {
    tx: crossbeam_channel::Sender<Box<dyn FnOnce() + Send>>,
}

fn start_named_pool(name: &str, workers: usize, queue: usize) -> Option<LiveRpcPool> {
    let (tx, rx) = crossbeam_channel::bounded::<Box<dyn FnOnce() + Send>>(queue);
    let mut started = 0usize;
    for i in 0..workers {
        let rx = rx.clone();
        let ok = std::thread::Builder::new()
            .name(format!("{name}-{i}"))
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    // a panicking handler must not end the worker; the dropped oneshot tells the caller
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                }
            })
            .is_ok();
        if ok {
            started += 1;
        }
    }
    (started > 0).then_some(LiveRpcPool { tx })
}

/// Queue length of each lane; a full lane answers `-32005`.
const LANE_QUEUE: usize = 64;

/// Run `f` on `pool`, or on `spawn_blocking` when there is none. `Err` when the queue is full.
fn spawn_rpc_job<T: Send + 'static>(
    pool: Option<&LiveRpcPool>,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<tokio::sync::oneshot::Receiver<Result<T, ()>>, ()> {
    use crossbeam_channel::TrySendError;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let run = move || {
        let _ = tx.send(Ok(f()));
    };
    match pool {
        None => {
            tokio::task::spawn_blocking(run);
        }
        Some(p) => match p.tx.try_send(Box::new(run)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => return Err(()),
            Err(TrySendError::Disconnected(job)) => {
                tokio::task::spawn_blocking(job);
            }
        },
    }
    Ok(rx)
}

/// What a handler may use.
pub struct Ctx<'a> {
    pub be: &'a Backend,
    /// Set when the client is gone or the deadline passed; long handlers check it.
    pub cancel: &'a AtomicBool,
    pub limits: &'a Limits,
    /// The transport's event hub and polling filters (`filters.rs`).
    pub hub: &'a Hub,
    pub filters: &'a crate::filters::Filters,
    /// The last tip suggestion and the head it was sampled at.
    pub tip_cache: &'a std::sync::Mutex<Option<(alloy_primitives::B256, alloy_primitives::U256)>>,
    /// Decoded receipts by block hash.
    pub receipt_cache: &'a Mutex<crate::receipt_cache::ReceiptCache>,
    /// `eth_feeHistory` rows by block hash.
    pub fee_cache: &'a Mutex<crate::fee_cache::FeeCache>,
    /// Complete JSON for the `result` field, written by a streaming handler.
    /// When set, the transport emits these bytes instead of serializing the returned Value.
    pub raw_result: &'a Mutex<Option<Vec<u8>>>,
    /// Listener transport (`http`, `ws`, `ipc`, or `rpc`).
    pub transport: &'static str,
    /// Per-method counters of this server; handlers add query-shape series (`eth_getLogs` spans).
    pub methods: &'a crate::method_stats::MethodStats,
}

impl Ctx<'_> {
    /// Store a complete JSON `result` (already encoded). Used by `eth_getLogs` and traces.
    pub fn set_raw_result(&self, bytes: Vec<u8>) {
        *self
            .raw_result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bytes);
    }

    /// The decoded receipts of block `hash`, from the cache or decoded once from the stored ones.
    /// The caller has checked that the block is canonical and its receipts are not pruned. `missing`
    /// is the error when the store has none.
    pub fn receipts_of(
        &self,
        hash: alloy_primitives::B256,
        missing: impl FnOnce() -> RpcError,
    ) -> Result<std::sync::Arc<Vec<xone_consensus::verify::Receipt>>, RpcError> {
        let held = |g: &Mutex<crate::receipt_cache::ReceiptCache>| {
            g.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&hash)
        };
        if let Some(r) = held(self.receipt_cache) {
            return Ok(r);
        }
        let raw = self.be.chain.receipts(hash).ok_or_else(missing)?;
        let rc = std::sync::Arc::new(crate::json::decode_receipts(&raw)?);
        self.receipt_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(hash, &raw, rc.clone(), self.limits.receipt_cache_bytes);
        Ok(rc)
    }
}

pub type Handler = Box<dyn Fn(&Ctx, &Params) -> R + Send + Sync>;

#[derive(Default)]
pub struct Registry {
    map: HashMap<&'static str, (Cost, Handler)>,
}

/// Methods that put a transaction into the pool (`--rpc.validator` refuses them).
pub fn is_submission(method: &str) -> bool {
    method.starts_with("eth_send") || method.starts_with("personal_send")
}

impl Registry {
    pub fn add(
        &mut self,
        name: &'static str,
        cost: Cost,
        f: impl Fn(&Ctx, &Params) -> R + Send + Sync + 'static,
    ) {
        self.map.insert(name, (cost, Box::new(f)));
    }
    pub fn get(&self, name: &str) -> Option<&(Cost, Handler)> {
        self.map.get(name)
    }
    /// Removes `name` and returns its entry (the alias table of `xdc` moves handlers, never copies them).
    pub fn take(&mut self, name: &str) -> Option<(Cost, Handler)> {
        self.map.remove(name)
    }
    pub fn put(&mut self, name: &'static str, entry: (Cost, Handler)) {
        self.map.insert(name, entry);
    }
    /// Whether any method of namespace `ns` (`eth` for `eth_*`) is served.
    pub fn has_namespace(&self, ns: &str) -> bool {
        self.map
            .keys()
            .any(|k| k.split_once('_').is_some_and(|(n, _)| n == ns))
    }
    /// Every registered name, sorted.
    pub fn names(&self) -> Vec<&'static str> {
        let mut v: Vec<_> = self.map.keys().copied().collect();
        v.sort_unstable();
        v
    }
}

/// whether a request that took `took` is logged under `--rpc.slow`.
pub fn slow_request(threshold: Option<Duration>, took: Duration) -> bool {
    threshold.is_some_and(|t| took >= t)
}

#[cfg(test)]
mod slow_tests {
    use super::*;

    #[test]
    fn only_requests_at_or_over_the_threshold_are_slow() {
        assert!(!slow_request(None, Duration::from_secs(60)));
        let t = Some(Duration::from_millis(500));
        assert!(!slow_request(t, Duration::from_millis(499)));
        assert!(slow_request(t, Duration::from_millis(500)));
    }
}

/// ADR-007 Q12-Q14 and section 4. Defaults are the table's; the node overrides from `[limits]`.
#[derive(Debug, Clone)]
pub struct Limits {
    pub http_connections: usize,
    pub http_waiting: usize,
    pub http_in_flight: usize,
    pub ws_connections: usize,
    pub ws_in_flight: usize,
    pub ws_out_buffer: usize,
    /// `eth_sendRawTransactionSync` wait without `timeoutMs` (geth `TxSyncDefaultTimeout`: 20 s).
    pub tx_sync_default_timeout: Duration,
    /// The longest `timeoutMs` honoured (geth `TxSyncMaxTimeout`: 1 min).
    pub tx_sync_max_timeout: Duration,
    /// Requests of one transport that wait inside `eth_sendRawTransactionSync` at once; the next
    /// is `-32005`.
    pub tx_sync_waiters: usize,
    /// Interval at which the server pings a WebSocket client (geth `wsPingInterval`).
    pub ws_ping_interval: Duration,
    /// Time a WebSocket Ping may wait for its Pong before the connection is closed.
    pub ws_pong_timeout: Duration,
    /// Negotiate RFC 7692 permessage-deflate on WebSocket upgrades (`--ws.compression`).
    pub ws_compression: bool,
    /// Subscriptions one WebSocket or IPC connection may hold.
    pub subs_per_conn: usize,
    /// Subscriptions all connections together may hold.
    pub subs_total: usize,
    pub ipc_connections: usize,
    pub ipc_in_flight: usize,
    pub body_bytes: usize,
    pub batch_items: usize,
    pub response_bytes: usize,
    /// Read-only members of one batch that run at once; 1 runs a batch in order, as before.
    pub batch_parallel: usize,
    /// Bytes the decoded-receipt cache may hold (`receipt_cache::cache_bytes_for` of `--cache`).
    pub receipt_cache_bytes: usize,
    /// --engine.vops-profiles: engine_getInclusionListV1 offers only what EIP-8369 Profile 1
    /// covers. Devnets only; off by default, the list is as before.
    pub vops_profiles: bool,
    /// `--rpc.historical`: below-floor reads go to an archive endpoint.
    pub historical: crate::historical::Historical,
    /// `--builder.disallow`: addresses `flashbots_validateBuilderSubmissionV3` to `V5` refuse.
    pub builder_disallow: std::collections::HashSet<alloy_primitives::Address>,
    /// `--rpc.send-policy`: rules for guarded senders of `eth_sendRawTransaction`. None: off.
    pub send_policy: Option<std::sync::Arc<crate::send_policy::SendPolicy>>,
    /// `--rpc.txforward`: accepted raw transactions also go to a trusted upstream.
    pub txforward: crate::txforward::TxForward,
    /// `--rpc.txforward.local`: false with a forwarder is forward-only.
    pub txforward_local: bool,
    /// `--rpc.validator`: every transaction-submission method is refused on this listener.
    pub deny_submission: bool,
    /// Concurrency per class C0..C3 (C0 is bounded by the transport's own in-flight limit).
    pub class_concurrency: [usize; 4],
    pub deadline: [Duration; 4],
    /// Per client (principal, else remote IP; IPv6 by /64) in `BucketScope::Client`, else the
    /// one transport-wide bucket. A connection with neither has its own bucket.
    pub bucket_burst: u64,
    pub bucket_per_sec: u64,
    pub bucket_scope: BucketScope,
    /// One ceiling for the whole transport, all clients together (`--rpc.bucket.global.*`).
    pub global_bucket_burst: u64,
    pub global_bucket_per_sec: u64,
    /// `--rpc.rangelimit`; 0 is no limit.
    pub logs_blocks: u64,
    /// `--rpc.logs.maxresults`; 0 is no limit.
    pub logs_results: usize,
    /// `--rpc.trace.maxitems`: most items in one `debug_traceCallMany` or `debug_traceSequence`
    /// request; 0 is no limit.
    pub trace_items: usize,
    /// `eth_call`/`eth_estimateGas` gas cap (geth `--rpc.gascap`); 0 is no cap.
    pub call_gas_cap: u64,
    /// Fee cap in ether for a sent transaction (geth `--rpc.txfeecap`); 0 is no cap.
    pub tx_fee_cap: f64,
    /// Admit legacy transactions signed without a chain ID (not EIP-155 replay protected) through
    /// `eth_sendRawTransaction` (geth `--rpc.allow-unprotected-txs`); refused by default.
    pub allow_unprotected_txs: bool,
    /// Write addresses in public RPC results as `xdc...` (geth-XDC `--enable-xdc-prefix`).
    pub xdc_prefix: bool,
    /// Deadline of a message holding `eth_call` (geth `--rpc.evmtimeout`); zero keeps the class
    /// deadline.
    pub evm_timeout: Duration,
    /// `--rpc.slow`: requests at least this long are logged; None is off.
    pub slow: Option<Duration>,
    /// Most addresses, and alternatives in one topic position, of a log filter (geth
    /// `--rpc.logquerylimit`).
    pub log_query_limit: usize,
    /// Most polling filters per transport.
    pub filters_max: usize,
    /// HTTP: time to receive a request head. hyper starts this timer when it waits for the next
    /// request, so it also bounds an idle keep-alive connection (geth `ReadHeaderTimeout`).
    pub http_header_timeout: Duration,
    /// HTTP: time to receive the whole request body once the head is in (geth `ReadTimeout`).
    pub http_body_timeout: Duration,
    /// HTTP, WebSocket and IPC: longest time a write may make no progress (geth `WriteTimeout`);
    /// the connection is then closed.
    pub http_write_timeout: Duration,
    /// Fee oracle behind `eth_gasPrice` and `eth_maxPriorityFeePerGas` (geth `--gpo.*`).
    pub gpo: GasOracle,
}

/// geth `gasprice.Config`: blocks sampled, the percentile taken, the highest tip suggested and the
/// tip below which a transaction is not sampled (wei).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasOracle {
    pub blocks: usize,
    pub percentile: usize,
    pub max_price: u128,
    pub ignore_price: u128,
}

impl GasOracle {
    /// geth defaults: 20 blocks, 60th percentile, 500 gwei, 2 wei.
    pub const DEFAULT: Self = Self {
        blocks: 20,
        percentile: 60,
        max_price: 500_000_000_000,
        ignore_price: 2,
    };
}

impl Default for GasOracle {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            http_connections: 256,
            http_waiting: 128,
            http_in_flight: 64,
            ws_connections: 128,
            ws_in_flight: 8,
            ws_out_buffer: 1024,
            tx_sync_default_timeout: Duration::from_secs(20),
            tx_sync_max_timeout: Duration::from_secs(60),
            tx_sync_waiters: 64,
            ws_ping_interval: Duration::from_secs(30),
            ws_pong_timeout: Duration::from_secs(30),
            ws_compression: false,
            subs_per_conn: 128,
            subs_total: 4096,
            ipc_connections: 16,
            ipc_in_flight: 8,
            body_bytes: 5 << 20,
            batch_items: 100,
            response_bytes: 20 << 20,
            batch_parallel: 4,
            receipt_cache_bytes: crate::receipt_cache::CACHE_BYTES,
            vops_profiles: false,
            historical: crate::historical::Historical(None),
            builder_disallow: Default::default(),
            send_policy: None,
            txforward: crate::txforward::TxForward(None, Default::default()),
            txforward_local: true,
            deny_submission: false,
            class_concurrency: [usize::MAX >> 4, 32, 8, 2],
            deadline: [
                Duration::from_secs(2),
                Duration::from_secs(10),
                Duration::from_secs(10),
                Duration::from_secs(30),
            ],
            bucket_burst: 400,
            bucket_per_sec: 200,
            bucket_scope: BucketScope::Client,
            global_bucket_burst: 4_000,
            global_bucket_per_sec: 2_000,
            logs_blocks: 10_000,
            logs_results: 10_000,
            trace_items: 1_000,
            call_gas_cap: 50_000_000,
            tx_fee_cap: 1.0,
            allow_unprotected_txs: false,
            xdc_prefix: false,
            evm_timeout: Duration::from_secs(5),
            slow: None,
            log_query_limit: crate::subscriptions::LOG_QUERY_LIMIT,
            filters_max: crate::filters::MAX_FILTERS,
            http_header_timeout: Duration::from_secs(30),
            http_body_timeout: Duration::from_secs(30),
            http_write_timeout: Duration::from_secs(30),
            gpo: GasOracle::DEFAULT,
        }
    }
}

/// A token bucket in cost units. Like `TokenBucket` (crates/xone-primitives/src/limits/bucket.rs)
/// but a cost above the burst is admitted from a full bucket and put into debt, where that one
/// never admits it; this crate cannot use it (layering, `ci/layering.py`).
#[derive(Debug)]
pub struct Bucket {
    cap: u64,
    rate: u64,
    /// Below zero after a cost above the burst: the debt is repaid at `rate` before the next take.
    level: i128,
    last_ms: u64,
}

impl Bucket {
    pub fn new(burst: u64, per_sec: u64, now_ms: u64) -> Self {
        let cap = burst.saturating_mul(1000);
        Self {
            cap,
            rate: per_sec,
            level: i128::from(cap),
            last_ms: now_ms,
        }
    }
    /// Refilled to the burst: the same as a new bucket.
    fn full(&self, now_ms: u64) -> bool {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.level + i128::from(dt) * i128::from(self.rate) >= i128::from(self.cap)
    }
    /// Gives back what a `take` of `cost` took, when a later bucket refused the request.
    fn refund(&mut self, cost: u64) {
        self.level = (self.level + i128::from(cost) * 1000).min(i128::from(self.cap));
    }
    /// `take` for a shared bucket: the cost is clamped to the burst, so it never goes into debt.
    fn take_capped(&mut self, now_ms: u64, cost: u64) -> Result<(), u64> {
        self.take(now_ms, cost.min(self.cap / 1000))
    }
    fn refund_capped(&mut self, cost: u64) {
        self.refund(cost.min(self.cap / 1000));
    }
    /// `Ok` and the cost is taken, or `Err(seconds)` until the bucket holds `cost`. A cost above
    /// the burst needs a full bucket and is debited in full, so the bucket goes into debt and
    /// the batch is paid for at the configured rate, not at a discount.
    pub fn take(&mut self, now_ms: u64, cost: u64) -> Result<(), u64> {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        self.level =
            (self.level + i128::from(dt) * i128::from(self.rate)).min(i128::from(self.cap));
        let cost = i128::from(cost) * 1000;
        let need = cost.min(i128::from(self.cap));
        if need <= self.level {
            self.level -= cost;
            return Ok(());
        }
        let missing = u128::try_from(need - self.level).unwrap_or(0);
        let per_sec = u128::from(self.rate.max(1)) * 1000;
        Err(u64::try_from(missing.div_ceil(per_sec).max(1)).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod bucket_burst_tests {
    use super::Bucket;

    /// a cost above the burst is admitted from a full bucket and charged in full: the old clamp
    /// charged only the burst, so the second batch would have been admitted after 2 s.
    #[test]
    fn a_cost_above_the_burst_is_charged_in_full() {
        let mut b = Bucket::new(400, 200, 0);
        assert_eq!(b.take(0, 2000), Ok(()));
        assert_eq!(b.take(0, 1), Err(9));
        // 1600 units of debt at 200/s: a full bucket again after 10 s
        assert_eq!(b.take(2_000, 2000), Err(8));
        assert_eq!(b.take(9_999, 2000), Err(1));
        assert_eq!(b.take(10_000, 2000), Ok(()));
        // a shared bucket is charged at most its burst: never in debt, full again after 2 s
        let mut g = Bucket::new(400, 200, 0);
        assert_eq!(g.take_capped(0, 10_000), Ok(()));
        assert_eq!(g.take_capped(2_000, 10_000), Ok(()));
        // a refund of an oversize charge restores the bucket
        let mut r = Bucket::new(10, 1, 0);
        assert_eq!(r.take(0, 500), Ok(()));
        r.refund(500);
        assert_eq!(r.take(0, 10), Ok(()));
    }
}

/// Most clients tracked at once. At the cap a batch of the longest idle is dropped, so the
/// scan is paid once per `MAX_CLIENTS / 8` new clients.
const MAX_CLIENTS: usize = 65_536;

/// Who a bucket belongs to: a principal of the `--rpc.acl` list, else the remote address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ClientKey {
    Principal(String),
    Ip(IpAddr),
}

/// The bucket key of a remote address: IPv4-mapped IPv6 as IPv4, other IPv6 by its /64.
fn client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
        v4 => v4,
    }
}

/// Where the bucket limits bind (`--rpc.bucket.scope`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BucketScope {
    /// `--rpc.bucket.rate/burst` apply to each client; the global bucket bounds all together.
    #[default]
    Client,
    /// One bucket for the whole transport, sized by `--rpc.bucket.rate/burst` (the old rule).
    Transport,
}

/// Requests refused by the per-client (or per-connection) bucket and by the global bucket.
pub static REFUSED_CLIENT: AtomicU64 = AtomicU64::new(0);
pub static REFUSED_GLOBAL: AtomicU64 = AtomicU64::new(0);

/// Per-client buckets, bounded by `MAX_CLIENTS`; `evictions` counts the eviction passes.
#[derive(Default)]
struct Clients(HashMap<ClientKey, Bucket>, u64);

impl Clients {
    fn take(&mut self, l: &Limits, key: &ClientKey, now: u64, units: u64) -> Result<(), u64> {
        if !self.0.contains_key(key) && self.0.len() >= MAX_CLIENTS {
            self.evict(now);
        }
        self.0
            .entry(key.clone())
            .or_insert_with(|| Bucket::new(l.bucket_burst, l.bucket_per_sec, now))
            .take(now, units)
    }

    fn refund(&mut self, key: &ClientKey, units: u64) {
        if let Some(b) = self.0.get_mut(key) {
            b.refund(units);
        }
    }

    /// Frees at least `MAX_CLIENTS / 8` slots: refilled buckets first (same as a new one), then
    /// the longest idle.
    fn evict(&mut self, now: u64) {
        self.1 += 1;
        self.0.retain(|_, b| !b.full(now));
        let want = self.0.len().saturating_sub(MAX_CLIENTS - MAX_CLIENTS / 8);
        if want == 0 {
            return;
        }
        // indebted buckets last: evicting one would wipe its debt
        let mut by_age: Vec<((bool, u64), ClientKey)> = self
            .0
            .iter()
            .map(|(k, b)| ((b.level < 0, b.last_ms), k.clone()))
            .collect();
        by_age.select_nth_unstable_by_key(want - 1, |e| e.0);
        for (_, k) in &by_age[..want] {
            self.0.remove(k);
        }
    }
}

/// Per-connection state: its bucket and in-flight permits.
pub struct Conn {
    /// Used when `client` is `None` (IPC, Engine API) and in `BucketScope::Transport`.
    pub bucket: Mutex<Bucket>,
    /// Remote IP of an HTTP or WebSocket connection: in `BucketScope::Client` its requests are
    /// charged to that client's bucket.
    pub client: Option<IpAddr>,
    pub in_flight: Arc<Semaphore>,
    pub id: u64,
    /// Authenticated principal of this connection or request.
    pub principal: Mutex<Option<crate::policy::Principal>>,
    /// After-reply actions waiting for the writer: each runs once `written` reaches its message
    /// sequence number ([`Conn::after_written`]); those left run when the connection is dropped.
    after: Mutex<Vec<(u64, AfterReply)>>,
    /// Messages the connection's writer has written and flushed.
    written: std::sync::atomic::AtomicU64,
}

impl Conn {
    /// Runs `after` once the writer has written message `seq` (an [`crate::outbox::Outbox`]
    /// sequence number), or when the connection ends. `u64::MAX`: when the connection ends.
    pub(crate) fn after_written(&self, seq: u64, after: AfterReply) {
        if after.is_empty() {
            return;
        }
        if self.written.load(Ordering::Acquire) >= seq {
            drop(after);
            return;
        }
        lock(&self.after).push((seq, after));
        // the writer may have passed `seq` meanwhile
        self.wrote(0);
    }

    /// The writer wrote and flushed `n` more messages: runs the actions now due.
    pub(crate) fn wrote(&self, n: u64) {
        let done = self.written.fetch_add(n, Ordering::AcqRel) + n;
        let due: Vec<(u64, AfterReply)> = {
            let mut a = lock(&self.after);
            if a.is_empty() {
                return;
            }
            let (due, keep) = std::mem::take(&mut *a)
                .into_iter()
                .partition(|(seq, _)| *seq <= done);
            *a = keep;
            due
        };
        drop(due);
    }
}

/// A reply to one request body. `retry_after` is set when the whole call was rejected (HTTP 429).
pub struct Reply {
    pub body: Option<Vec<u8>>,
    pub retry_after: Option<u64>,
    /// What the handlers asked to run once this reply is written ([`after_reply`]). The transport
    /// keeps it until the reply is written and flushed; dropping it runs the actions.
    pub after: AfterReply,
}

/// Actions to run after a reply has been written and flushed to its client ([`after_reply`]).
/// Dropping the value runs them, so an action also runs when the reply cannot be delivered (the
/// client left) or there is none (a notification).
#[derive(Default)]
pub struct AfterReply(Vec<Box<dyn FnOnce() + Send>>);

impl AfterReply {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for AfterReply {
    fn drop(&mut self) {
        for f in self.0.drain(..) {
            f();
        }
    }
}

/// The scope one request body is served in: the client's address and the after-reply actions
/// its handlers queue. Bound per thread like the principal; a parallel batch run binds it in each
/// member's thread. Dropping the last handle runs actions queued after the reply was taken (a
/// handler that outlived its deadline).
struct Scope {
    client: Option<IpAddr>,
    after: Mutex<AfterReply>,
}

thread_local! {
    static SCOPE: std::cell::RefCell<Option<Arc<Scope>>> = const { std::cell::RefCell::new(None) };
}

struct ScopeBind(Option<Arc<Scope>>);

impl Drop for ScopeBind {
    fn drop(&mut self) {
        SCOPE.with(|s| *s.borrow_mut() = self.0.take());
    }
}

fn bind_scope(scope: Option<Arc<Scope>>) -> ScopeBind {
    ScopeBind(SCOPE.with(|s| s.replace(scope)))
}

fn current_scope() -> Option<Arc<Scope>> {
    SCOPE.with(|s| s.borrow().clone())
}

/// Runs `f` once the reply to the current request has been written and flushed to the client
/// (IPC and WebSocket: after the writer wrote that message; HTTP: after the response was written
/// and the connection, closed for it, shut down). In a batch, after the whole batch reply. Outside
/// a transport request (`handle_bytes`) it runs at once.
pub fn after_reply(f: impl FnOnce() + Send + 'static) {
    match current_scope() {
        Some(s) => lock(&s.after).0.push(Box::new(f)),
        None => f(),
    }
}

/// The remote IP of the current request's HTTP or WebSocket connection; `None` over IPC or
/// outside a transport request.
pub fn current_client() -> Option<IpAddr> {
    current_scope().and_then(|s| s.client)
}

pub struct Rpc {
    pub be: Backend,
    pub reg: Registry,
    pub limits: Limits,
    /// `Host` and `Origin` checks of the transports (`policy.rs`).
    pub policy: crate::policy::Policy,
    /// Shared with the node, which publishes each canonical block to it.
    pub hub: Arc<Hub>,
    /// Polling filters installed over this transport, fed by `hub`.
    pub filters: crate::filters::Filters,
    pub(crate) tip_cache:
        std::sync::Mutex<Option<(alloy_primitives::B256, alloy_primitives::U256)>>,
    /// Shared by every listener of the node, so `--cache` is spent once.
    pub receipt_cache: Arc<Mutex<crate::receipt_cache::ReceiptCache>>,
    pub fee_cache: Arc<Mutex<crate::fee_cache::FeeCache>>,
    class_sem: [Arc<Semaphore>; 4],
    /// `engine_*` lane, apart from the public probes.
    engine_pool: Option<LiveRpcPool>,
    /// Public live probes (`eth_syncing`, `eth_blockNumber`, ...).
    live_pool: Option<LiveRpcPool>,
    pub(crate) global_bucket: Mutex<Bucket>,
    clients: Mutex<Clients>,
    /// Set by the node's watchdog: C2 and C3 answer `-32005 "node busy"` (ADR-007 section 3, rule 6).
    pub shed: AtomicBool,
    /// `--rpc.record`: every dispatched request, minus the denied methods.
    pub recorder: Option<Arc<crate::record::Recorder>>,
    /// `--debug.engine-record`: each `engine_*` call with its response. Set on the Engine API
    /// transports only; it sees the body after the JWT check, never the headers.
    pub engine_recorder: Option<Arc<crate::record::Recorder>>,
    /// `--debug.engine.skip-*`: answer the next calls SYNCING without running them. Engine
    /// transports only; shared, so the count is per node, not per transport.
    pub engine_skip: Option<Arc<EngineSkip>>,
    /// `--graphql`: serve EIP-1767 at `/graphql` on this HTTP transport.
    pub graphql: bool,
    /// The transport name written by the recorder (`http`, `ws`, `ipc`).
    pub transport: &'static str,
    /// Per-method calls and latency; the node shares one across its transports.
    pub methods: Arc<crate::method_stats::MethodStats>,
    start: Instant,
    next_conn: Mutex<u64>,
}

/// geth `hasValidID`: a string, a number or null. An object or an array is not an id.
fn valid_id(v: &Value) -> bool {
    !matches!(v, Value::Object(_) | Value::Array(_))
}

/// The id a reply to `req` carries: `None` for a valid notification (no reply), `Null` for a
/// request that is not an object or has an invalid id, else the request's own id.
fn reply_id(req: &Value) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(Value::Null);
    };
    match obj.get("id") {
        None => {
            let valid = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
                && obj.get("method").and_then(Value::as_str).is_some();
            (!valid).then_some(Value::Null)
        }
        Some(id) if valid_id(id) => Some(id.clone()),
        Some(_) => Some(Value::Null),
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets the flag when dropped: the request future was dropped (client gone) or finished.
pub(crate) struct CancelOnDrop(pub(crate) Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Rpc {
    pub fn new(be: Backend, limits: Limits) -> Arc<Self> {
        let mut reg = Registry::default();
        crate::eth::register(&mut reg);
        crate::net::register(&mut reg);
        crate::web3::register(&mut reg);
        crate::txpool::register(&mut reg);
        crate::admin::register(&mut reg);
        crate::debug::register(&mut reg);
        crate::xdpos::register(&mut reg);
        crate::xdc_ext::register(&mut reg);
        crate::pq_json::register_eth(&mut reg);
        crate::pq_json::register_xdpos(&mut reg);
        crate::policy::register_modules(
            &mut reg,
            &["eth", "net", "web3", "txpool", "admin", "debug", "xdpos"].map(String::from),
        );
        let hub = Arc::new(Hub::with_xdc_prefix(limits.xdc_prefix));
        let sem = |i: usize| {
            Arc::new(Semaphore::new(
                limits.class_concurrency[i].min(Semaphore::MAX_PERMITS),
            ))
        };
        Arc::new(Self {
            be,
            reg,
            class_sem: [sem(0), sem(1), sem(2), sem(3)],
            engine_pool: start_named_pool("xone-engine-rpc", 4, LANE_QUEUE),
            live_pool: start_named_pool("xone-live-rpc", 4, LANE_QUEUE),
            global_bucket: Mutex::new(match limits.bucket_scope {
                BucketScope::Client => {
                    Bucket::new(limits.global_bucket_burst, limits.global_bucket_per_sec, 0)
                }
                BucketScope::Transport => {
                    Bucket::new(limits.bucket_burst, limits.bucket_per_sec, 0)
                }
            }),
            clients: Mutex::default(),
            limits,
            policy: Default::default(),
            hub,
            filters: Default::default(),
            tip_cache: Default::default(),
            receipt_cache: Arc::default(),
            fee_cache: Arc::default(),
            shed: AtomicBool::new(false),
            recorder: None,
            engine_recorder: None,
            engine_skip: None,
            graphql: false,
            transport: "rpc",
            methods: Arc::default(),
            start: Instant::now(),
            next_conn: Mutex::new(0),
        })
    }

    /// Milliseconds since this `Rpc` was built: the clock of every quota bucket.
    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn new_conn(&self, in_flight: usize) -> Conn {
        self.new_conn_from(in_flight, None)
    }

    /// A connection from `client`: its requests share that address's bucket, so opening a new
    /// connection per request does not get a full bucket each time.
    pub fn new_conn_from(&self, in_flight: usize, client: Option<IpAddr>) -> Conn {
        let mut n = lock(&self.next_conn);
        *n += 1;
        Conn {
            bucket: Mutex::new(Bucket::new(
                self.limits.bucket_burst,
                self.limits.bucket_per_sec,
                self.now_ms(),
            )),
            client,
            in_flight: Arc::new(Semaphore::new(in_flight)),
            id: *n,
            principal: Mutex::new(None),
            after: Mutex::new(Vec::new()),
            written: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Charges `units` to the client's (or the connection's) bucket, then to the transport-wide
    /// one (giving the first back if the second refuses); `Err(seconds)` to wait.
    pub(crate) fn charge(&self, conn: &Conn, units: u64) -> Result<(), u64> {
        self.charge_ticket(conn, units).map(|_| ())
    }

    /// `charge`, and the bucket owner it charged, for [`Self::uncharge`]. Only a client's own
    /// bucket carries debt; a per-connection bucket (transport scope, IPC, Engine API) charges
    /// at most its burst, as before.
    pub(crate) fn charge_ticket(&self, conn: &Conn, units: u64) -> Result<Option<ClientKey>, u64> {
        let now = self.now_ms();
        let key = self.client_key(conn);
        let own = match &key {
            Some(k) => lock(&self.clients).take(&self.limits, k, now, units),
            None => lock(&conn.bucket).take_capped(now, units),
        };
        if let Err(secs) = own {
            REFUSED_CLIENT.fetch_add(1, Ordering::Relaxed);
            return Err(secs);
        }
        // the shared bucket is charged at most its burst: one client must not put it into debt
        let global = lock(&self.global_bucket).take_capped(now, units);
        if global.is_err() {
            REFUSED_GLOBAL.fetch_add(1, Ordering::Relaxed);
            // a refusal by the shared bucket must not drain this client's tokens
            self.refund_own(conn, &key, units);
        }
        global.map(|()| key)
    }

    fn client_key(&self, conn: &Conn) -> Option<ClientKey> {
        (self.limits.bucket_scope == BucketScope::Client)
            .then(|| {
                // Only a `sub` of the operator's ACL names a client: any other is chosen by the
                // caller (a self-signed token), so it would be a new bucket per request.
                lock(&conn.principal)
                    .as_ref()
                    .and_then(|p| p.sub.clone())
                    .filter(|s| self.policy.acl.contains_key(s))
                    .map(ClientKey::Principal)
                    .or(conn.client.map(|ip| ClientKey::Ip(client_ip(ip))))
            })
            .flatten()
    }

    fn refund_own(&self, conn: &Conn, key: &Option<ClientKey>, units: u64) {
        match key {
            Some(k) => lock(&self.clients).refund(k, units),
            None => lock(&conn.bucket).refund_capped(units),
        }
    }

    /// Gives back a successful `charge` when the request is refused before any work is done.
    pub(crate) fn uncharge(&self, conn: &Conn, key: &Option<ClientKey>, units: u64) {
        self.refund_own(conn, key, units);
        lock(&self.global_bucket).refund_capped(units);
    }

    /// One permit of `cost`'s class (C0 is not bounded), or `Err` when the class is full.
    pub(crate) fn class_permit(
        &self,
        cost: Cost,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
        if cost == Cost::C0 {
            return Ok(None);
        }
        self.class_sem[cost.index()]
            .clone()
            .try_acquire_owned()
            .map(Some)
            .map_err(drop)
    }

    /// The time budget of one method: the class deadline, or `evm_timeout` for `eth_call` when
    /// set (geth applies `RPCEVMTimeout` to `eth_call` only). A batch gets the largest.
    ///
    /// Engine API calls get at least [`ENGINE_DEADLINE`]: they are C0 (2 s by default), but a
    /// forkchoice that unwinds and commits a branch, or a newPayload of a heavy block, can take
    /// longer on a loaded host. The handler runs to the end anyway (it holds the engine lock), so a
    /// short deadline only answered "request timed out" for work that then completed, and the
    /// consensus client saw an error where the specification allows it 8 s.
    fn deadline_of(&self, method: &str, cost: Cost) -> Duration {
        if method.starts_with("engine_") {
            self.limits.deadline[cost.index()].max(ENGINE_DEADLINE)
        } else if method == "eth_call" && !self.limits.evm_timeout.is_zero() {
            self.limits.evm_timeout
        } else if method == "eth_sendRawTransactionSync" {
            // the wait has its own bound and answers error 4 at it
            self.limits.tx_sync_max_timeout + Duration::from_secs(1)
        } else {
            self.limits.deadline[cost.index()]
        }
    }

    fn cost_of(&self, method: &str) -> Cost {
        // ADR-007: default C1 for an unknown method.
        self.reg.get(method).map_or(Cost::C1, |(c, _)| *c)
    }

    /// One request object to its response; `None` for a notification.
    fn one(&self, req: &Value, cancel: &AtomicBool) -> Option<Value> {
        self.one_bytes(req, cancel)
            .and_then(|b| serde_json::from_slice(&b).ok())
    }

    /// Like [`Self::one`], but the envelope is already encoded so a streaming
    /// `result` does not have to be parsed back into a [`Value`].
    fn one_bytes(&self, req: &Value, cancel: &AtomicBool) -> Option<Vec<u8>> {
        let fail = |id: Option<Value>, e: RpcError| {
            serde_json::to_vec(
                &json!({"jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "error": e.to_value()}),
            )
            .ok()
        };
        let Some(obj) = req.as_object() else {
            return fail(None, RpcError::invalid_request("invalid request"));
        };
        let id = obj.get("id").cloned();
        // geth `hasValidID` (`rpc/json.go`): an object or array id is refused before dispatch, and
        // is not echoed back.
        if id.as_ref().is_some_and(|v| !valid_id(v)) {
            return fail(None, RpcError::invalid_request("invalid request id"));
        }
        let method = obj.get("method").and_then(Value::as_str);
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || method.is_none() {
            return fail(id, RpcError::invalid_request("invalid request"));
        }
        let method = method.unwrap_or("");
        // Fail closed: only a method the node serves is recorded. An unserved name (old
        // OpenEthereum or Nethermind key and password calls) is refused below and never written.
        if let Some(r) = self
            .recorder
            .as_ref()
            .filter(|_| self.reg.get(method).is_some())
        {
            r.record(self.transport, method, obj.get("params"));
        }
        let notification = id.is_none();
        let t0 = Instant::now();
        let (res, raw) = self.call_inner(method, obj.get("params"), cancel);
        if notification {
            return None;
        }
        let out = match (res, raw) {
            (Ok(_), Some(result)) => wrap_ok(&id, &result),
            (Ok(v), None) => {
                serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": v})).ok()
            }
            (Err(e), _) => fail(id, e),
        };
        if let Some(b) = &out {
            self.methods
                .response_bytes(method, u64::try_from(b.len()).unwrap_or(u64::MAX));
            if let Some(r) = self
                .engine_recorder
                .as_ref()
                .filter(|_| method.starts_with("engine_"))
            {
                let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
                r.record_exchange(method, obj.get("params"), b, ms);
            }
        }
        out
    }

    /// `--debug.engine.reorg-*`: sends a forkchoiceUpdated that rewinds the head `depth` blocks
    /// (never to or below the finalized block) before the real one. The reply is dropped.
    fn inject_reorg(&self, method: &str, params: Option<&Value>, depth: u64, cancel: &AtomicBool) {
        let Some(Value::Object(st)) = params.and_then(|p| p.get(0)) else {
            return;
        };
        let hash = |k: &str| {
            st.get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<alloy_primitives::B256>().ok())
        };
        let (Some(head), Some(fin)) = (hash("headBlockHash"), hash("finalizedBlockHash")) else {
            return;
        };
        let fin_n = self.be.chain.header(fin).map_or(0, |h| h.number);
        let Some(base) = reorg_base(
            |h| self.be.chain.header(h).map(|h| (h.number, h.parent_hash)),
            head,
            fin_n,
            depth,
        ) else {
            return;
        };
        let mut st = st.clone();
        st.insert("headBlockHash".into(), json!(format!("{base:#x}")));
        st.insert("safeBlockHash".into(), json!(format!("{fin:#x}")));
        tracing::warn!(target: "xone_engine", %head, %base, depth, "debug reorg injected before forkchoiceUpdated");
        let _ = self.call_inner(method, Some(&json!([st])), cancel);
    }

    /// Runs `method` with positional `params`.
    pub fn call(&self, method: &str, params: Option<&Value>, cancel: &AtomicBool) -> R {
        let (r, raw) = self.call_inner(method, params, cancel);
        match (r, raw) {
            (Ok(_), Some(b)) => {
                serde_json::from_slice(&b).map_err(|e| RpcError::internal(e.to_string()))
            }
            (r, _) => r,
        }
    }

    fn call_inner(
        &self,
        method: &str,
        params: Option<&Value>,
        cancel: &AtomicBool,
    ) -> (R, Option<Vec<u8>>) {
        if !self.policy.allow_method(method) {
            return (
                Err(RpcError::new(
                    -32601,
                    format!("method {method} is not allowed"),
                )),
                None,
            );
        }
        if self.limits.deny_submission && is_submission(method) {
            return (
                Err(RpcError::new(
                    -32601,
                    format!("method {method} is not available on a validator node"),
                )),
                None,
            );
        }
        let Some((cost, h)) = self.reg.get(method) else {
            self.methods.unknown_method();
            // eth_subscribe over a transport that cannot push (geth `notificationsUnsupportedError`).
            if method == "eth_subscribe"
                || method == "eth_unsubscribe"
                || method == "admin_peerEvents"
                || method == "admin_subscribe"
                || method == "admin_unsubscribe"
                || method == "debug_subscribe"
                || method == "debug_unsubscribe"
            {
                return (
                    Err(RpcError::new(-32601, "notifications not supported")),
                    None,
                );
            }
            return (Err(RpcError::method_not_found(method)), None);
        };
        // a registered engine call inside the skip budget answers SYNCING without running
        if self.engine_skip.as_ref().is_some_and(|s| s.take(method)) {
            let st = crate::engine::payload_status(crate::api::EngineStatus::Syncing);
            let v = if method.starts_with("engine_forkchoiceUpdated") {
                json!({"payloadStatus": st, "payloadId": null})
            } else {
                st
            };
            return (Ok(v), None);
        }
        thread_local!(static REORGING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
        if !REORGING.get() {
            if let Some(d) = self.engine_skip.as_ref().and_then(|s| s.reorg_due(method)) {
                REORGING.set(true);
                self.inject_reorg(method, params, d, cancel);
                REORGING.set(false);
            }
        }
        let t0 = Instant::now();
        let _active = self.methods.enter(cost.index());
        let _span = tracing::trace_span!(
            target: "xone_trace",
            "rpc",
            method,
            class = ?cost,
        )
        .entered();
        let raw = Mutex::new(None);
        let mut r = self.run(method, *cost, h, params, cancel, &raw);
        if let Err(e) = &r {
            if let Some(f) = self.limits.historical.retry(method, params, e) {
                r = f;
            }
        }
        r = self.limits.txforward.after_local(method, params, r);
        let outcome = match &r {
            Ok(_) => crate::method_stats::Outcome::Ok,
            Err(e) if e.code == -32005 => crate::method_stats::Outcome::Limited,
            Err(_) => crate::method_stats::Outcome::Error,
        };
        let took = t0.elapsed();
        self.methods.record(method, took, outcome);
        if slow_request(self.limits.slow, took) {
            tracing::warn!(
                target: "xone_rpc::slow",
                method,
                transport = self.transport,
                class = ?cost,
                ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                ok = r.is_ok(),
                "slow RPC request"
            );
        }
        let bytes = raw
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.limits.xdc_prefix && crate::json::xdc_prefix_applies(method) {
            return match bytes {
                Some(b) => {
                    let out = serde_json::from_slice::<Value>(&b).ok().and_then(|mut v| {
                        crate::json::xdc_prefix_result(method, &mut v);
                        serde_json::to_vec(&v).ok()
                    });
                    (r, Some(out.unwrap_or(b)))
                }
                None => (
                    r.map(|mut v| {
                        crate::json::xdc_prefix_result(method, &mut v);
                        v
                    }),
                    None,
                ),
            };
        }
        (r, bytes)
    }

    fn run(
        &self,
        method: &str,
        cost: Cost,
        h: &Handler,
        params: Option<&Value>,
        cancel: &AtomicBool,
        raw_result: &Mutex<Option<Vec<u8>>>,
    ) -> R {
        if cost >= Cost::C2 && self.shed.load(Ordering::Relaxed) {
            return Err(RpcError::limit(json!("node busy")));
        }
        let empty = Vec::new();
        let v = match params {
            None | Some(Value::Null) => &empty,
            Some(Value::Array(a)) => a,
            Some(_) => return Err(RpcError::invalid_params("non-array args")),
        };
        crate::arity::check(method, v)?;
        let ctx = Ctx {
            be: &self.be,
            cancel,
            limits: &self.limits,
            hub: &self.hub,
            filters: &self.filters,
            tip_cache: &self.tip_cache,
            receipt_cache: &self.receipt_cache,
            fee_cache: &self.fee_cache,
            raw_result,
            transport: self.transport,
            methods: &self.methods,
        };
        let (head, head_hash) = self.be.chain.head();
        let earliest = std::cell::Cell::new(None);
        h(
            &ctx,
            &Params {
                v,
                head,
                head_hash,
                finalized: self.be.chain.finalized(),
                safe: self.be.chain.safe(),
                earliest: crate::types::Earliest::Lazy(&*self.be.chain, &earliest),
            },
        )
    }

    /// Dispatches a parsed message (a request or a batch) synchronously, with `allow[c]`, the members of class `c` that may run at once in a
    /// parallel batch run: the class permits the message holds. C0 is not bounded.
    fn handle_value_with(
        &self,
        v: &Value,
        cancel: &AtomicBool,
        allow: [usize; 4],
    ) -> Option<Value> {
        match v {
            Value::Array(items) => {
                if items.is_empty() {
                    return Some(
                        json!({"jsonrpc": "2.0", "id": null, "error": RpcError::invalid_request("empty batch").to_value()}),
                    );
                }
                if items.len() > self.limits.batch_items {
                    return Some(
                        json!({"jsonrpc": "2.0", "id": null, "error": RpcError::invalid_request("batch too large").to_value()}),
                    );
                }
                // Cancellation (deadline or dropped request) is checked between members, so a
                // timed-out batch stops starting new work.
                //
                // the encoded size of the answers is counted as they are made. Once it
                // passes `response_bytes`, that member and every later one get "response too
                // large" under their own ids instead of running, so the batch never builds (or
                // serializes) a reply far above the cap (geth `batchResponseMaxSize`).
                let mut out: Vec<Value> = Vec::new();
                let mut bytes = 0usize;
                let par = self.limits.batch_parallel.max(1);
                let mut i = 0;
                'members: while i < items.len() {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    // a run of read-only members, at most `batch_parallel`, runs at once;
                    // any other member (a send, a filter, a subscription, an admin call) runs
                    // alone, after everything before it and before everything after it.
                    let mut j = i + 1;
                    if par > 1 && is_read_only(&items[i]) {
                        // a run never holds more members of a class than the message has
                        // class permits for, so a batch cannot exceed the class concurrency.
                        let class = |r: &Value| {
                            self.cost_of(r.get("method").and_then(Value::as_str).unwrap_or(""))
                                .index()
                        };
                        let mut held = [0usize; 4];
                        held[class(&items[i])] = 1;
                        while j < items.len() && j - i < par && is_read_only(&items[j]) {
                            let c = class(&items[j]);
                            if c != 0 && held[c] >= allow[c] {
                                break;
                            }
                            held[c] += 1;
                            j += 1;
                        }
                    }
                    let answers: Vec<Option<Value>> = if j - i > 1 {
                        let who = crate::policy::current_principal();
                        let scope = current_scope();
                        std::thread::scope(|s| {
                            let hs: Vec<_> = items[i..j]
                                .iter()
                                .map(|r| {
                                    let (who, scope) = (who.clone(), scope.clone());
                                    s.spawn(move || {
                                        let _auth = crate::policy::bind_principal(who);
                                        let _scope = bind_scope(scope);
                                        self.one(r, cancel)
                                    })
                                })
                                .collect();
                            hs.into_iter()
                                .map(|h| {
                                    h.join().unwrap_or_else(|_| {
                                        Some(json!({"jsonrpc": "2.0", "id": null, "error": RpcError::internal("handler panicked").to_value()}))
                                    })
                                })
                                .collect()
                        })
                    } else {
                        vec![self.one(&items[i], cancel)]
                    };
                    for (k, a) in answers.into_iter().enumerate() {
                        let Some(a) = a else {
                            continue;
                        };
                        bytes = bytes.saturating_add(encoded_len(&a));
                        if bytes > self.limits.response_bytes {
                            let e = RpcError::new(-32003, "response too large");
                            out.extend(items[i + k..].iter().filter_map(reply_id).map(
                                |id| json!({"jsonrpc": "2.0", "id": id, "error": e.to_value()}),
                            ));
                            break 'members;
                        }
                        out.push(a);
                    }
                    i = j;
                }
                (!out.is_empty()).then_some(Value::Array(out))
            }
            other => self.one(other, cancel),
        }
    }

    /// `handle_value_with` on bytes, without quotas (tests, tools).
    /// A streaming result is written out as JSON bytes and is not parsed back into a Value.
    pub fn handle_bytes(&self, body: &[u8]) -> Option<Vec<u8>> {
        let no_cancel = AtomicBool::new(false);
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => self.handle_raw(&v, &no_cancel, [usize::MAX; 4]),
            Err(_) => serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": null, "error": RpcError::new(-32700, "parse error").to_value()})).ok(),
        }
    }

    /// Encode a parsed message, keeping a streaming `result` as raw JSON.
    fn handle_raw(&self, v: &Value, cancel: &AtomicBool, allow: [usize; 4]) -> Option<Vec<u8>> {
        // The one place every HTTP, WS and IPC reply is encoded: restore `json::bigint` numbers.
        match v {
            Value::Array(_) => self
                .handle_value_with(v, cancel, allow)
                .and_then(|out| serde_json::to_vec(&out).ok()),
            other => self.one_bytes(other, cancel),
        }
        .map(crate::json::unmark)
    }

    /// Charges one subscription request to the connection's and the transport's token buckets
    /// (ADR-007 section 4, like any C1 call); `Err(seconds)` to wait.
    pub fn take_subscription(&self, conn: &Conn) -> Result<(), u64> {
        self.charge(conn, Cost::C1.units())
    }

    fn rejected(&self, e: RpcError, retry_after: Option<u64>) -> Reply {
        let v = json!({"jsonrpc": "2.0", "id": null, "error": e.to_value()});
        Reply {
            body: serde_json::to_vec(&v).ok(),
            retry_after,
            after: Default::default(),
        }
    }

    /// A failure of a parsed message as a whole (quota, timeout, panic, oversized response),
    /// answered per request: every request that expects a reply gets the error under its own id,
    /// and a notification gets nothing. `None` when the message holds only notifications.
    fn failed(msg: &Value, e: &RpcError) -> Option<Value> {
        let one = |id: Value| json!({"jsonrpc": "2.0", "id": id, "error": e.to_value()});
        match msg {
            Value::Array(items) => {
                let out: Vec<Value> = items.iter().filter_map(reply_id).map(one).collect();
                (!out.is_empty()).then_some(Value::Array(out))
            }
            r => reply_id(r).map(one),
        }
    }

    fn rejected_msg(&self, msg: &Value, e: RpcError, retry_after: Option<u64>) -> Reply {
        Reply {
            body: Self::failed(msg, &e).and_then(|v| serde_json::to_vec(&v).ok()),
            retry_after,
            after: Default::default(),
        }
    }

    /// One request body through the quotas: the bucket of the connection and of the transport, the
    /// class concurrency, the class deadline and cancellation on drop. The caller holds the
    /// transport's in-flight permit.
    pub async fn serve(self: &Arc<Self>, conn: &Conn, body: Vec<u8>) -> Reply {
        if body.len() > self.limits.body_bytes {
            return self.rejected(RpcError::invalid_request("content length too large"), None);
        }
        let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
            return self.rejected(RpcError::new(-32700, "parse error"), None);
        };
        let mut cost = Cost::C0;
        let mut units = 0u64;
        // Every class the message runs, so a mixed batch counts against each class bound and not
        // only its most expensive one (ADR-007 section 4).
        let mut classes = [false; 4];
        let mut per_class = [0usize; 4];
        let methods: Vec<&str> = match &msg {
            Value::Array(a) => a
                .iter()
                .map(|r| r.get("method").and_then(Value::as_str).unwrap_or(""))
                .collect(),
            r => vec![r.get("method").and_then(Value::as_str).unwrap_or("")],
        };
        if methods.len() > self.limits.batch_items {
            return self.rejected(RpcError::invalid_request("batch too large"), None);
        }
        let mut deadline = Duration::ZERO;
        for m in &methods {
            let c = self.cost_of(m);
            cost = cost.max(c);
            units += c.units();
            deadline = deadline.max(self.deadline_of(m, c));
            classes[c.index()] = true;
            per_class[c.index()] += 1;
        }
        // The batch counts as the sum of its parts (ADR-007 section 4).
        let ticket = match self.charge_ticket(conn, units) {
            Ok(t) => t,
            Err(secs) => {
                return self.rejected_msg(&msg, RpcError::limit(json!(secs)), Some(secs));
            }
        };
        // One permit per class in use (C0 is unbounded), taken in ascending class order so two
        // batches cannot deadlock; all or none.
        let mut permits = Vec::new();
        let mut allow = [usize::MAX; 4];
        let par = self.limits.batch_parallel.max(1);
        for (c, sem) in self.class_sem.iter().enumerate().skip(1) {
            if !classes[c] {
                continue;
            }
            match sem.clone().try_acquire_owned() {
                Ok(p) => permits.push(p),
                Err(_) => {
                    self.uncharge(conn, &ticket, units);
                    return self.rejected_msg(&msg, RpcError::limit(json!(1)), Some(1));
                }
            }
            // up to one more permit per extra member a parallel run could start, if free
            allow[c] = 1;
            while allow[c] < per_class[c].min(par) {
                match sem.clone().try_acquire_owned() {
                    Ok(p) => {
                        permits.push(p);
                        allow[c] += 1;
                    }
                    Err(_) => break,
                }
            }
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let _guard = CancelOnDrop(cancel.clone());
        let me = self.clone();
        let flag = cancel.clone();
        // The permits move into the blocking worker: a deadline or a dropped request stops the
        // wait, not the thread, so the capacity is released only when the worker returns.
        let pool = if methods.iter().any(|m| m.starts_with("engine_")) {
            self.engine_pool.as_ref()
        } else if all_live(&methods) {
            self.live_pool.as_ref()
        } else {
            None
        };
        let inline = !methods.is_empty()
            && methods
                .iter()
                .all(|m| is_inline_method(m) && self.cost_of(m) == Cost::C0);
        let msg = Arc::new(msg);
        let who = lock(&conn.principal).clone();
        let scope = Arc::new(Scope {
            client: conn.client,
            after: Mutex::default(),
        });
        // Ok(Ok(answer)), Ok(Err(())) when the handler panicked, Err(()) past the deadline
        let done: Result<Result<Option<Vec<u8>>, ()>, ()> = if inline {
            let _auth = crate::policy::bind_principal(who);
            let _scope = bind_scope(Some(scope.clone()));
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.handle_raw(&msg, &flag, allow)
            }));
            drop(permits);
            Ok(out.map_err(|_| ()))
        } else {
            let job_msg = msg.clone();
            let job_scope = scope.clone();
            let Ok(job) = spawn_rpc_job(pool, move || {
                let _auth = crate::policy::bind_principal(who);
                let _scope = bind_scope(Some(job_scope));
                let out = me.handle_raw(&job_msg, &flag, allow);
                drop(permits);
                out
            }) else {
                self.uncharge(conn, &ticket, units);
                return self.rejected_msg(&msg, RpcError::limit(json!("node busy")), None);
            };
            match tokio::time::timeout(deadline, job).await {
                Ok(Ok(Ok(b))) => Ok(Ok(b)),
                Ok(Ok(Err(()))) | Ok(Err(_)) => Ok(Err(())),
                Err(_) => Err(()),
            }
        };
        let body = match done {
            Ok(Ok(Some(b))) => {
                if b.len() > self.limits.response_bytes {
                    Self::failed(&msg, &RpcError::new(-32003, "response too large"))
                        .and_then(|e| serde_json::to_vec(&e).ok())
                } else {
                    Some(b)
                }
            }
            Ok(Ok(None)) => None,
            Ok(Err(())) => Self::failed(&msg, &RpcError::internal("handler panicked"))
                .and_then(|v| serde_json::to_vec(&v).ok()),
            Err(()) => {
                cancel.store(true, Ordering::Relaxed);
                Self::failed(&msg, &RpcError::server("request timed out"))
                    .and_then(|v| serde_json::to_vec(&v).ok())
            }
        };
        let after = std::mem::take(&mut *lock(&scope.after));
        Reply {
            body,
            retry_after: None,
            after,
        }
    }
}

/// Whether batch member `req` only reads: it neither changes the node nor a cursor held for the
/// connection, so it may run beside other readers. An unknown method is not read-only.
fn is_read_only(req: &Value) -> bool {
    let Some(m) = req.get("method").and_then(Value::as_str) else {
        return false;
    };
    // the filters keep a cursor per id: `getFilterChanges` moves it
    const STATEFUL: &[&str] = &["eth_getFilterChanges", "eth_getFilterLogs"];
    const READS: &[&str] = &[
        "eth_get",
        "eth_call",
        "eth_estimateGas",
        "eth_createAccessList",
        "eth_fillTransaction",
        "eth_chainId",
        "eth_blockNumber",
        "eth_gasPrice",
        "eth_maxPriorityFeePerGas",
        "eth_feeHistory",
        "eth_syncing",
        "eth_mining",
        "eth_coinbase",
        "eth_protocolVersion",
        "eth_hashrate",
        "eth_accounts",
        "eth_config",
        "eth_capabilities",
        "net_",
        "web3_",
        "txpool_",
        "XDPoS_",
        "xdc_get",
        "xdc_call",
        "xdc_estimateGas",
        "xdc_blockNumber",
        "xdc_chainId",
        "trace_",
        "ots_",
        "debug_trace",
        "debug_getRaw",
        "rpc_modules",
        "rpc.discover",
    ];
    !STATEFUL.contains(&m) && READS.iter().any(|p| m.starts_with(p))
}

/// Bytes `v` takes as JSON, counted without building the text.
/// JSON-RPC success envelope around an already-encoded `result`.
fn wrap_ok(id: &Option<Value>, result: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(48 + result.len());
    out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    serde_json::to_writer(&mut out, id.as_ref().unwrap_or(&Value::Null)).ok()?;
    out.extend_from_slice(br#","result":"#);
    out.extend_from_slice(result);
    out.push(b'}');
    Some(out)
}

fn encoded_len(v: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(b.len());
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    let _ = serde_json::to_writer(&mut c, v);
    c.0
}

#[cfg(test)]
mod id_tests {
    use super::*;

    #[test]
    fn whole_message_failures_keep_ids_and_skip_notifications() {
        let e = RpcError::server("request timed out");
        let one = Rpc::failed(&json!({"jsonrpc": "2.0", "id": "x", "method": "m"}), &e).unwrap();
        assert_eq!(one["id"], "x");
        assert_eq!(one["error"]["message"], "request timed out");
        let n = Rpc::failed(&json!({"jsonrpc": "2.0", "method": "m"}), &e);
        assert!(n.is_none());
        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "m"},
            {"jsonrpc": "2.0", "method": "m"},
            {"jsonrpc": "2.0", "id": "b", "method": "m"},
            {"jsonrpc": "2.0", "id": {"o": 1}, "method": "m"}
        ]);
        let out = Rpc::failed(&batch, &e).unwrap();
        let ids: Vec<&Value> = out.as_array().unwrap().iter().map(|v| &v["id"]).collect();
        assert_eq!(ids, [&json!(1), &json!("b"), &Value::Null]);
        let only_notes = json!([{"jsonrpc": "2.0", "method": "m"}]);
        assert!(Rpc::failed(&only_notes, &e).is_none());
    }
}

#[cfg(test)]
mod bucket_flag_tests {
    use super::Bucket;

    #[test]
    fn rate_of_1000_admits_100_c1_calls_in_one_second() {
        // C1 costs 5 units; 100 calls in 1 s is 500 units. A rate of 1000 with the default
        // burst of 400 covers them when they arrive across the second.
        let mut b = Bucket::new(400, 1000, 0);
        for i in 0..100 {
            let now = i * 10; // 0, 10, ..., 990 ms
            b.take(now, 5)
                .unwrap_or_else(|s| panic!("call {i} refused, retry in {s}s"));
        }
    }
}

#[cfg(test)]
mod live_rpc_pool_tests {
    use super::*;

    #[test]
    fn engine_and_sync_status_methods_are_live() {
        for m in [
            "engine_exchangeCapabilities",
            "engine_getClientVersionV1",
            "engine_newPayloadV3",
            "engine_forkchoiceUpdatedV3",
            "eth_syncing",
            "eth_blockNumber",
            "net_peerCount",
            "web3_clientVersion",
            "eth_chainId",
        ] {
            assert!(is_live_method(m), "{m}");
        }
        assert!(!is_live_method("eth_call"));
        assert!(!is_live_method("eth_getLogs"));
        assert!(!is_live_method("debug_traceTransaction"));
        assert!(all_live(&["eth_syncing", "engine_getClientVersionV1"]));
        assert!(!all_live(&["eth_syncing", "eth_call"]));
        assert!(!all_live(&[]));
    }

    proptest::proptest! {
        /// Every `engine_*` method is live and a long `eth_*`, `debug_*` or `trace_*`
        /// job never is, so only the first never waits behind the other on the shared pool.
        #[test]
        fn prop_engine_methods_are_live_and_heavy_namespaces_are_not(
            name in "[A-Za-z0-9_]{0,24}",
            heavy in proptest::sample::select(vec!["eth_call_", "eth_getLogs_", "debug_", "trace_"]),
        ) {
            let engine = ["engine_", name.as_str()].concat();
            let other = [heavy, name.as_str()].concat();
            proptest::prop_assert!(is_live_method(&engine));
            proptest::prop_assert!(all_live(&[&engine]));
            proptest::prop_assert!(!is_live_method(&other));
        }
    }

    #[test]
    fn pool_worker_survives_a_panicking_job() {
        let pool = start_named_pool("t-panic", 1, 2).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        pool.tx.send(Box::new(|| panic!("handler panic"))).unwrap();
        pool.tx
            .send(Box::new(move || tx.send(1u8).unwrap()))
            .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn full_public_lane_is_refused_and_engine_lane_still_serves() {
        let public = start_named_pool("t-public", 1, 1).unwrap();
        let engine = start_named_pool("t-engine", 1, 1).unwrap();
        let (go, hold) = std::sync::mpsc::channel::<()>();
        let (up, started) = std::sync::mpsc::channel::<()>();
        let running = spawn_rpc_job(Some(&public), move || {
            up.send(()).unwrap();
            let _ = hold.recv();
        })
        .unwrap();
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        let queued = spawn_rpc_job(Some(&public), || ()).unwrap();
        assert!(
            spawn_rpc_job(Some(&public), || ()).is_err(),
            "full queue must refuse"
        );
        let got = spawn_rpc_job(Some(&engine), || 1u8).unwrap();
        let got = tokio::time::timeout(Duration::from_millis(500), got)
            .await
            .expect("engine lane blocked by a saturated public lane")
            .unwrap()
            .unwrap();
        assert_eq!(got, 1);
        go.send(()).unwrap();
        running.await.unwrap().unwrap();
        queued.await.unwrap().unwrap();
    }
}

#[cfg(test)]
mod client_map_tests {
    use super::*;

    fn ip(i: usize) -> ClientKey {
        ClientKey::Ip(IpAddr::from(u32::try_from(i).unwrap().to_be_bytes()))
    }

    /// Many distinct addresses cannot grow the map past `MAX_CLIENTS`; the oldest go first, a
    /// busy client survives with its tokens, and the eviction passes stay rare (each frees
    /// `MAX_CLIENTS / 8` slots), so the work per new key is amortised O(1).
    #[test]
    fn client_map_stays_bounded_and_keeps_busy_clients() {
        // 1 unit/s: nothing refills within the test's few seconds of fake time
        let l = Limits {
            bucket_per_sec: 1,
            ..Limits::default()
        };
        let mut c = Clients::default();
        for i in 0..MAX_CLIENTS {
            assert_eq!(c.take(&l, &ip(i), u64::try_from(i).unwrap(), 5), Ok(()));
        }
        let t0 = u64::try_from(MAX_CLIENTS).unwrap() + 10;
        let busy = ip(MAX_CLIENTS + 1_000_000);
        assert_eq!(c.take(&l, &busy, t0, 300), Ok(()));
        let new_keys = MAX_CLIENTS;
        for j in 0..new_keys {
            let now = t0 + u64::try_from(j).unwrap();
            assert_eq!(c.take(&l, &ip(MAX_CLIENTS + j), now, 5), Ok(()));
            // touched now and then, so it is never the newest entry when a pass runs
            if j % 1000 == 0 {
                assert_eq!(c.take(&l, &busy, now, 0), Ok(()));
            }
            assert!(c.0.len() <= MAX_CLIENTS);
        }
        let b = c.0.get(&busy).expect("the busy client was evicted");
        assert_eq!(
            b.level,
            i128::from(100_000 + (b.last_ms - t0)),
            "its tokens were reset"
        );
        assert!(!c.0.contains_key(&ip(0)), "the oldest entry survived");
        // one pass per MAX_CLIENTS / 8 new keys, plus the first
        assert!(
            c.1 <= u64::try_from(new_keys / (MAX_CLIENTS / 8)).unwrap() + 2,
            "{}",
            c.1
        );
    }

    /// The longest idle bucket is in debt: eviction takes the others first.
    #[test]
    fn eviction_keeps_an_indebted_bucket() {
        let l = Limits {
            bucket_per_sec: 1,
            ..Limits::default()
        };
        let ip =
            |i: usize| ClientKey::Ip(std::net::Ipv4Addr::from(u32::try_from(i).unwrap()).into());
        let mut c = Clients::default();
        assert_eq!(c.take(&l, &ip(0), 0, 5_000), Ok(()));
        for i in 1..MAX_CLIENTS {
            assert_eq!(c.take(&l, &ip(i), u64::try_from(i).unwrap(), 400), Ok(()));
        }
        // nothing has refilled yet (1 unit/s), so the ordered pass decides
        assert_eq!(c.take(&l, &ip(MAX_CLIENTS), 70_000, 5), Ok(()));
        assert!(c.0.contains_key(&ip(0)), "the debt was wiped");
        assert!(
            !c.0.contains_key(&ip(1)),
            "an unindebted entry went instead"
        );
    }

    /// Refilled buckets go before busy ones.
    #[test]
    fn refilled_entries_are_evicted_first() {
        let l = Limits::default();
        let mut c = Clients::default();
        for i in 0..MAX_CLIENTS {
            assert_eq!(c.take(&l, &ip(i), 0, 5), Ok(()));
        }
        // client 0 is drained again at 10 s; every other bucket has refilled by then
        assert_eq!(c.take(&l, &ip(0), 10_000, 400), Ok(()));
        assert_eq!(c.take(&l, &ip(MAX_CLIENTS), 10_000, 5), Ok(()));
        assert!(c.0.contains_key(&ip(0)));
        assert_eq!(c.0.len(), 2);
    }

    /// What a client was charged comes back when the global bucket refuses.
    #[test]
    fn refund_restores_the_client_bucket() {
        let l = Limits::default();
        let mut c = Clients::default();
        let k = ip(1);
        assert_eq!(c.take(&l, &k, 0, 400), Ok(()));
        assert!(c.take(&l, &k, 0, 5).is_err());
        c.refund(&k, 400);
        assert_eq!(c.take(&l, &k, 0, 400), Ok(()));
    }

    #[test]
    fn ipv4_mapped_and_v6_prefix_share_a_key() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(client_ip(mapped), v4);
        let a: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        let b: IpAddr = "2001:db8:0:1:ffff::2".parse().unwrap();
        assert_eq!(client_ip(a), client_ip(b));
    }
}

/// Dev-only Engine API interceptors (`--debug.engine.skip-fcu`, `--debug.engine.skip-new-payload`):
/// the next `fcu` forkchoiceUpdated and `new_payload` newPayload calls get SYNCING and are not run.
/// Also the reorg injector (`--debug.engine.reorg-every`, `--debug.engine.reorg-depth`): every
/// n-th forkchoiceUpdated is preceded by one that rewinds the head `depth` blocks, so the node
/// unwinds and then adopts the real head again.
/// ponytail: a rewind-and-readopt, not reth's sibling-payload build; add that when a devnet needs it.
#[derive(Debug, Default)]
pub struct EngineSkip {
    fcu: std::sync::atomic::AtomicU64,
    new_payload: std::sync::atomic::AtomicU64,
    reorg_every: u64,
    reorg_depth: u64,
    fcu_seen: std::sync::atomic::AtomicU64,
}

impl EngineSkip {
    pub fn new(fcu: u64, new_payload: u64) -> Self {
        use std::sync::atomic::AtomicU64;
        Self {
            fcu: AtomicU64::new(fcu),
            new_payload: AtomicU64::new(new_payload),
            ..Self::default()
        }
    }

    /// Adds the reorg injector: every `every`-th forkchoiceUpdated rewinds `depth` blocks first.
    #[must_use]
    pub fn with_reorg(mut self, every: u64, depth: u64) -> Self {
        self.reorg_every = every;
        self.reorg_depth = depth;
        self
    }

    /// The rewind depth when `method` is a forkchoiceUpdated that is due a reorg; counts the call.
    pub fn reorg_due(&self, method: &str) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.reorg_every == 0
            || self.reorg_depth == 0
            || !method.starts_with("engine_forkchoiceUpdated")
        {
            return None;
        }
        let n = self.fcu_seen.fetch_add(1, Relaxed) + 1;
        n.is_multiple_of(self.reorg_every)
            .then_some(self.reorg_depth)
    }

    /// True when `method` is one to skip and its budget is not spent; spends one.
    pub fn take(&self, method: &str) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let n = if method.starts_with("engine_forkchoiceUpdated") {
            &self.fcu
        } else if method.starts_with("engine_newPayload") {
            &self.new_payload
        } else {
            return false;
        };
        n.try_update(Relaxed, Relaxed, |v| v.checked_sub(1)).is_ok()
    }
}

/// The ancestor `depth` blocks below `head`, stopping above the finalized block; None when the
/// head is unknown or no block lies between it and `finalized_number`.
fn reorg_base(
    // hash -> (number, parent hash)
    link: impl Fn(alloy_primitives::B256) -> Option<(u64, alloy_primitives::B256)>,
    head: alloy_primitives::B256,
    finalized_number: u64,
    depth: u64,
) -> Option<alloy_primitives::B256> {
    let mut hash = head;
    let mut cur = link(head)?;
    for _ in 0..depth {
        if cur.0 <= finalized_number.saturating_add(1) {
            break;
        }
        hash = cur.1;
        cur = link(hash)?;
    }
    (hash != head).then_some(hash)
}

#[cfg(test)]
mod engine_skip_tests {
    use super::EngineSkip;

    /// The rewind goes `depth` blocks down but stays above the finalized block.
    #[test]
    fn reorg_base_stops_above_finalized() {
        use alloy_primitives::B256;
        let h = |n: u8| B256::repeat_byte(n);
        // blocks 1..=5, block n has hash h(n) and parent h(n-1)
        let link = |x: B256| {
            let n = x.0[0];
            (1..=5).contains(&n).then(|| (u64::from(n), h(n - 1)))
        };
        assert_eq!(super::reorg_base(link, h(5), 0, 2), Some(h(3)));
        assert_eq!(super::reorg_base(link, h(5), 3, 4), Some(h(4)));
        assert_eq!(super::reorg_base(link, h(5), 4, 4), None);
        assert_eq!(super::reorg_base(link, h(9), 0, 2), None);
    }

    /// Every n-th forkchoiceUpdated is due a reorg of the set depth; nothing else is.
    #[test]
    fn reorg_is_due_every_nth_fcu_only() {
        let s = EngineSkip::default().with_reorg(2, 3);
        assert_eq!(s.reorg_due("engine_newPayloadV3"), None);
        assert_eq!(s.reorg_due("engine_forkchoiceUpdatedV3"), None);
        assert_eq!(s.reorg_due("engine_forkchoiceUpdatedV3"), Some(3));
        assert_eq!(s.reorg_due("engine_forkchoiceUpdatedV3"), None);
        assert_eq!(s.reorg_due("engine_forkchoiceUpdatedV3"), Some(3));
        assert_eq!(
            EngineSkip::default().reorg_due("engine_forkchoiceUpdatedV3"),
            None
        );
    }

    /// The first n calls of the named method are skipped, then it passes; other methods never are.
    #[test]
    fn skips_n_calls_per_method_then_passes() {
        let s = EngineSkip::new(2, 1);
        assert!(!s.take("engine_getPayloadV3"));
        assert!(s.take("engine_forkchoiceUpdatedV3"));
        assert!(s.take("engine_forkchoiceUpdatedV2"));
        assert!(!s.take("engine_forkchoiceUpdatedV3"));
        assert!(s.take("engine_newPayloadV4"));
        assert!(!s.take("engine_newPayloadV4"));
        assert!(!EngineSkip::default().take("engine_newPayloadV4"));
    }
}
