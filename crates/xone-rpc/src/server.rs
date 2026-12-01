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
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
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
                    job();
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
    /// `--rpc.historical`: below-floor reads go to an archive endpoint.
    pub historical: crate::historical::Historical,
    /// `--builder.disallow`: addresses `flashbots_validateBuilderSubmissionV3` to `V5` refuse.
    pub builder_disallow: std::collections::HashSet<alloy_primitives::Address>,
    /// `--rpc.txforward`: accepted raw transactions also go to a trusted upstream.
    pub txforward: crate::txforward::TxForward,
    /// `--rpc.txforward.local`: false with a forwarder is forward-only.
    pub txforward_local: bool,
    /// Concurrency per class C0..C3 (C0 is bounded by the transport's own in-flight limit).
    pub class_concurrency: [usize; 4],
    pub deadline: [Duration; 4],
    pub bucket_burst: u64,
    pub bucket_per_sec: u64,
    /// `--rpc.rangelimit`; 0 is no limit.
    pub logs_blocks: u64,
    /// `--rpc.logs.maxresults`; 0 is no limit.
    pub logs_results: usize,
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
    /// HTTP: time to receive a request head. hyper starts this timer when it waits for the next
    /// request, so it also bounds an idle keep-alive connection (geth `ReadHeaderTimeout`).
    pub http_header_timeout: Duration,
    /// HTTP: time to receive the whole request body once the head is in (geth `ReadTimeout`).
    pub http_body_timeout: Duration,
    /// HTTP: longest time a response write may make no progress (geth `WriteTimeout`).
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
            historical: crate::historical::Historical(None),
            builder_disallow: Default::default(),
            txforward: crate::txforward::TxForward(None),
            txforward_local: true,
            class_concurrency: [usize::MAX >> 4, 32, 8, 2],
            deadline: [
                Duration::from_secs(2),
                Duration::from_secs(10),
                Duration::from_secs(10),
                Duration::from_secs(30),
            ],
            bucket_burst: 400,
            bucket_per_sec: 200,
            logs_blocks: 10_000,
            logs_results: 10_000,
            call_gas_cap: 50_000_000,
            tx_fee_cap: 1.0,
            allow_unprotected_txs: false,
            xdc_prefix: false,
            evm_timeout: Duration::from_secs(5),
            slow: None,
            http_header_timeout: Duration::from_secs(30),
            http_body_timeout: Duration::from_secs(30),
            http_write_timeout: Duration::from_secs(30),
            gpo: GasOracle::DEFAULT,
        }
    }
}

/// A token bucket in cost units. The same arithmetic as `xone_node::TokenBucket`, which this crate
/// cannot use (xone-node ranks above xone-rpc in `ci/layering.py`); ponytail: replace with the
/// shared primitive when it moves to a lower crate.
#[derive(Debug)]
pub struct Bucket {
    cap: u64,
    rate: u64,
    level: u64,
    last_ms: u64,
}

impl Bucket {
    pub fn new(burst: u64, per_sec: u64, now_ms: u64) -> Self {
        let cap = burst.saturating_mul(1000);
        Self {
            cap,
            rate: per_sec,
            level: cap,
            last_ms: now_ms,
        }
    }
    /// `Ok` and the cost is taken, or `Err(seconds)` until the bucket holds `cost`. A cost above
    /// the burst needs a full bucket and empties it, so a batch that costs more than
    /// `bucket_burst` is admitted after the Retry-After instead of never.
    pub fn take(&mut self, now_ms: u64, cost: u64) -> Result<(), u64> {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        self.level = self
            .level
            .saturating_add(dt.saturating_mul(self.rate))
            .min(self.cap);
        let need = cost.saturating_mul(1000).min(self.cap);
        if need <= self.level {
            self.level -= need;
            return Ok(());
        }
        let missing = need - self.level;
        Err(missing.div_ceil(self.rate.max(1) * 1000).max(1))
    }
}

#[cfg(test)]
mod bucket_burst_tests {
    use super::Bucket;

    /// a cost above the burst waits for a full bucket, then is admitted and empties it.
    #[test]
    fn a_cost_above_the_burst_is_admitted_from_a_full_bucket() {
        let mut b = Bucket::new(400, 200, 0);
        assert_eq!(b.take(0, 405), Ok(()));
        let wait = b.take(0, 405).err();
        assert_eq!(wait, Some(2));
        assert_eq!(b.take(2_000, 405), Ok(()));
        assert!(b.take(2_000, 1).is_err());
    }
}

/// Per-connection state: its bucket and in-flight permits.
pub struct Conn {
    pub bucket: Mutex<Bucket>,
    pub in_flight: Arc<Semaphore>,
    pub id: u64,
    /// Authenticated principal of this connection or request.
    pub principal: Mutex<Option<crate::policy::Principal>>,
}

/// A reply to one request body. `retry_after` is set when the whole call was rejected (HTTP 429).
pub struct Reply {
    pub body: Option<Vec<u8>>,
    pub retry_after: Option<u64>,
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
    pub(crate) receipt_cache: Mutex<crate::receipt_cache::ReceiptCache>,
    pub(crate) fee_cache: Mutex<crate::fee_cache::FeeCache>,
    class_sem: [Arc<Semaphore>; 4],
    /// `engine_*` lane, apart from the public probes.
    engine_pool: Option<LiveRpcPool>,
    /// Public live probes (`eth_syncing`, `eth_blockNumber`, ...).
    live_pool: Option<LiveRpcPool>,
    pub(crate) global_bucket: Mutex<Bucket>,
    /// Set by the node's watchdog: C2 and C3 answer `-32005 "node busy"` (ADR-007 section 3, rule 6).
    pub shed: AtomicBool,
    /// `--rpc.record`: every dispatched request, minus the denied methods.
    pub recorder: Option<Arc<crate::record::Recorder>>,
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
struct CancelOnDrop(Arc<AtomicBool>);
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
            global_bucket: Mutex::new(Bucket::new(limits.bucket_burst, limits.bucket_per_sec, 0)),
            limits,
            policy: Default::default(),
            hub,
            filters: Default::default(),
            tip_cache: Default::default(),
            receipt_cache: Default::default(),
            fee_cache: Default::default(),
            shed: AtomicBool::new(false),
            recorder: None,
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
        let mut n = lock(&self.next_conn);
        *n += 1;
        Conn {
            bucket: Mutex::new(Bucket::new(
                self.limits.bucket_burst,
                self.limits.bucket_per_sec,
                self.now_ms(),
            )),
            in_flight: Arc::new(Semaphore::new(in_flight)),
            id: *n,
            principal: Mutex::new(None),
        }
    }

    /// The time budget of one method: the class deadline, or `evm_timeout` for `eth_call` when
    /// set (geth applies `RPCEVMTimeout` to `eth_call` only). A batch gets the largest.
    fn deadline_of(&self, method: &str, cost: Cost) -> Duration {
        if method == "eth_call" && !self.limits.evm_timeout.is_zero() {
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
        if let Some(r) = &self.recorder {
            r.record(self.transport, method, obj.get("params"));
        }
        let notification = id.is_none();
        let (res, raw) = self.call_inner(method, obj.get("params"), cancel);
        if notification {
            return None;
        }
        match (res, raw) {
            (Ok(_), Some(result)) => wrap_ok(&id, &result),
            (Ok(v), None) => {
                serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": v})).ok()
            }
            (Err(e), _) => fail(id, e),
        }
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

    /// Dispatches a parsed message (a request or a batch) synchronously. No quotas.
    pub fn handle_value(&self, v: &Value, cancel: &AtomicBool) -> Option<Value> {
        self.handle_value_with(v, cancel, [usize::MAX; 4])
    }

    /// [`Self::handle_value`] with `allow[c]`, the members of class `c` that may run at once in a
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
                        std::thread::scope(|s| {
                            let hs: Vec<_> = items[i..j]
                                .iter()
                                .map(|r| {
                                    let who = who.clone();
                                    s.spawn(move || {
                                        let _auth = crate::policy::bind_principal(who);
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

    /// `handle_value` on bytes, without quotas (tests, tools).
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
        let now = self.now_ms();
        let units = Cost::C1.units();
        lock(&conn.bucket)
            .take(now, units)
            .and_then(|()| lock(&self.global_bucket).take(now, units))
    }

    fn rejected(&self, e: RpcError, retry_after: Option<u64>) -> Reply {
        let v = json!({"jsonrpc": "2.0", "id": null, "error": e.to_value()});
        Reply {
            body: serde_json::to_vec(&v).ok(),
            retry_after,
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
        let now = self.now_ms();
        let taken = lock(&conn.bucket)
            .take(now, units)
            .and_then(|()| lock(&self.global_bucket).take(now, units));
        if let Err(secs) = taken {
            return self.rejected_msg(&msg, RpcError::limit(json!(secs)), Some(secs));
        }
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
                Err(_) => return self.rejected_msg(&msg, RpcError::limit(json!(1)), Some(1)),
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
        // Ok(Ok(answer)), Ok(Err(())) when the handler panicked, Err(()) past the deadline
        let done: Result<Result<Option<Vec<u8>>, ()>, ()> = if inline {
            let _auth = crate::policy::bind_principal(who);
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.handle_raw(&msg, &flag, allow)
            }));
            drop(permits);
            Ok(out.map_err(|_| ()))
        } else {
            let job_msg = msg.clone();
            let Ok(job) = spawn_rpc_job(pool, move || {
                let _auth = crate::policy::bind_principal(who);
                let out = me.handle_raw(&job_msg, &flag, allow);
                drop(permits);
                out
            }) else {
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
        Reply {
            body,
            retry_after: None,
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
