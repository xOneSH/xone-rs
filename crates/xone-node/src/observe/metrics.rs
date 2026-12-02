//! Prometheus text exposition (format 0.0.4) and the health endpoints.
//!
//! The node fills a [`Snapshot`] from its own counters; this module only formats and serves
//! it, on its own thread with short socket timeouts, so a slow scraper cannot stall the node.
//! `/metrics`, `/livez` (always 200 while the process runs) and `/readyz` (200 only when
//! [`Snapshot::ready`]).

use std::{
    fmt::Write as _,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::lifecycle::{Service, ServiceError};

#[derive(Clone, Debug, Default)]
pub struct QueueStat {
    /// ADR-007 queue id, "Q1" to "Q18".
    pub id: &'static str,
    pub depth: u64,
    pub overflow_total: u64,
}

/// Producer counters shared with [`crate::services::stats::NodeStats`].
#[derive(Debug, Default)]
pub struct Tallies {
    pub timeouts_total: AtomicU64,
    pub missed_eligible_turns_total: AtomicU64,
    /// QC forensics proofs the BFT machine made: two diverging certificates.
    pub forensics_proofs_total: AtomicU64,
    /// totals over the blocks this node sealed and sent.
    built: std::sync::Mutex<Built>,
}

/// what sealed blocks held, summed (`xone_built_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Built {
    pub blocks: u64,
    pub txs: u64,
    pub special: u64,
    pub gas: u64,
    pub fees_gwei: u64,
    pub skipped_gas: u64,
    pub skipped_sign: u64,
    pub skipped_nonce: u64,
    pub skipped_invalid: u64,
    pub refused: u64,
    pub select_ms: u64,
    pub seal_ms: u64,
    pub import_ms: u64,
}

impl Built {
    fn add(&mut self, b: &Built) {
        let f = |x: &mut u64, y: u64| *x = x.saturating_add(y);
        f(&mut self.blocks, b.blocks);
        f(&mut self.txs, b.txs);
        f(&mut self.special, b.special);
        f(&mut self.gas, b.gas);
        f(&mut self.fees_gwei, b.fees_gwei);
        f(&mut self.skipped_gas, b.skipped_gas);
        f(&mut self.skipped_sign, b.skipped_sign);
        f(&mut self.skipped_nonce, b.skipped_nonce);
        f(&mut self.skipped_invalid, b.skipped_invalid);
        f(&mut self.refused, b.refused);
        f(&mut self.select_ms, b.select_ms);
        f(&mut self.seal_ms, b.seal_ms);
        f(&mut self.import_ms, b.import_ms);
    }
}

/// The `xone_built_*` series.
fn built(o: &mut String, b: &Built) {
    let ms = |x: u64| format!("{}.{:03}", x / 1000, x % 1000);
    for (name, help, v) in [
        (
            "xone_built_blocks_total",
            "Blocks this node sealed and sent.",
            b.blocks.to_string(),
        ),
        (
            "xone_built_txs_total",
            "Transactions in the blocks this node sealed.",
            b.txs.to_string(),
        ),
        (
            "xone_built_special_txs_total",
            "Special (system) transactions in the blocks this node sealed.",
            b.special.to_string(),
        ),
        (
            "xone_built_gas_used_total",
            "Gas used by the blocks this node sealed.",
            b.gas.to_string(),
        ),
        (
            "xone_built_fees_gwei_total",
            "Fees paid in the blocks this node sealed (gas used times effective price), gwei.",
            b.fees_gwei.to_string(),
        ),
        (
            "xone_built_refused_txs_total",
            "Selected transactions the execution refused while building.",
            b.refused.to_string(),
        ),
        (
            "xone_built_select_seconds_total",
            "Time spent selecting pool transactions for sealed blocks.",
            ms(b.select_ms),
        ),
        (
            "xone_built_seal_seconds_total",
            "Time spent sealing (record write, sync, signature).",
            ms(b.seal_ms),
        ),
        (
            "xone_built_import_seconds_total",
            "Time spent importing the blocks this node sealed.",
            ms(b.import_ms),
        ),
    ] {
        family(o, name, "counter", help);
        let _ = writeln!(o, "{name} {v}");
    }
    family(
        o,
        "xone_built_skipped_txs_total",
        "counter",
        "Pool transactions the selection passed over, by reason.",
    );
    for (r, v) in [
        ("gas", b.skipped_gas),
        ("sign", b.skipped_sign),
        ("nonce", b.skipped_nonce),
        ("invalid", b.skipped_invalid),
    ] {
        let _ = writeln!(o, "xone_built_skipped_txs_total{{reason=\"{r}\"}} {v}");
    }
}

impl Tallies {
    pub fn timeout(&self) {
        self.timeouts_total.fetch_add(1, Relaxed);
    }

    /// one sealed block's counters.
    pub fn built(&self, b: &Built) {
        self.built
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .add(b);
    }

    pub fn built_totals(&self) -> Built {
        *self
            .built
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn forensics_proof(&self) {
        self.forensics_proofs_total.fetch_add(1, Relaxed);
    }

    pub fn missed_turn(&self) {
        self.missed_eligible_turns_total.fetch_add(1, Relaxed);
    }
}

/// the most ASN series of `xone_peers_by_asn`; smaller ones are summed as `other`.
pub const MAX_ASN_SERIES: usize = 64;

/// connected peers per ASN, one entry per peer (`None`: the map does not cover it, label
/// `none`). The [`MAX_ASN_SERIES`] largest ASNs keep their label (ties by lower ASN), the rest
/// are summed as `other`; ASN labels are in number order, then `none`, then `other`.
pub fn peers_by_asn(asns: impl IntoIterator<Item = Option<u32>>) -> Vec<(String, u64)> {
    let mut per: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    let mut none = 0u64;
    for a in asns {
        match a {
            Some(a) => *per.entry(a).or_default() += 1,
            None => none += 1,
        }
    }
    let mut by_size: Vec<(u32, u64)> = per.into_iter().collect();
    by_size.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let other: u64 = by_size.iter().skip(MAX_ASN_SERIES).map(|(_, n)| n).sum();
    by_size.truncate(MAX_ASN_SERIES);
    by_size.sort_unstable();
    let mut out: Vec<(String, u64)> = by_size
        .into_iter()
        .map(|(a, n)| (a.to_string(), n))
        .collect();
    if none > 0 {
        out.push(("none".into(), none));
    }
    if other > 0 {
        out.push(("other".into(), other));
    }
    out
}

/// Pool drops: why a transaction left the pool or never entered it. `rejected` is an
/// admission refusal other than "already known"; the others are the pool lifecycle events.
pub const TXPOOL_DROP_REASONS: [&str; 4] = ["rejected", "replaced", "evicted", "invalid"];

/// Pool drop counters kept by the pool service, indexed like [`TXPOOL_DROP_REASONS`].
#[derive(Debug, Default)]
pub struct DropTallies(pub [AtomicU64; 4]);

impl DropTallies {
    pub fn add(&self, reason: &str, n: u64) {
        if let Some(i) = TXPOOL_DROP_REASONS.iter().position(|r| *r == reason) {
            self.0[i].fetch_add(n, Relaxed);
        }
    }

    pub fn get(&self) -> [u64; 4] {
        std::array::from_fn(|i| self.0[i].load(Relaxed))
    }
}

/// Engine API outcomes: the status labels of `newPayload` and `forkchoiceUpdated`.
pub const ENGINE_STATUSES: [&str; 5] = ["valid", "invalid", "syncing", "accepted", "error"];

/// Engine API counters kept by the node core.
#[derive(Debug, Default)]
pub struct EngineTallies {
    pub new_payload: [AtomicU64; 5],
    pub forkchoice: [AtomicU64; 5],
    /// Unix seconds of the last `forkchoiceUpdated`; 0 before the first one.
    pub last_forkchoice: AtomicU64,
    /// Unix seconds of the last `newPayload` or `forkchoiceUpdated`; 0 before the first one.
    pub last_call: AtomicU64,
    /// Unix seconds the consensus-client watcher started; 0 when it does not run (XDC
    /// chains, `--sync.beacon-light`), so `no_consensus_client` never applies there.
    pub watched_since: AtomicU64,
}

/// Upper bounds, milliseconds, of the block import histogram (`xone_block_import_seconds`). The 5, 10
/// and 20 ms bounds resolve typical blocks, which all fall under 50 ms; the rest are unchanged.
pub const IMPORT_BUCKETS_MS: [u64; 12] =
    [5, 10, 20, 50, 100, 250, 500, 1000, 2000, 4000, 8000, 16000];

/// Upper bounds, milliseconds, of the witness precompute histogram (`xone_witness_record_seconds`).
pub const WITNESS_BUCKETS_MS: [u64; 9] = [50, 100, 250, 500, 1000, 2000, 4000, 8000, 16000];

/// `type` label values of `xone_txs_executed_total`, by transaction type 0 to 4; any other type
/// (the frame transaction, 6) counts as `other`. Fixed, so the series count stays bounded.
pub const TX_TYPES: [&str; 6] = [
    "legacy",
    "access_list",
    "dynamic_fee",
    "blob",
    "set_code",
    "other",
];
/// `status` label values: a receipt records success or failure only, so a revert and an
/// exceptional halt both count as `failed`.
pub const TX_STATUSES: [&str; 2] = ["success", "failed"];

/// Gas and wall time of imported blocks: `rate(xone_gas_imported_total)` is gas/s.
#[derive(Debug, Default)]
pub struct ImportTallies {
    /// Executed transactions by [`TX_TYPES`] then [`TX_STATUSES`].
    pub txs: [[AtomicU64; 2]; 6],
    pub gas_total: AtomicU64,
    pub buckets: [AtomicU64; 12],
    pub count: AtomicU64,
    /// Microseconds, so the sum of many few-millisecond imports keeps its precision.
    pub sum_us: AtomicU64,
    /// Gas used by the last imported block (`xone_block_gas_used`).
    pub last_gas: AtomicU64,
    /// Import time of the last imported block, microseconds (`xone_block_import_last_seconds`).
    pub last_us: AtomicU64,
    /// Blocks first seen through `newPayload` or a p2p announcement, with the unix time in
    /// milliseconds; the oldest go first past [`SEEN_CAP`].
    seen: std::sync::Mutex<std::collections::VecDeque<(alloy_primitives::B256, u64)>>,
    /// Unix milliseconds the current head was first seen, 0 before the first head
    /// (`xone_head_block_received_timestamp_seconds`).
    pub head_received_ms: AtomicU64,
}

/// Blocks [`ImportTallies::seen`] remembers: enough for the blocks above the head that peers
/// announce while an import runs, small enough that a flood of announcements costs nothing.
pub const SEEN_CAP: usize = 512;

/// Unix time now, milliseconds.
pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl ImportTallies {
    /// `hash` arrived (a `newPayload`, a `NewBlock` or `NewBlockHashes` entry) at unix
    /// milliseconds `at_ms`. Only the first arrival of a block counts.
    pub fn seen(&self, hash: alloy_primitives::B256, at_ms: u64) {
        let mut q = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.iter().any(|(h, _)| *h == hash) {
            return;
        }
        if q.len() >= SEEN_CAP {
            q.pop_front();
        }
        q.push_back((hash, at_ms));
    }

    /// `hash` became the head at unix milliseconds `at_ms`: the head's received time is its first
    /// arrival, or `at_ms` for a block no one announced (a downloaded or a locally sealed block).
    pub fn head(&self, hash: alloy_primitives::B256, at_ms: u64) {
        let first = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(h, _)| *h == hash)
            .map_or(at_ms, |(_, t)| *t);
        self.head_received_ms.store(first.min(at_ms), Relaxed);
    }

    pub fn block(&self, gas: u64, took: Duration) {
        // compared in microseconds: 5.9 ms is above the 5 ms bound, not truncated into it
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.last_gas.store(gas, Relaxed);
        self.last_us.store(us, Relaxed);
        self.gas_total.fetch_add(gas, Relaxed);
        self.count.fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
        for (b, n) in IMPORT_BUCKETS_MS.iter().zip(&self.buckets) {
            if us <= b.saturating_mul(1000) {
                n.fetch_add(1, Relaxed);
            }
        }
    }

    /// Count the transactions of one imported block from its encoded receipts. An undecodable
    /// receipt is skipped: the block is already committed.
    pub fn receipts(&self, raw: &[alloy_primitives::Bytes]) {
        for r in raw {
            if let Ok(r) = xone_consensus::verify::Receipt::decode(r) {
                let t = usize::from(r.tx_type).min(5);
                self.txs[t][usize::from(r.post_state_or_status.is_empty())].fetch_add(1, Relaxed);
            }
        }
    }

    pub fn snapshot(&self) -> ImportCounts {
        ImportCounts {
            txs: std::array::from_fn(|t| std::array::from_fn(|s| self.txs[t][s].load(Relaxed))),
            gas_total: self.gas_total.load(Relaxed),
            buckets: std::array::from_fn(|i| self.buckets[i].load(Relaxed)),
            count: self.count.load(Relaxed),
            sum_us: self.sum_us.load(Relaxed),
            last_gas: self.last_gas.load(Relaxed),
            last_us: self.last_us.load(Relaxed),
            head_received_ms: self.head_received_ms.load(Relaxed),
        }
    }
}

/// The events of `--mine.shadow` (`xone_mine_shadow_total{event}`): a fixed label set.
pub const SIGN_SHADOW_EVENTS: [&str; 8] = [
    "turn",
    "on_time",
    "header_valid",
    "header_invalid",
    "vote_signed",
    "compared",
    "tx_shared",
    "tx_canonical",
];

/// The process-wide `--mine.shadow` counters, in [`SIGN_SHADOW_EVENTS`] order. Nothing a shadow turn builds
/// is sent, so there is no "sent" event: the egress paths are closed in the producer, not counted here.
pub static SIGN_SHADOW: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

/// Adds `n` to a `--mine.shadow` event (`event` is one of [`SIGN_SHADOW_EVENTS`]).
pub fn sign_shadow(event: &str, n: u64) {
    if let Some(i) = SIGN_SHADOW_EVENTS.iter().position(|e| *e == event) {
        SIGN_SHADOW[i].fetch_add(n, Relaxed);
    }
}

/// The finding kinds of the shadow replay (`xone_shadow_findings_total{kind}`).
pub const SHADOW_KINDS: [&str; 6] = ["block", "status", "halt", "output", "logs", "state"];

/// Live `--shadow-replay`: blocks replayed under the candidate spec, the findings no
/// expectation rule explains (by kind), the explained ones, blocks not replayed, and whether the
/// control arm stopped the replay.
#[derive(Debug)]
pub struct ShadowTallies {
    pub blocks: AtomicU64,
    pub txs: AtomicU64,
    pub gas_only: AtomicU64,
    pub findings: [AtomicU64; 6],
    pub expected: AtomicU64,
    pub skipped: AtomicU64,
    pub stopped: AtomicU64,
}

/// The process-wide shadow counters (one node per process).
pub static SHADOW_TALLIES: ShadowTallies = ShadowTallies {
    blocks: AtomicU64::new(0),
    txs: AtomicU64::new(0),
    gas_only: AtomicU64::new(0),
    findings: [const { AtomicU64::new(0) }; 6],
    expected: AtomicU64::new(0),
    skipped: AtomicU64::new(0),
    stopped: AtomicU64::new(0),
};

impl ShadowTallies {
    /// One replayed block: its transactions, its gas-only differences, and its findings as
    /// `(kind, explained)`.
    pub fn block(
        &self,
        txs: u64,
        gas_only: u64,
        findings: impl IntoIterator<Item = (&'static str, bool)>,
    ) {
        self.blocks.fetch_add(1, Relaxed);
        self.txs.fetch_add(txs, Relaxed);
        self.gas_only.fetch_add(gas_only, Relaxed);
        for (kind, explained) in findings {
            if explained {
                self.expected.fetch_add(1, Relaxed);
            } else if let Some(i) = SHADOW_KINDS.iter().position(|k| *k == kind) {
                self.findings[i].fetch_add(1, Relaxed);
            }
        }
    }

    pub fn snapshot(&self) -> ShadowCounts {
        ShadowCounts {
            blocks: self.blocks.load(Relaxed),
            txs: self.txs.load(Relaxed),
            gas_only: self.gas_only.load(Relaxed),
            findings: std::array::from_fn(|i| self.findings[i].load(Relaxed)),
            expected: self.expected.load(Relaxed),
            skipped: self.skipped.load(Relaxed),
            stopped: self.stopped.load(Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShadowCounts {
    pub blocks: u64,
    pub txs: u64,
    pub gas_only: u64,
    pub findings: [u64; 6],
    pub expected: u64,
    pub skipped: u64,
    pub stopped: u64,
}

/// `--witness.precompute`: `debug_executionWitness` answers from the cache (hit) or has to
/// execute (miss), and the wall time of making one witness after a block became the head.
#[derive(Debug)]
pub struct WitnessTallies {
    pub hits: AtomicU64,
    /// Of `hits`, those read back from the datadir (`--witness.keep`).
    pub disk_hits: AtomicU64,
    pub misses: AtomicU64,
    pub buckets: [AtomicU64; 9],
    pub count: AtomicU64,
    pub sum_ms: AtomicU64,
}

/// The process-wide witness counters (one node per process).
pub static WITNESS_TALLIES: WitnessTallies = WitnessTallies {
    hits: AtomicU64::new(0),
    disk_hits: AtomicU64::new(0),
    misses: AtomicU64::new(0),
    buckets: [const { AtomicU64::new(0) }; 9],
    count: AtomicU64::new(0),
    sum_ms: AtomicU64::new(0),
};

impl WitnessTallies {
    /// One finished precompute that took `took`.
    pub fn recorded(&self, took: Duration) {
        let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        self.count.fetch_add(1, Relaxed);
        self.sum_ms.fetch_add(ms, Relaxed);
        for (b, n) in WITNESS_BUCKETS_MS.iter().zip(&self.buckets) {
            if ms <= *b {
                n.fetch_add(1, Relaxed);
            }
        }
    }

    pub fn snapshot(&self) -> WitnessCounts {
        WitnessCounts {
            hits: self.hits.load(Relaxed),
            disk_hits: self.disk_hits.load(Relaxed),
            misses: self.misses.load(Relaxed),
            buckets: std::array::from_fn(|i| self.buckets[i].load(Relaxed)),
            count: self.count.load(Relaxed),
            sum_ms: self.sum_ms.load(Relaxed),
            evicted: xone_rpc::subscriptions::WITNESS_EVICTED.load(Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WitnessCounts {
    pub hits: u64,
    pub disk_hits: u64,
    pub misses: u64,
    pub buckets: [u64; 9],
    pub count: u64,
    pub sum_ms: u64,
    /// `executionWitnesses` inputs dropped from a full subscriber queue.
    pub evicted: u64,
}

/// `xone_executor::BAL_TALLIES` at one instant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalCounts {
    pub buckets: [u64; 8],
    pub count: u64,
    pub bytes: u64,
    pub accounts: u64,
    pub slots: u64,
}

impl BalCounts {
    pub fn now() -> Self {
        let t = &xone_executor::BAL_TALLIES;
        Self {
            buckets: std::array::from_fn(|i| t.buckets[i].load(Relaxed)),
            count: t.count.load(Relaxed),
            bytes: t.bytes.load(Relaxed),
            accounts: t.accounts.load(Relaxed),
            slots: t.slots.load(Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportCounts {
    pub txs: [[u64; 2]; 6],
    pub gas_total: u64,
    pub buckets: [u64; 12],
    pub count: u64,
    pub sum_us: u64,
    pub last_gas: u64,
    pub last_us: u64,
    /// 0: no head yet, no series.
    pub head_received_ms: u64,
}

impl EngineTallies {
    /// Count one outcome; `status` is an index into [`ENGINE_STATUSES`].
    pub fn new_payload(&self, status: usize, now: u64) {
        if let Some(n) = self.new_payload.get(status) {
            n.fetch_add(1, Relaxed);
        }
        self.last_call.store(now, Relaxed);
    }

    pub fn forkchoice(&self, status: usize, now: u64) {
        if let Some(n) = self.forkchoice.get(status) {
            n.fetch_add(1, Relaxed);
        }
        self.last_forkchoice.store(now, Relaxed);
        self.last_call.store(now, Relaxed);
    }

    pub fn snapshot(&self) -> EngineCounts {
        EngineCounts {
            new_payload: std::array::from_fn(|i| self.new_payload[i].load(Relaxed)),
            forkchoice: std::array::from_fn(|i| self.forkchoice[i].load(Relaxed)),
            last_forkchoice: self.last_forkchoice.load(Relaxed),
            last_call: self.last_call.load(Relaxed),
            watched_since: self.watched_since.load(Relaxed),
            auth_failures: xone_rpc::policy::engine_auth_refused(),
            get_blobs: xone_rpc::engine::get_blobs_counts(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineCounts {
    pub new_payload: [u64; 5],
    pub forkchoice: [u64; 5],
    pub last_forkchoice: u64,
    /// Unix seconds of the last `newPayload` or `forkchoiceUpdated`; 0 before the first.
    pub last_call: u64,
    /// [`EngineTallies::watched_since`]: 0 when no consensus client is expected to drive the node.
    pub watched_since: u64,
    /// Requests the authrpc listener refused at JWT authentication.
    pub auth_failures: u64,
    /// `engine_getBlobs*` versioned hashes (hit, miss).
    pub get_blobs: (u64, u64),
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Engine API outcomes and the last forkchoiceUpdated time.
    pub engine: EngineCounts,
    /// Gas and import time of imported blocks.
    pub import: ImportCounts,
    /// Witness cache hits and misses and precompute time.
    pub witness: WitnessCounts,
    /// Block access lists kept with imported blocks.
    pub bal: BalCounts,
    /// Live shadow replay.
    pub shadow: ShadowCounts,
    /// The one build stamp.
    pub version: String,
    pub head_number: Option<u64>,
    /// Unix seconds of the head block.
    pub head_timestamp: u64,
    /// Unix seconds now, from the caller's clock.
    pub now: u64,
    pub syncing: bool,
    /// The initial sync is not done yet (Besu `initialSync`); `false` for a source that does not
    /// track it.
    pub initial_sync_pending: bool,
    /// Block processing paused by `admin_pauseBlockProcessing`.
    pub paused: bool,
    /// No peer is connected and the node is not a solo `--dev` producer.
    pub no_peers: bool,
    /// Per-stage checkpoint and lag behind the furthest local tip.
    /// Labels are only the five stable stage names.
    pub stages: Vec<(&'static str, u64, u64)>,
    pub peers: u64,
    /// Peers dropped for another hash (or no answer) at a required block.
    pub peers_required_block_refused_total: u64,
    /// `xone_peers_by_asn`: connected peers per ASN label from [`peers_by_asn`]; `None`
    /// without `--p2p.asmap` (no series).
    pub peers_by_asn: Option<Vec<(String, u64)>>,
    /// `xone_p2p_peer_clients`: connected peers per remote client family, in
    /// [`xone_net::peers::meter::CLIENTS`] order.
    pub peer_clients: [u64; xone_net::peers::meter::CLIENTS.len()],
    /// `xone_txpool_blob_bytes`: sidecar bytes of pooled blob transactions; `None` on XDC
    /// networks (no blob transactions).
    pub txpool_blob_bytes: Option<u64>,
    /// Peer traffic, handshakes, disconnects and queue pressure.
    pub p2p: xone_net::peers::meter::MeterSnapshot,
    /// Discovery packets by type and table-operation latency.
    pub disc: xone_net::disc_meter::DiscSnapshot,
    pub txpool_pending: u64,
    pub txpool_queued: u64,
    /// pool drops per [`TXPOOL_DROP_REASONS`].
    pub txpool_dropped: [u64; 4],
    pub blocks_imported_total: u64,
    /// (class "c1".."c3" per ADR-007 section 4, running requests).
    pub rpc_in_flight: Vec<(&'static str, u64)>,
    /// Per-method RPC calls and handler latency, served methods only.
    pub rpc_methods: Vec<(String, xone_rpc::method_stats::Stat)>,
    /// Calls of methods this node does not serve.
    pub rpc_unknown_total: u64,
    pub queues: Vec<QueueStat>,
    /// How late the watchdog tick ran, milliseconds.
    pub watchdog_lag_ms: u64,
    pub consensus_round: u64,
    pub highest_qc_round: u64,
    pub timeouts_total: u64,
    pub missed_eligible_turns_total: u64,
    pub forensics_proofs_total: u64,
    /// the `xone_built_*` totals.
    pub built: Built,
    pub storage_bytes: u64,
    /// MDBX read transactions held, the slot bound and the oldest one's age.
    pub db_readers: Option<xone_db::mdbx::ReaderStats>,
    /// per-table `(name, entries, bytes)` of chain.mdbx, from the B-tree headers.
    pub db_tables: Vec<(&'static str, u64, u64)>,
    /// `(commits, total ns, slowest ns)` of MDBX write transactions.
    pub db_commits: (u64, u64, u64),
    /// per-stage import time, blocks and gas ([`xone_sync::timing`]).
    pub sync_timing: xone_sync::timing::Splits,
    /// `(cache, hits, misses)` of the process caches with counters (signer recovery, pure
    /// precompile results).
    pub caches: Vec<(&'static str, u64, u64)>,
    pub log_suppressed_lines_total: u64,
    pub log_dropped_lines_total: u64,
    /// Blocks written by the slow-block log (`--debug.logslowblock`).
    pub slow_blocks_total: u64,
    pub invalid_block_dumps_dropped_total: u64,
    /// Durability or signer-fencing fault, or shutdown in progress: never ready.
    pub degraded: bool,
    pub shutting_down: bool,
    /// CPU, memory, descriptors and disk I/O of the process; `None` fields are omitted.
    pub process: super::process::ProcessStats,
}

impl Snapshot {
    pub fn head_age_secs(&self) -> Option<u64> {
        self.head_number
            .map(|_| self.now.saturating_sub(self.head_timestamp))
    }

    /// Ready: has a head, is not syncing, the head is fresh, nothing degraded, not stopping.
    /// A header-only or pivot sync reports `syncing`; a stale verified head fails the age test.
    pub fn ready(&self, max_head_age_secs: u64) -> bool {
        self.not_ready_reasons(max_head_age_secs).is_empty()
    }

    /// an Ethereum-rules node that a consensus client should drive has had no
    /// `forkchoiceUpdated` for [`crate::services::cl_watch::CONSENSUS_SECS`] (counted from the
    /// watcher's start before the first one).
    pub fn no_consensus_client(&self) -> bool {
        let e = &self.engine;
        e.watched_since != 0
            && self
                .now
                .saturating_sub(e.last_forkchoice.max(e.watched_since))
                > crate::services::cl_watch::CONSENSUS_SECS
    }

    /// Every reason this snapshot is not ready, as stable identifiers, in a fixed order;
    /// empty exactly when [`Self::ready`] is true. `no_head`, `stale_head`, `syncing`,
    /// `no_peers`, `degraded`, `paused`, `shutting_down`, `snapshot_verify_failed`,
    /// `no_consensus_client`.
    pub fn not_ready_reasons(&self, max_head_age_secs: u64) -> Vec<&'static str> {
        let mut r = vec![];
        match self.head_age_secs() {
            None => r.push("no_head"),
            Some(a) if a > max_head_age_secs => r.push("stale_head"),
            Some(_) => {}
        }
        if self.syncing {
            r.push("syncing");
        }
        if self.no_peers {
            r.push("no_peers");
        }
        if self.degraded {
            r.push("degraded");
        }
        if self.paused {
            r.push("paused");
        }
        if self.shutting_down {
            r.push("shutting_down");
        }
        if crate::snapshot_verify::failed() {
            r.push("snapshot_verify_failed");
        }
        if self.no_consensus_client() {
            r.push("no_consensus_client");
        }
        r
    }
}

fn esc(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Engine API outcomes, the age of the last forkchoiceUpdated, gas imported and the block
/// import time. The families are always declared so a dashboard query never names an unknown one.
fn engine(o: &mut String, s: &Snapshot) {
    for (name, help, counts) in [
        (
            "xone_engine_new_payload_total",
            "engine_newPayload calls per outcome (valid, invalid, syncing, accepted, error).",
            &s.engine.new_payload,
        ),
        (
            "xone_engine_forkchoice_updated_total",
            "engine_forkchoiceUpdated calls per outcome (valid, invalid, syncing, accepted, error).",
            &s.engine.forkchoice,
        ),
    ] {
        family(o, name, "counter", help);
        for (st, n) in ENGINE_STATUSES.iter().zip(counts) {
            let _ = writeln!(o, "{name}{{status=\"{st}\"}} {n}");
        }
    }
    family(
        o,
        "xone_engine_get_blobs_total",
        "counter",
        "Versioned hashes asked by engine_getBlobs*, found with a full sidecar (hit) or not (miss).",
    );
    let (hit, miss) = s.engine.get_blobs;
    let _ = writeln!(o, "xone_engine_get_blobs_total{{result=\"hit\"}} {hit}");
    let _ = writeln!(o, "xone_engine_get_blobs_total{{result=\"miss\"}} {miss}");
    family(
        o,
        "xone_engine_forkchoice_age_seconds",
        "gauge",
        "Seconds since the last engine_forkchoiceUpdated (CL liveness); absent before the first.",
    );
    if s.engine.last_forkchoice != 0 {
        let _ = writeln!(
            o,
            "xone_engine_forkchoice_age_seconds {}",
            s.now.saturating_sub(s.engine.last_forkchoice)
        );
    }
    family(
        o,
        "xone_engine_auth_failures_total",
        "counter",
        "Requests the Engine API listener (authrpc) refused for a missing, stale or wrongly signed JWT.",
    );
    let _ = writeln!(
        o,
        "xone_engine_auth_failures_total {}",
        s.engine.auth_failures
    );
    family(
        o,
        "xone_engine_consensus_client_missing",
        "gauge",
        "1 when an Ethereum-rules node has had no engine_forkchoiceUpdated for 120 s; absent where no consensus client is expected (XDC).",
    );
    if s.engine.watched_since != 0 {
        let _ = writeln!(
            o,
            "xone_engine_consensus_client_missing {}",
            u8::from(s.no_consensus_client())
        );
    }
    family(
        o,
        "xone_gas_imported_total",
        "counter",
        "Gas used by imported blocks; rate() gives gas per second.",
    );
    let _ = writeln!(o, "xone_gas_imported_total {}", s.import.gas_total);
    family(
        o,
        "xone_shadow_blocks_total",
        "counter",
        "Blocks the live --shadow-replay ran under the candidate spec (0 while the flag is off).",
    );
    let _ = writeln!(o, "xone_shadow_blocks_total {}", s.shadow.blocks);
    family(
        o,
        "xone_shadow_findings_total",
        "counter",
        "Differences the candidate spec makes that no --shadow-replay.expect rule explains, by kind.",
    );
    for (k, n) in crate::observe::metrics::SHADOW_KINDS
        .iter()
        .zip(s.shadow.findings)
    {
        let _ = writeln!(o, "xone_shadow_findings_total{{kind=\"{k}\"}} {n}");
    }
    family(
        o,
        "xone_shadow_expected_total",
        "counter",
        "Differences a --shadow-replay.expect rule explains.",
    );
    let _ = writeln!(o, "xone_shadow_expected_total {}", s.shadow.expected);
    family(
        o,
        "xone_shadow_gas_only_total",
        "counter",
        "Transactions whose gas used differs under the candidate spec with the same outcome.",
    );
    let _ = writeln!(o, "xone_shadow_gas_only_total {}", s.shadow.gas_only);
    family(
        o,
        "xone_shadow_skipped_total",
        "counter",
        "New blocks the live --shadow-replay did not run (a newer block was queued, or the parent state is not held).",
    );
    let _ = writeln!(o, "xone_shadow_skipped_total {}", s.shadow.skipped);
    family(
        o,
        "xone_shadow_stopped",
        "gauge",
        "1 when the control arm did not reproduce a block and the live --shadow-replay stopped.",
    );
    let _ = writeln!(o, "xone_shadow_stopped {}", s.shadow.stopped);
    family(
        o,
        "xone_witness_cache_hits_total",
        "counter",
        "debug_executionWitness answers served from the --witness.precompute cache or, after a restart, from the --witness.keep rows.",
    );
    let _ = writeln!(o, "xone_witness_cache_hits_total {}", s.witness.hits);
    family(
        o,
        "xone_witness_store_hits_total",
        "counter",
        "Of the cache hits, the answers read back from the datadir (--witness.keep).",
    );
    let _ = writeln!(o, "xone_witness_store_hits_total {}", s.witness.disk_hits);
    family(
        o,
        "xone_witness_cache_misses_total",
        "counter",
        "debug_executionWitness answers that executed the block because --witness.precompute had no witness for it (0 while the flag is off).",
    );
    let _ = writeln!(o, "xone_witness_cache_misses_total {}", s.witness.misses);
    family(
        o,
        "xone_witness_record_seconds",
        "histogram",
        "Wall time of making the witness of a new head (--witness.precompute).",
    );
    for (b, n) in WITNESS_BUCKETS_MS.iter().zip(s.witness.buckets) {
        let _ = writeln!(
            o,
            "xone_witness_record_seconds_bucket{{le=\"{}.{:03}\"}} {n}",
            b / 1000,
            b % 1000
        );
    }
    let _ = writeln!(
        o,
        "xone_witness_record_seconds_bucket{{le=\"+Inf\"}} {}\nxone_witness_record_seconds_sum {}.{:03}\nxone_witness_record_seconds_count {}",
        s.witness.count,
        s.witness.sum_ms / 1000,
        s.witness.sum_ms % 1000,
        s.witness.count
    );
    family(
        o,
        "xone_bal_size_bytes",
        "histogram",
        "RLP size of the EIP-7928 block access list kept with each imported block.",
    );
    for (b, n) in xone_executor::BAL_SIZE_BUCKETS.iter().zip(s.bal.buckets) {
        let _ = writeln!(o, "xone_bal_size_bytes_bucket{{le=\"{b}\"}} {n}");
    }
    let _ = writeln!(
        o,
        "xone_bal_size_bytes_bucket{{le=\"+Inf\"}} {c}\nxone_bal_size_bytes_sum {}\nxone_bal_size_bytes_count {c}",
        s.bal.bytes,
        c = s.bal.count
    );
    family(
        o,
        "xone_bal_accounts_total",
        "counter",
        "Accounts listed in the block access lists of imported blocks.",
    );
    let _ = writeln!(o, "xone_bal_accounts_total {}", s.bal.accounts);
    family(
        o,
        "xone_bal_storage_slots_total",
        "counter",
        "Storage slots (written or read) listed in the block access lists of imported blocks.",
    );
    let _ = writeln!(o, "xone_bal_storage_slots_total {}", s.bal.slots);
    family(
        o,
        "xone_witness_stream_evicted_total",
        "counter",
        "executionWitnesses inputs dropped from a full subscriber queue (oldest first).",
    );
    let _ = writeln!(o, "xone_witness_stream_evicted_total {}", s.witness.evicted);
    family(
        o,
        "xone_block_import_seconds",
        "histogram",
        "Wall time of one block import (execution, state root, commit).",
    );
    for (b, n) in IMPORT_BUCKETS_MS.iter().zip(s.import.buckets) {
        let _ = writeln!(
            o,
            "xone_block_import_seconds_bucket{{le=\"{}.{:03}\"}} {n}",
            b / 1000,
            b % 1000
        );
    }
    let _ = writeln!(
        o,
        "xone_block_import_seconds_bucket{{le=\"+Inf\"}} {}\nxone_block_import_seconds_sum {}.{:06}\nxone_block_import_seconds_count {}",
        s.import.count,
        s.import.sum_us / 1_000_000,
        s.import.sum_us % 1_000_000,
        s.import.count
    );
    family(
        o,
        "xone_block_import_last_seconds",
        "gauge",
        "Wall time of the last block import (execution, state root, commit, history).",
    );
    let _ = writeln!(
        o,
        "xone_block_import_last_seconds {}.{:06}",
        s.import.last_us / 1_000_000,
        s.import.last_us % 1_000_000
    );
    family(
        o,
        "xone_block_gas_used",
        "gauge",
        "Gas used by the last imported block.",
    );
    let _ = writeln!(o, "xone_block_gas_used {}", s.import.last_gas);
    family(
        o,
        "xone_block_import_gas_total",
        "counter",
        "Gas of the blocks counted in xone_block_import_seconds: rate(gas) / rate(seconds_sum) is gas per second of import.",
    );
    let _ = writeln!(o, "xone_block_import_gas_total {}", s.import.gas_total);
    if s.import.head_received_ms != 0 {
        family(
            o,
            "xone_head_block_received_timestamp_seconds",
            "gauge",
            "Unix time the current head block first reached this node: its newPayload or p2p announcement, whichever came first; the import time for a block no one announced.",
        );
        let _ = writeln!(
            o,
            "xone_head_block_received_timestamp_seconds {}.{:03}",
            s.import.head_received_ms / 1000,
            s.import.head_received_ms % 1000
        );
    }
    family(
        o,
        "xone_txs_executed_total",
        "counter",
        "Transactions of imported blocks by type and result (success, failed: revert or halt).",
    );
    for (t, row) in TX_TYPES.iter().zip(s.import.txs) {
        for (st, n) in TX_STATUSES.iter().zip(row) {
            let _ = writeln!(
                o,
                "xone_txs_executed_total{{type=\"{t}\",status=\"{st}\"}} {n}"
            );
        }
    }
}

fn family(o: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

/// Checkpoint and lag for each ordered stage. Lag is how far the stage is
/// behind the furthest of `head` and every checkpoint (never negative).
pub fn stage_gauges(
    checkpoints: &[(&'static str, u64)],
    head: u64,
) -> Vec<(&'static str, u64, u64)> {
    let tip = checkpoints
        .iter()
        .map(|(_, c)| *c)
        .chain(std::iter::once(head))
        .max()
        .unwrap_or(0);
    checkpoints
        .iter()
        .map(|(n, c)| (*n, *c, tip.saturating_sub(*c)))
        .collect()
}

/// Drop stages that never wrote a checkpoint while another stage has. The live import path
/// writes only `execution`; a stage left at 0 would show a lag equal to the head and look stalled.
pub fn written_stages(g: Vec<(&'static str, u64, u64)>) -> Vec<(&'static str, u64, u64)> {
    if g.iter().all(|(_, c, _)| *c == 0) {
        return g;
    }
    g.into_iter().filter(|(_, c, _)| *c > 0).collect()
}

/// Snap-sync progress: the phase (0 idle, 1 accounts .. 7 verify), rows stored, the pivot
/// and when the last batch was stored, so an alert can tell a stall from slow progress.
fn snap_series(o: &mut String) {
    let s = xone_snap::gauge::snapshot();
    for (name, kind, help, v) in [
        ("xone_snap_phase", "gauge", "Snap-sync phase: 0 idle, 1 accounts, 2 reconcile, 3 storage, 4 codes, 5 heal, 6 codes after heal, 7 verify.", s.phase),
        ("xone_snap_accounts_total", "counter", "Accounts the snap download stored.", s.accounts),
        ("xone_snap_slots_total", "counter", "Storage slots the snap download stored.", s.slots),
        ("xone_snap_codes_total", "counter", "Contract codes the snap download stored.", s.codes),
        ("xone_snap_heal_nodes_total", "counter", "Trie nodes the snap heal pass fetched.", s.heal_nodes),
        ("xone_snap_pivot_number", "gauge", "Block number of the current snap pivot.", s.pivot),
        ("xone_snap_pivot_moves_total", "counter", "Times the snap pivot moved after the download started.", s.moves),
        ("xone_snap_peers", "gauge", "Peers that serve snap, as last counted by the driver.", s.peers),
        ("xone_snap_progress_timestamp_seconds", "gauge", "Unix time the snap download last stored a batch or changed phase; 0 before the first.", s.progress_at),
    ] {
        family(o, name, kind, help);
        let _ = writeln!(o, "{name} {v}");
    }
}

/// Prunes started by `--prune.trigger.free-space` (`xone_prune_triggered_total`).
pub static PRUNE_TRIGGERED: AtomicU64 = AtomicU64::new(0);

/// Watched pool transactions reported by `--txpool.censor.detect` (`xone_txpool_censorship_suspected_total`).
pub static CENSORSHIP_SUSPECTED: AtomicU64 = AtomicU64::new(0);

/// `--metrics.compat`: extra series under the names other clients' dashboards read,
/// from the same values. Off (0) by default.
static COMPAT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
pub const COMPAT_GETH: u8 = 1;
pub const COMPAT_BESU: u8 = 2;

pub fn set_compat(bits: u8) {
    COMPAT.store(bits, std::sync::atomic::Ordering::Relaxed);
}

/// `geth,besu` -> bits; an unknown name is refused with the accepted list.
pub fn parse_compat(v: &str) -> Result<u8, String> {
    let mut bits = 0;
    for name in v.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        bits |= match name.to_ascii_lowercase().as_str() {
            "geth" => COMPAT_GETH,
            "besu" => COMPAT_BESU,
            "none" => 0,
            _ => return Err(format!("{name} (expected geth, besu or none)")),
        };
    }
    Ok(bits)
}

/// geth `chain/head/*`, `p2p/peers` and `txpool/*` in Prometheus form (`metrics/prometheus`:
/// `/` becomes `_`); Besu's `ethereum_*` category, which carries no `besu_` prefix.
fn compat_series(o: &mut String, s: &Snapshot, bits: u8) {
    let mut g = |n: &str, help: &str, v: u64| {
        family(o, n, "gauge", help);
        let _ = writeln!(o, "{n} {v}");
    };
    let head = s.head_number;
    if bits & COMPAT_GETH != 0 {
        if let Some(n) = head {
            g(
                "chain_head_block",
                "geth chain/head/block: the head block.",
                n,
            );
            g(
                "chain_head_header",
                "geth chain/head/header: the head header.",
                n,
            );
            g(
                "chain_head_receipt",
                "geth chain/head/receipt: the head with receipts.",
                n,
            );
        }
        g("p2p_peers", "geth p2p/peers: connected peers.", s.peers);
        g(
            "txpool_pending",
            "geth txpool/pending: executable transactions.",
            s.txpool_pending,
        );
        g(
            "txpool_queued",
            "geth txpool/queued: non-executable transactions.",
            s.txpool_queued,
        );
    }
    if bits & COMPAT_BESU != 0 {
        if let Some(n) = head {
            g(
                "ethereum_blockchain_height",
                "Besu: the current height of the canonical chain.",
                n,
            );
        }
        g(
            "ethereum_peer_count",
            "Besu: the current number of peers connected.",
            s.peers,
        );
    }
}

/// `--metrics.categories`: which families a scrape carries. Default: every category.
pub const CATEGORIES: [&str; 7] = ["chain", "sync", "p2p", "txpool", "rpc", "db", "system"];
static CATEGORY_BITS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0x7f);

pub fn set_selection(bits: u8) {
    CATEGORY_BITS.store(bits, std::sync::atomic::Ordering::Relaxed);
}

/// `p2p,rpc` -> bits; an unknown name is refused with the accepted list.
pub fn parse_categories(v: &str) -> Result<u8, String> {
    let mut bits = 0;
    for name in v.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let i = CATEGORIES
            .iter()
            .position(|c| c.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("{name} (expected {})", CATEGORIES.join(", ")))?;
        bits |= 1 << i;
    }
    Ok(bits)
}

/// Index into [`CATEGORIES`] of a family, by name prefix. `None` for a name no list covers; a
/// scrape keeps such a family whatever is selected, and a test keeps the list complete.
fn category(name: &str) -> Option<usize> {
    const BY: [&[&str]; 7] = [
        &[
            "xone_head_",
            "xone_block_import",
            "xone_block_gas_used",
            "xone_blocks_imported",
            "xone_built_",
            "xone_consensus_",
            "xone_highest_qc",
            "xone_timeouts",
            "xone_missed_",
            "xone_equivocations",
            "xone_forensics",
            "xone_gas_imported",
            "xone_txs_executed",
            "xone_slow_blocks",
            "xone_invalid_block",
            "xone_shadow_",
            "xone_mine_",
            "xone_witness_",
            "xone_bal_",
            "xone_firehose_",
            "xone_supply_",
            "chain_head_",
            "ethereum_blockchain_height",
        ],
        &["xone_sync_", "xone_syncing", "xone_snap", "xone_era_"],
        &[
            "xone_p2p_",
            "xone_peers",
            "xone_discv",
            "ethereum_peer_count",
            "p2p_",
        ],
        &["xone_txpool_", "txpool_"],
        &["xone_rpc_", "xone_engine_"],
        &["xone_db_", "xone_storage_", "xone_cache_", "xone_prune_"],
        &[
            "process_",
            "xone_process_",
            "xone_jemalloc_",
            "xone_cgroup_",
            "xone_log_",
            "xone_otlp_",
            "xone_queue_",
            "xone_watchdog_",
            "xone_unclean_",
            "xone_build_info",
        ],
    ];
    BY.iter()
        .position(|ps| ps.iter().any(|p| name.starts_with(p)))
}

/// Drops the families of unselected categories.
fn select(text: &str, bits: u8) -> String {
    let mut o = String::with_capacity(text.len());
    let mut keep = true;
    for l in text.split_inclusive('\n') {
        if let Some(r) = l.strip_prefix("# HELP ") {
            let n = r.split(' ').next().unwrap_or("");
            keep = category(n).is_none_or(|i| bits >> i & 1 == 1);
        }
        if keep {
            o.push_str(l);
        }
    }
    o
}

pub fn encode(s: &Snapshot) -> String {
    select(
        &encode_all(s),
        CATEGORY_BITS.load(std::sync::atomic::Ordering::Relaxed),
    )
}

fn encode_all(s: &Snapshot) -> String {
    let mut o = String::new();
    let g = |o: &mut String, n: &str, kind: &str, help: &str, v: u64| {
        family(o, n, kind, help);
        let _ = writeln!(o, "{n} {v}");
    };
    family(&mut o, "xone_build_info", "gauge", "Build stamp; always 1.");
    let _ = writeln!(o, "xone_build_info{{version=\"{}\"}} 1", esc(&s.version));
    if let Some(n) = s.head_number {
        g(
            &mut o,
            "xone_head_block_number",
            "gauge",
            "Number of the head block.",
            n,
        );
        g(
            &mut o,
            "xone_head_block_age_seconds",
            "gauge",
            "Seconds since the head block timestamp.",
            s.head_age_secs().unwrap_or(0),
        );
    }
    g(
        &mut o,
        "xone_syncing",
        "gauge",
        "1 while syncing.",
        u64::from(s.syncing),
    );
    if !s.stages.is_empty() {
        family(
            &mut o,
            "xone_sync_stage_checkpoint",
            "gauge",
            "Last block finished by each synchronization stage.",
        );
        for (stage, ckpt, _) in &s.stages {
            let _ = writeln!(
                o,
                "xone_sync_stage_checkpoint{{stage=\"{}\"}} {ckpt}",
                esc(stage)
            );
        }
        family(
            &mut o,
            "xone_sync_stage_lag",
            "gauge",
            "Blocks by which a synchronization stage trails the furthest local tip.",
        );
        for (stage, _, lag) in &s.stages {
            let _ = writeln!(o, "xone_sync_stage_lag{{stage=\"{}\"}} {lag}", esc(stage));
        }
    }
    g(&mut o, "xone_peers", "gauge", "Connected peers.", s.peers);
    g(
        &mut o,
        "xone_peers_required_block_refused_total",
        "counter",
        "Peers disconnected for another hash at a required block (--eth.requiredblocks).",
        s.peers_required_block_refused_total,
    );
    family(
        &mut o,
        "xone_p2p_peer_clients",
        "gauge",
        "Connected peers by remote client family from the Hello name; other: any name outside the fixed set.",
    );
    for (client, n) in xone_net::peers::meter::CLIENTS.iter().zip(s.peer_clients) {
        let _ = writeln!(o, "xone_p2p_peer_clients{{client=\"{client}\"}} {n}");
    }
    if let Some(series) = &s.peers_by_asn {
        family(
            &mut o,
            "xone_peers_by_asn",
            "gauge",
            "Connected peers per autonomous system (--p2p.asmap); none: not covered by the map, other: beyond the largest 64.",
        );
        for (asn, n) in series {
            let _ = writeln!(o, "xone_peers_by_asn{{asn=\"{}\"}} {n}", esc(asn));
        }
    }
    if let Some(b) = s.txpool_blob_bytes {
        g(
            &mut o,
            "xone_txpool_blob_bytes",
            "gauge",
            "Sidecar bytes of the pooled blob transactions (--blobpool.datacap).",
            b,
        );
    }
    p2p(&mut o, &s.p2p);
    disc(&mut o, &s.disc);
    g(
        &mut o,
        "xone_txpool_pending",
        "gauge",
        "Executable transactions in the pool.",
        s.txpool_pending,
    );
    g(
        &mut o,
        "xone_txpool_queued",
        "gauge",
        "Non-executable transactions in the pool.",
        s.txpool_queued,
    );
    family(
        &mut o,
        "xone_txpool_dropped_total",
        "counter",
        "Transactions refused at admission or dropped from the pool, per reason (rejected, replaced, evicted, invalid).",
    );
    for (r, n) in TXPOOL_DROP_REASONS.iter().zip(s.txpool_dropped) {
        let _ = writeln!(o, "xone_txpool_dropped_total{{reason=\"{r}\"}} {n}");
    }
    g(
        &mut o,
        "xone_blocks_imported_total",
        "counter",
        "Blocks imported; rate() gives the import rate.",
        s.blocks_imported_total,
    );
    g(
        &mut o,
        "xone_rpc_historical_forward_total",
        "counter",
        "Reads below the local floor answered by the --rpc.historical endpoint.",
        xone_rpc::historical::FORWARDED.load(std::sync::atomic::Ordering::Relaxed),
    );
    family(
        &mut o,
        "xone_rpc_tx_forward_total",
        "counter",
        "Raw transactions sent to the --rpc.txforward endpoint per result (ok, rejected, failed).",
    );
    for (k, v) in [
        ("ok", &xone_rpc::txforward::OK),
        ("rejected", &xone_rpc::txforward::REJECTED),
        ("failed", &xone_rpc::txforward::FAILED),
    ] {
        let _ = writeln!(
            o,
            "xone_rpc_tx_forward_total{{result=\"{k}\"}} {}",
            v.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
    family(
        &mut o,
        "xone_rpc_bucket_refused_total",
        "counter",
        "RPC requests refused by a token bucket per scope (client: the per-client or per-connection bucket, global: the transport-wide one).",
    );
    for (k, v) in [
        ("client", &xone_rpc::server::REFUSED_CLIENT),
        ("global", &xone_rpc::server::REFUSED_GLOBAL),
    ] {
        let _ = writeln!(
            o,
            "xone_rpc_bucket_refused_total{{scope=\"{k}\"}} {}",
            v.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
    family(
        &mut o,
        "xone_rpc_in_flight",
        "gauge",
        "Running RPC requests per ADR-007 class.",
    );
    for (c, n) in &s.rpc_in_flight {
        let _ = writeln!(o, "xone_rpc_in_flight{{class=\"{}\"}} {n}", esc(c));
    }
    family(
        &mut o,
        "xone_rpc_requests_total",
        "counter",
        "RPC calls per served method and outcome (ok, error, limited).",
    );
    for (m, st) in &s.rpc_methods {
        for (k, v) in [("ok", st.ok), ("error", st.error), ("limited", st.limited)] {
            let _ = writeln!(
                o,
                "xone_rpc_requests_total{{method=\"{}\",outcome=\"{k}\"}} {v}",
                esc(m)
            );
        }
    }
    g(
        &mut o,
        "xone_rpc_unknown_method_total",
        "counter",
        "Calls of methods this node does not serve.",
        s.rpc_unknown_total,
    );
    family(
        &mut o,
        "xone_rpc_request_duration_seconds",
        "histogram",
        "Handler run time per served RPC method.",
    );
    for (m, st) in &s.rpc_methods {
        let m = esc(m);
        for (b, n) in xone_rpc::method_stats::BUCKETS_US.iter().zip(st.buckets) {
            let _ = writeln!(
                o,
                "xone_rpc_request_duration_seconds_bucket{{method=\"{m}\",le=\"{}\"}} {n}",
                *b as f64 / 1e6
            );
        }
        let _ = writeln!(
            o,
            "xone_rpc_request_duration_seconds_bucket{{method=\"{m}\",le=\"+Inf\"}} {}",
            st.count()
        );
        let _ = writeln!(
            o,
            "xone_rpc_request_duration_seconds_sum{{method=\"{m}\"}} {}",
            st.sum_us as f64 / 1e6
        );
        let _ = writeln!(
            o,
            "xone_rpc_request_duration_seconds_count{{method=\"{m}\"}} {}",
            st.count()
        );
    }
    family(
        &mut o,
        "xone_queue_depth",
        "gauge",
        "Items in each ADR-007 queue.",
    );
    for q in &s.queues {
        let _ = writeln!(o, "xone_queue_depth{{queue=\"{}\"}} {}", esc(q.id), q.depth);
    }
    family(
        &mut o,
        "xone_queue_overflow_total",
        "counter",
        "Overflow actions per ADR-007 queue.",
    );
    for q in &s.queues {
        let _ = writeln!(
            o,
            "xone_queue_overflow_total{{queue=\"{}\"}} {}",
            esc(q.id),
            q.overflow_total
        );
    }
    family(
        &mut o,
        "xone_watchdog_lag_seconds",
        "gauge",
        "Lateness of the watchdog tick.",
    );
    let _ = writeln!(
        o,
        "xone_watchdog_lag_seconds {}.{:03}",
        s.watchdog_lag_ms / 1000,
        s.watchdog_lag_ms % 1000
    );
    g(
        &mut o,
        "xone_consensus_round",
        "gauge",
        "Current XDPoS v2 round.",
        s.consensus_round,
    );
    g(
        &mut o,
        "xone_highest_qc_round",
        "gauge",
        "Round of the highest quorum certificate.",
        s.highest_qc_round,
    );
    g(
        &mut o,
        "xone_timeouts_total",
        "counter",
        "Round timeouts.",
        s.timeouts_total,
    );
    g(
        &mut o,
        "xone_missed_eligible_turns_total",
        "counter",
        "Eligible mining turns that produced no block from this node.",
        s.missed_eligible_turns_total,
    );
    let _ = writeln!(
        o,
        "# HELP xone_mine_shadow_total --mine.shadow turns by event: built, built on time, header valid or not against the canonical parent, votes signed, canonical blocks compared and the transactions shared with them. Nothing is broadcast."
    );
    let _ = writeln!(o, "# TYPE xone_mine_shadow_total counter");
    for (e, n) in SIGN_SHADOW_EVENTS.iter().zip(&SIGN_SHADOW) {
        let _ = writeln!(
            o,
            "xone_mine_shadow_total{{event=\"{e}\"}} {}",
            n.load(Relaxed)
        );
    }
    g(
        &mut o,
        "xone_prune_triggered_total",
        "counter",
        "Prunes started by --prune.trigger.free-space.",
        PRUNE_TRIGGERED.load(Relaxed),
    );
    g(
        &mut o,
        "xone_txpool_censorship_suspected_total",
        "counter",
        "Watched pool transactions left out of blocks that had room for them (--txpool.censor.detect).",
        CENSORSHIP_SUSPECTED.load(Relaxed),
    );
    g(
        &mut o,
        "xone_forensics_proofs_total",
        "counter",
        "Quorum-certificate forensics proofs: two diverging certificates, a safety violation.",
        s.forensics_proofs_total,
    );
    g(
        &mut o,
        "xone_era_blocks_total",
        "counter",
        "Block bodies the Engine API backfill read from --era.path / --era.url files.",
        crate::era_source::blocks(),
    );
    g(
        &mut o,
        "xone_era_file_failures_total",
        "counter",
        "Era epoch files the backfill could not use (missing checksum, download or check failure); their blocks came from peers.",
        crate::era_source::failures(),
    );
    g(
        &mut o,
        "xone_firehose_blocks_total",
        "counter",
        "Blocks printed by --vmtrace firehose.",
        crate::firehose::printed(),
    );
    g(
        &mut o,
        "xone_firehose_blocks_dropped_total",
        "counter",
        "Blocks --vmtrace firehose dropped because its queue was full.",
        crate::firehose::dropped(),
    );
    {
        let (votes, proposals) = crate::evidence::counts();
        o.push_str("# HELP xone_equivocations_total Signed equivocation evidence kept: two votes of one signer in one round, or two blocks of one leader in one round.\n# TYPE xone_equivocations_total counter\n");
        o.push_str(&format!(
            "xone_equivocations_total{{kind=\"vote\"}} {votes}\nxone_equivocations_total{{kind=\"proposal\"}} {proposals}\n"
        ));
    }
    built(&mut o, &s.built);
    g(
        &mut o,
        "xone_storage_bytes",
        "gauge",
        "Bytes used by the datadir.",
        s.storage_bytes,
    );
    if let Some(r) = &s.db_readers {
        g(
            &mut o,
            "xone_db_readers_open",
            "gauge",
            "MDBX read transactions this node holds.",
            r.open as u64,
        );
        g(
            &mut o,
            "xone_db_readers_max",
            "gauge",
            "MDBX reader slots (the bound).",
            u64::from(r.max),
        );
        g(
            &mut o,
            "xone_db_oldest_reader_seconds",
            "gauge",
            "Age of the oldest open MDBX read transaction; a growing value is a long or leaked reader.",
            r.oldest.map_or(0, |d| d.as_secs()),
        );
        g(
            &mut o,
            "xone_db_reader_lag_txns",
            "gauge",
            "Newest MDBX transaction id minus the oldest snapshot a reader of this node holds; a high value blocks page reuse and grows the file.",
            r.lag_txns,
        );
        g(
            &mut o,
            "xone_db_readers_all",
            "gauge",
            "MDBX reader slots in use, other processes included.",
            r.slots_all as u64,
        );
        g(
            &mut o,
            "xone_db_freelist_bytes",
            "gauge",
            "Bytes of free MDBX pages that xone db compact would give back.",
            r.freelist_bytes,
        );
    }
    if !s.db_tables.is_empty() {
        let _ = writeln!(
            o,
            "# HELP xone_db_table_entries Rows of a chain.mdbx table."
        );
        let _ = writeln!(o, "# TYPE xone_db_table_entries gauge");
        for (t, n, _) in &s.db_tables {
            let _ = writeln!(o, "xone_db_table_entries{{table=\"{}\"}} {n}", esc(t));
        }
        let _ = writeln!(
            o,
            "# HELP xone_db_table_bytes Bytes of a chain.mdbx table's pages."
        );
        let _ = writeln!(o, "# TYPE xone_db_table_bytes gauge");
        for (t, _, b) in &s.db_tables {
            let _ = writeln!(o, "xone_db_table_bytes{{table=\"{}\"}} {b}", esc(t));
        }
    }
    let (commits, ns, max_ns) = s.db_commits;
    g(
        &mut o,
        "xone_db_commits_total",
        "counter",
        "MDBX write transactions committed.",
        commits,
    );
    let _ = writeln!(
        o,
        "# HELP xone_db_commit_seconds_total Time spent committing MDBX write transactions."
    );
    let _ = writeln!(o, "# TYPE xone_db_commit_seconds_total counter");
    let _ = writeln!(o, "xone_db_commit_seconds_total {}", ns as f64 / 1e9);
    let _ = writeln!(
        o,
        "# HELP xone_db_commit_max_seconds The slowest MDBX commit since the start."
    );
    let _ = writeln!(o, "# TYPE xone_db_commit_max_seconds gauge");
    let _ = writeln!(o, "xone_db_commit_max_seconds {}", max_ns as f64 / 1e9);
    let _ = writeln!(
        o,
        "# HELP xone_sync_stage_seconds_total Time the block import spent per stage."
    );
    let _ = writeln!(o, "# TYPE xone_sync_stage_seconds_total counter");
    for st in xone_sync::timing::Stage::ALL {
        let _ = writeln!(
            o,
            "xone_sync_stage_seconds_total{{stage=\"{}\"}} {}",
            st.name(),
            s.sync_timing.ns[st.index()] as f64 / 1e9
        );
    }
    g(
        &mut o,
        "xone_sync_committed_blocks_total",
        "counter",
        "Blocks the import committed.",
        s.sync_timing.blocks,
    );
    g(
        &mut o,
        "xone_sync_committed_gas_total",
        "counter",
        "Gas of the blocks the import committed.",
        s.sync_timing.gas,
    );
    snap_series(&mut o);
    if !s.caches.is_empty() {
        let _ = writeln!(
            o,
            "# HELP xone_cache_hits_total Lookups a process cache answered."
        );
        let _ = writeln!(o, "# TYPE xone_cache_hits_total counter");
        for (c, h, _) in &s.caches {
            let _ = writeln!(o, "xone_cache_hits_total{{cache=\"{}\"}} {h}", esc(c));
        }
        let _ = writeln!(
            o,
            "# HELP xone_cache_misses_total Lookups a process cache did not answer."
        );
        let _ = writeln!(o, "# TYPE xone_cache_misses_total counter");
        for (c, _, m) in &s.caches {
            let _ = writeln!(o, "xone_cache_misses_total{{cache=\"{}\"}} {m}", esc(c));
        }
    }
    g(
        &mut o,
        "xone_log_suppressed_lines_total",
        "counter",
        "Log lines dropped by the rate limits.",
        s.log_suppressed_lines_total,
    );
    g(
        &mut o,
        "xone_log_dropped_lines_total",
        "counter",
        "Log lines dropped by a full sink queue.",
        s.log_dropped_lines_total,
    );
    g(
        &mut o,
        "xone_slow_blocks_total",
        "counter",
        "Imported blocks at or above the --debug.logslowblock threshold.",
        s.slow_blocks_total,
    );
    engine(&mut o, s);
    g(
        &mut o,
        "xone_invalid_block_dumps_dropped_total",
        "counter",
        "Invalid-block evidence entries dropped to stay inside the 16-entry and 1 GiB bounds.",
        s.invalid_block_dumps_dropped_total,
    );
    g(
        &mut o,
        "xone_otlp_spans_dropped_total",
        "counter",
        "Trace spans dropped because the OTLP export queue was full.",
        super::otlp::dropped(),
    );
    g(
        &mut o,
        "xone_otlp_logs_dropped_total",
        "counter",
        "Log records dropped because the OTLP export queue was full.",
        super::otlp_logs::dropped(),
    );
    if crate::supply::tracer().is_some() {
        g(
            &mut o,
            "xone_supply_records_total",
            "counter",
            "Supply records written by --vmtrace supply.",
            crate::supply::written(),
        );
        g(
            &mut o,
            "xone_supply_records_dropped_total",
            "counter",
            "Supply records dropped because the --vmtrace writer fell behind or failed.",
            crate::supply::dropped(),
        );
    }
    if let Some((block, ms, failed)) = crate::snapshot_schedule::stats() {
        g(
            &mut o,
            "xone_snapshot_last_block",
            "gauge",
            "Block of the newest scheduled snapshot (--snapshot.interval).",
            block,
        );
        o.push_str(&format!(
            "# HELP xone_snapshot_duration_seconds Time the last scheduled snapshot export took.\n# TYPE xone_snapshot_duration_seconds gauge\nxone_snapshot_duration_seconds {:.3}\n",
            Duration::from_millis(ms).as_secs_f64()
        ));
        g(
            &mut o,
            "xone_snapshot_failed_total",
            "counter",
            "Scheduled snapshot exports that failed (no file is left behind).",
            failed,
        );
    }
    if let Some((st, block)) = crate::snapshot_verify::status() {
        o.push_str(&format!(
            "# HELP xone_snapshot_verified Background verification of the snapshot anchor: 0 running, 1 verified, -1 mismatch, -2 no local history.\n# TYPE xone_snapshot_verified gauge\nxone_snapshot_verified {st}\n"
        ));
        g(
            &mut o,
            "xone_snapshot_verify_block",
            "gauge",
            "Last block the background verification replayed.",
            block,
        );
    }
    if let Some(left) = crate::services::upload_budget::remaining() {
        g(
            &mut o,
            "xone_p2p_upload_budget_remaining_bytes",
            "gauge",
            "Bytes left today in the --p2p.maxupload budget for bodies, receipts and snap answers.",
            left,
        );
    }
    process(&mut o, &s.process);
    // crashes, OOM kills and kill -9 found in the datadir record at this start
    family(
        &mut o,
        "xone_unclean_shutdowns_total",
        "counter",
        "Earlier runs of this datadir that did not stop cleanly, found at start (last 10 kept).",
    );
    let _ = writeln!(
        o,
        "xone_unclean_shutdowns_total {}",
        crate::unclean::detected()
    );
    allocator(&mut o, &s.process);
    compat_series(&mut o, s, COMPAT.load(std::sync::atomic::Ordering::Relaxed));
    o
}

/// The process series under the Prometheus client conventions (`process_*`), plus the disk I/O
/// and cgroup budget of the node. A value the host does not expose is left out, never sent as 0.
/// jemalloc byte counters, only when the binary runs jemalloc.
fn allocator(o: &mut String, p: &super::process::ProcessStats) {
    let Some(a) = p.alloc else { return };
    for (name, v) in a.fields() {
        family(
            o,
            &format!("xone_jemalloc_{name}_bytes"),
            "gauge",
            &format!("jemalloc stats.{name}, bytes."),
        );
        let _ = writeln!(o, "xone_jemalloc_{name}_bytes {v}");
    }
}

fn process(o: &mut String, p: &super::process::ProcessStats) {
    let mut g = |n: &str, kind: &str, help: &str, v: Option<u64>| {
        if let Some(v) = v {
            family(o, n, kind, help);
            let _ = writeln!(o, "{n} {v}");
        }
    };
    g(
        "process_resident_memory_bytes",
        "gauge",
        "Resident memory size.",
        p.resident_bytes,
    );
    g(
        "process_virtual_memory_bytes",
        "gauge",
        "Virtual memory size.",
        p.virtual_bytes,
    );
    g(
        "process_start_time_seconds",
        "gauge",
        "Start time of the process since the Unix epoch, seconds.",
        p.start_time_seconds,
    );
    g(
        "process_threads",
        "gauge",
        "OS threads of the process.",
        p.threads,
    );
    g(
        "process_open_fds",
        "gauge",
        "Open file descriptors.",
        p.open_fds,
    );
    g(
        "process_max_fds",
        "gauge",
        "Limit of open file descriptors.",
        p.max_fds,
    );
    g(
        "xone_process_disk_read_bytes_total",
        "counter",
        "Bytes the process read from storage.",
        p.disk_read_bytes,
    );
    g(
        "xone_process_disk_write_bytes_total",
        "counter",
        "Bytes the process wrote to storage.",
        p.disk_write_bytes,
    );
    g(
        "xone_cgroup_memory_bytes",
        "gauge",
        "Memory charged to the node's cgroup.",
        p.cgroup_memory_bytes,
    );
    g(
        "xone_cgroup_memory_limit_bytes",
        "gauge",
        "Memory limit of the node's cgroup.",
        p.cgroup_memory_limit_bytes,
    );
    if let Some(c) = p.cpu_seconds {
        family(
            o,
            "process_cpu_seconds_total",
            "counter",
            "User and system CPU time.",
        );
        let _ = writeln!(o, "process_cpu_seconds_total {c:.2}");
    }
}

pub trait MetricsSource: Send + Sync {
    fn snapshot(&self) -> Snapshot;
}

#[derive(Clone, Debug)]
pub struct MetricsCfg {
    pub addr: String,
    pub port: u16,
    pub max_head_age_secs: u64,
}

fn reply(s: &mut TcpStream, code: &str, ctype: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// Whole time one connection may take to send its request line, and to take the answer.
const REQUEST_DEADLINE: Duration = Duration::from_secs(2);
/// Connections served at once: a stalled scraper holds one of these, never the listener.
const MAX_CONCURRENT: usize = 8;

fn serve_one(mut s: TcpStream, src: &dyn MetricsSource, max_age: u64) {
    // the deadline covers the whole request line: a client trickling one byte at a time cannot
    // hold the connection longer than a silent one
    let deadline = std::time::Instant::now() + REQUEST_DEADLINE;
    let _ = s.set_write_timeout(Some(REQUEST_DEADLINE));
    let mut buf = [0u8; 2048];
    let mut n = 0;
    // Only the request line matters; stop at the first newline or a full buffer.
    while n < buf.len() && !buf[..n].contains(&b'\n') {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    let line = String::from_utf8_lossy(&buf[..n]);
    let mut p = line.split(' ');
    let (method, path) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
    let text = "text/plain; version=0.0.4; charset=utf-8";
    match (method, path) {
        // geth serves Prometheus text on `/debug/metrics/prometheus`
        ("GET", "/metrics" | "/debug/metrics/prometheus") => {
            reply(&mut s, "200 OK", text, &encode(&src.snapshot()))
        }
        ("GET", "/livez") => reply(&mut s, "200 OK", "text/plain", "ok\n"),
        ("GET", "/readyz") => {
            // the body names every cause, one snapshot: `not ready: syncing shutting_down`
            let why = src.snapshot().not_ready_reasons(max_age);
            if why.is_empty() {
                reply(&mut s, "200 OK", "text/plain", "ready\n")
            } else {
                reply(
                    &mut s,
                    "503 Service Unavailable",
                    "text/plain",
                    &format!("not ready: {}\n", why.join(" ")),
                )
            }
        }
        _ => reply(&mut s, "404 Not Found", "text/plain", "not found\n"),
    }
}

pub struct MetricsServer {
    cfg: MetricsCfg,
    src: Arc<dyn MetricsSource>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
    bound: Option<std::net::SocketAddr>,
}

impl MetricsServer {
    pub fn new(cfg: MetricsCfg, src: Arc<dyn MetricsSource>) -> Self {
        Self {
            cfg,
            src,
            stop: Arc::default(),
            th: None,
            bound: None,
        }
    }

    /// The address actually bound (after `start`), for port 0.
    pub fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.bound
    }
}

impl Service for MetricsServer {
    fn name(&self) -> &str {
        "metrics"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let l = TcpListener::bind((self.cfg.addr.as_str(), self.cfg.port))
            .map_err(|e| ServiceError(format!("metrics bind: {e}")))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        self.bound = l.local_addr().ok();
        if let Some(a) = self.bound {
            crate::endpoints::record("metrics", a);
        }
        let (src, stop, max_age) = (
            self.src.clone(),
            self.stop.clone(),
            self.cfg.max_head_age_secs,
        );
        let th = thread::Builder::new()
            .name("metrics".into())
            .spawn(move || {
                // each connection on a thread of its own, at most MAX_CONCURRENT at once,
                // so a slow scrape never delays a readiness probe
                let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !stop.load(SeqCst) {
                    match l.accept() {
                        Ok((mut s, _)) => {
                            workers.retain(|w| !w.is_finished());
                            let _ = s.set_nonblocking(false);
                            if active.load(SeqCst) >= MAX_CONCURRENT {
                                // take what the client already sent (so closing does not reset
                                // the connection before it reads the answer), bounded in time
                                let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                                let _ = s.read(&mut [0u8; 2048]);
                                let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                                reply(&mut s, "503 Service Unavailable", "text/plain", "busy\n");
                                continue;
                            }
                            active.fetch_add(1, SeqCst);
                            let (src, active2) = (src.clone(), active.clone());
                            let spawned = thread::Builder::new().name("metrics-conn".into()).spawn(
                                move || {
                                    serve_one(s, &*src, max_age);
                                    active2.fetch_sub(1, SeqCst);
                                },
                            );
                            match spawned {
                                Ok(w) => workers.push(w),
                                // the stream went with the closure: it is closed
                                Err(_) => {
                                    active.fetch_sub(1, SeqCst);
                                }
                            }
                        }
                        Err(_) => thread::sleep(Duration::from_millis(50)),
                    }
                }
                // every connection ends within its deadline: stop releases them all
                for w in workers {
                    let _ = w.join();
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

/// The discovery series: every label value comes from a fixed set in `xone_net::disc_meter`.
fn disc(o: &mut String, d: &xone_net::disc_meter::DiscSnapshot) {
    use xone_net::disc_meter::{BUCKETS_US, DIRS, OPS, V4_TYPES, V5_TYPES};
    family(
        o,
        "xone_discv4_messages_total",
        "counter",
        "discv4 packets by direction and type (in: decoded and accepted).",
    );
    for (dir, row) in DIRS.iter().zip(&d.v4) {
        for (ty, n) in V4_TYPES.iter().zip(row) {
            let _ = writeln!(
                o,
                "xone_discv4_messages_total{{dir=\"{dir}\",type=\"{ty}\"}} {n}"
            );
        }
    }
    family(
        o,
        "xone_discv5_messages_total",
        "counter",
        "discv5 messages by direction and type: the ones the node sends and the events it receives.",
    );
    for (dir, row) in DIRS.iter().zip(&d.v5) {
        for (ty, n) in V5_TYPES.iter().zip(row) {
            let _ = writeln!(
                o,
                "xone_discv5_messages_total{{dir=\"{dir}\",type=\"{ty}\"}} {n}"
            );
        }
    }
    family(
        o,
        "xone_discv4_table_op_seconds",
        "histogram",
        "Wall time of one discv4 routing-table operation (lookup, insert, revalidate).",
    );
    for (op, (buckets, count, sum_us)) in OPS.iter().zip(&d.ops) {
        for (b, n) in BUCKETS_US.iter().zip(buckets) {
            let _ = writeln!(
                o,
                "xone_discv4_table_op_seconds_bucket{{op=\"{op}\",le=\"{}.{:06}\"}} {n}",
                b / 1_000_000,
                b % 1_000_000
            );
        }
        let _ = writeln!(
            o,
            "xone_discv4_table_op_seconds_bucket{{op=\"{op}\",le=\"+Inf\"}} {count}\nxone_discv4_table_op_seconds_sum{{op=\"{op}\"}} {}.{:06}\nxone_discv4_table_op_seconds_count{{op=\"{op}\"}} {count}",
            sum_us / 1_000_000,
            sum_us % 1_000_000
        );
    }
}

/// The peer meter series: every label value comes from a fixed set, never a peer identity.
fn p2p(o: &mut String, m: &xone_net::peers::meter::MeterSnapshot) {
    for (name, help, pick) in [
        (
            "xone_p2p_ingress_bytes_total",
            "RLPx frame bytes received per protocol.",
            0usize,
        ),
        (
            "xone_p2p_ingress_messages_total",
            "RLPx messages received per protocol.",
            1,
        ),
        (
            "xone_p2p_egress_bytes_total",
            "RLPx frame bytes sent per protocol.",
            2,
        ),
        (
            "xone_p2p_egress_messages_total",
            "RLPx messages sent per protocol.",
            3,
        ),
    ] {
        family(o, name, "counter", help);
        for (proto, ib, im, eb, em) in &m.traffic {
            let v = [ib, im, eb, em][pick];
            let _ = writeln!(o, "{name}{{protocol=\"{}\"}} {v}", esc(proto));
        }
    }
    family(
        o,
        "xone_p2p_handshakes_total",
        "counter",
        "Peer handshakes by outcome; busy is overload, the others are per-cause failures.",
    );
    for (outcome, n) in &m.handshakes {
        let _ = writeln!(
            o,
            "xone_p2p_handshakes_total{{outcome=\"{}\"}} {n}",
            esc(outcome)
        );
    }
    family(
        o,
        "xone_p2p_disconnects_total",
        "counter",
        "Ended peer sessions by disconnect reason, the side that ended them and the remote client family.",
    );
    for (reason, side, client, n) in &m.disconnects {
        let _ = writeln!(
            o,
            "xone_p2p_disconnects_total{{reason=\"{}\",side=\"{}\",client=\"{}\"}} {n}",
            esc(reason),
            esc(side),
            esc(client)
        );
    }
    family(
        o,
        "xone_p2p_queue_full_total",
        "counter",
        "Messages shed because a per-peer queue was full.",
    );
    let _ = writeln!(
        o,
        "xone_p2p_queue_full_total{{queue=\"outbound\"}} {}",
        m.out_queue_full
    );
    let _ = writeln!(
        o,
        "xone_p2p_queue_full_total{{queue=\"inbound\"}} {}",
        m.in_queue_full
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, sync::atomic::AtomicU64};

    /// Minimal text-format 0.0.4 checker: valid names, TYPE before samples, parseable values,
    /// quoted and escaped label values, counters named `_total`.
    pub(crate) fn check(text: &str) -> Result<Vec<(String, String, f64)>, String> {
        let name_ok = |n: &str| {
            let mut c = n.chars();
            c.next()
                .is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == ':')
                && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == ':')
        };
        let (mut typed, mut out) = (HashSet::new(), vec![]);
        for l in text.lines() {
            if let Some(r) = l.strip_prefix("# TYPE ") {
                let (n, k) = r.split_once(' ').ok_or("bad TYPE")?;
                if !name_ok(n) || !["gauge", "counter", "histogram"].contains(&k) {
                    return Err(format!("bad TYPE line {l}"));
                }
                if k == "counter" && !n.ends_with("_total") {
                    return Err(format!("counter without _total: {n}"));
                }
                typed.insert(n.to_owned());
            } else if l.starts_with("# HELP ") {
            } else if l.starts_with('#') || l.is_empty() {
                return Err(format!("unexpected line {l:?}"));
            } else {
                let (series, v) = l.rsplit_once(' ').ok_or("no value")?;
                let v: f64 = v.parse().map_err(|_| format!("bad value in {l}"))?;
                let (n, labels) = match series.split_once('{') {
                    Some((n, r)) => (n, r.strip_suffix('}').ok_or("unclosed labels")?),
                    None => (series, ""),
                };
                let base = ["_bucket", "_sum", "_count"]
                    .iter()
                    .find_map(|x| n.strip_suffix(x).filter(|b| typed.contains(*b)))
                    .unwrap_or(n);
                if !name_ok(n) || !typed.contains(base) {
                    return Err(format!("sample without TYPE: {n}"));
                }
                if !labels.is_empty() {
                    let (k, val) = labels.split_once('=').ok_or("bad label")?;
                    if !name_ok(k) || !val.starts_with('"') || !val.ends_with('"') || val.len() < 2
                    {
                        return Err(format!("bad label {labels}"));
                    }
                }
                out.push((n.to_owned(), labels.to_owned(), v));
            }
        }
        Ok(out)
    }

    #[test]
    fn stage_checkpoint_gauges_are_stable_and_read_only() {
        let names = ["headers", "bodies", "senders", "execution", "finish"];
        let first = stage_gauges(
            &[
                ("headers", 40),
                ("bodies", 30),
                ("senders", 30),
                ("execution", 20),
                ("finish", 20),
            ],
            40,
        );
        assert_eq!(first.len(), 5);
        for (n, g) in names.iter().zip(&first) {
            assert_eq!(g.0, *n);
        }
        assert_eq!(first[0], ("headers", 40, 0));
        assert_eq!(first[1], ("bodies", 30, 10));
        assert_eq!(first[3], ("execution", 20, 20));
        let later = stage_gauges(
            &[
                ("headers", 50),
                ("bodies", 40),
                ("senders", 40),
                ("execution", 35),
                ("finish", 35),
            ],
            50,
        );
        for (a, b) in first.iter().zip(&later) {
            assert!(b.1 >= a.1, "checkpoints are monotonic: {a:?} -> {b:?}");
        }
        let mut s = snap();
        s.stages = first;
        let o = encode(&s);
        for n in names {
            assert!(
                o.contains(&format!(r#"xone_sync_stage_checkpoint{{stage="{n}"}}"#)),
                "{n} in\n{o}"
            );
            assert!(
                o.contains(&format!(r#"xone_sync_stage_lag{{stage="{n}"}}"#)),
                "{n} lag in\n{o}"
            );
        }
        // no high-cardinality labels
        for bad in ["peer=", "hash=", "block=", "id="] {
            assert!(
                !o.contains(&format!("xone_sync_stage_checkpoint{{{bad}")),
                "{bad}"
            );
            assert!(!o.contains(&format!("xone_sync_stage_lag{{{bad}")), "{bad}");
        }
        // encode does not mutate the snapshot
        assert_eq!(s.stages[0].1, 40);
    }

    /// two ASNs give two series, an uncovered peer is `none`, more than 64 ASNs are cut to
    /// 64 plus `other`, and no map gives no series.
    #[test]
    fn peers_by_asn_is_bounded_and_absent_without_a_map() {
        let two = peers_by_asn([Some(64_512), Some(100), Some(100), None]);
        assert_eq!(
            two,
            vec![
                ("100".to_owned(), 2),
                ("64512".to_owned(), 1),
                ("none".to_owned(), 1)
            ]
        );
        let mut s = snap();
        s.peers_by_asn = Some(two);
        let text = encode(&s);
        check(&text).unwrap();
        assert!(text.contains("xone_peers_by_asn{asn=\"100\"} 2"), "{text}");
        assert!(text.contains("xone_peers_by_asn{asn=\"none\"} 1"));
        // 70 ASNs, the first with 2 peers: 64 series and other with the 6 smallest
        let many = peers_by_asn((0..70u32).map(Some).chain([Some(0)]));
        assert_eq!(many.len(), MAX_ASN_SERIES + 1);
        assert_eq!(many.last(), Some(&("other".to_owned(), 6)));
        assert!(many.contains(&("0".to_owned(), 2)));
        assert!(peers_by_asn([]).is_empty());
        assert!(
            !encode(&snap()).contains("xone_peers_by_asn"),
            "no map, no series"
        );
    }

    fn snap() -> Snapshot {
        Snapshot {
            version: "xone/v0.1.0-abc1234 \"x\"".into(),
            head_number: Some(100),
            head_timestamp: 1000,
            now: 1004,
            peers: 7,
            rpc_in_flight: vec![("c1", 1), ("c2", 2), ("c3", 0)],
            queues: vec![
                QueueStat {
                    id: "Q2",
                    depth: 5,
                    overflow_total: 1,
                },
                QueueStat {
                    id: "Q17",
                    depth: 0,
                    overflow_total: 0,
                },
            ],
            watchdog_lag_ms: 1250,
            ..Default::default()
        }
    }

    /// per-method calls by outcome and a cumulative latency histogram.
    #[test]
    fn storage_and_cache_telemetry_series() {
        let mut s = snap();
        s.db_tables = vec![("HashedAccounts", 7, 8192)];
        s.db_commits = (3, 1_500_000_000, 1_000_000_000);
        s.sync_timing = xone_sync::timing::Splits {
            ns: [0, 0, 2_500_000_000, 0, 0],
            blocks: 9,
            gas: 42,
        };
        s.caches = vec![("signer_recovery", 5, 2)];
        let o = encode(&s);
        for want in [
            "xone_db_table_entries{table=\"HashedAccounts\"} 7",
            "xone_db_table_bytes{table=\"HashedAccounts\"} 8192",
            "xone_db_commits_total 3",
            "xone_db_commit_seconds_total 1.5",
            "xone_db_commit_max_seconds 1",
            "xone_sync_stage_seconds_total{stage=\"commit\"} 2.5",
            "xone_sync_committed_blocks_total 9",
            "xone_sync_committed_gas_total 42",
            "xone_cache_hits_total{cache=\"signer_recovery\"} 5",
            "xone_cache_misses_total{cache=\"signer_recovery\"} 2",
        ] {
            assert!(o.contains(want), "{want} in\n{o}");
        }
    }

    /// the snap series are exported with their types.
    #[test]
    fn snap_progress_series() {
        xone_snap::gauge::add_accounts(1);
        let o = encode(&snap());
        for want in [
            "# TYPE xone_snap_phase gauge",
            "# TYPE xone_snap_accounts_total counter",
            "# TYPE xone_snap_slots_total counter",
            "# TYPE xone_snap_codes_total counter",
            "# TYPE xone_snap_heal_nodes_total counter",
            "# TYPE xone_snap_pivot_number gauge",
            "# TYPE xone_snap_pivot_moves_total counter",
            "# TYPE xone_snap_peers gauge",
            "# TYPE xone_snap_progress_timestamp_seconds gauge",
        ] {
            assert!(o.contains(want), "{want} in\n{o}");
        }
        assert!(!o.contains("xone_snap_accounts_total 0\n"));
    }

    #[test]
    fn rpc_method_series() {
        let mut s = snap();
        let st = xone_rpc::method_stats::MethodStats::default();
        st.record(
            "eth_call",
            std::time::Duration::from_millis(3),
            xone_rpc::method_stats::Outcome::Ok,
        );
        st.record(
            "eth_call",
            std::time::Duration::from_secs(2),
            xone_rpc::method_stats::Outcome::Error,
        );
        s.rpc_methods = st.snapshot();
        s.rpc_unknown_total = 4;
        let out = crate::observe::metrics::encode(&s);
        for want in [
            "xone_rpc_requests_total{method=\"eth_call\",outcome=\"ok\"} 1",
            "xone_rpc_requests_total{method=\"eth_call\",outcome=\"error\"} 1",
            "xone_rpc_requests_total{method=\"eth_call\",outcome=\"limited\"} 0",
            "xone_rpc_unknown_method_total 4",
            "xone_rpc_request_duration_seconds_bucket{method=\"eth_call\",le=\"0.005\"} 1",
            "xone_rpc_request_duration_seconds_bucket{method=\"eth_call\",le=\"5\"} 2",
            "xone_rpc_request_duration_seconds_bucket{method=\"eth_call\",le=\"+Inf\"} 2",
            "xone_rpc_request_duration_seconds_count{method=\"eth_call\"} 2",
        ] {
            assert!(out.contains(want), "{want}\n{out}");
        }
    }

    /// The label sets must not grow with the chain: the head hash is read through
    /// `eth_getBlockByNumber("latest")`, never a metric label.
    #[test]
    fn label_sets_stay_bounded_across_heads() {
        let mut series = std::collections::BTreeSet::new();
        for n in 0..5_000u64 {
            let mut s = snap();
            s.head_number = Some(n);
            s.head_timestamp = n * 2;
            for line in encode(&s).lines().filter(|l| !l.starts_with('#')) {
                let name = line.rsplit_once(' ').map_or(line, |(k, _)| k);
                series.insert(name.to_owned());
            }
        }
        let one = encode(&snap())
            .lines()
            .filter(|l| !l.starts_with('#'))
            .count();
        assert_eq!(series.len(), one);
        assert!(!series.iter().any(|k| k.contains("hash")));
    }

    #[test]
    fn compat_names_follow_geth_and_besu_and_are_off_by_default() {
        assert_eq!(parse_compat("geth, BESU"), Ok(COMPAT_GETH | COMPAT_BESU));
        assert!(parse_compat("nethermind").is_err());
        let s = snap();
        let off = encode(&s);
        assert!(!off.contains("chain_head_block"), "off by default");
        let mut o = String::new();
        compat_series(&mut o, &s, COMPAT_GETH | COMPAT_BESU);
        check(&format!("{off}{o}")).unwrap();
        let head = s.head_number.unwrap();
        for (name, v) in [
            ("chain_head_block", head),
            ("chain_head_header", head),
            ("p2p_peers", s.peers),
            ("txpool_pending", s.txpool_pending),
            ("ethereum_blockchain_height", head),
            ("ethereum_peer_count", s.peers),
        ] {
            assert!(
                o.lines().any(|l| l == format!("{name} {v}")),
                "{name} in {o}"
            );
        }
    }

    #[test]
    fn exposition_parses_and_lists_the_named_metrics() {
        let text = encode(&snap());
        let m = check(&text).unwrap();
        for want in [
            "xone_build_info",
            "xone_head_block_number",
            "xone_head_block_age_seconds",
            "xone_peers",
            "xone_peers_required_block_refused_total",
            "xone_txpool_pending",
            "xone_txpool_queued",
            "xone_txpool_dropped_total",
            "xone_blocks_imported_total",
            "xone_rpc_historical_forward_total",
            "xone_rpc_tx_forward_total",
            "xone_rpc_in_flight",
            "xone_queue_depth",
            "xone_queue_overflow_total",
            "xone_watchdog_lag_seconds",
            "xone_consensus_round",
            "xone_highest_qc_round",
            "xone_timeouts_total",
            "xone_missed_eligible_turns_total",
            "xone_storage_bytes",
        ] {
            assert!(m.iter().any(|(n, _, _)| n == want), "missing {want}");
        }
        let v = |n: &str| m.iter().find(|(x, _, _)| x == n).map(|x| x.2).unwrap();
        assert_eq!(v("xone_head_block_age_seconds"), 4.0);
        assert_eq!(v("xone_watchdog_lag_seconds"), 1.25);
        assert!(text.contains("xone_build_info{version=\"xone/v0.1.0-abc1234 \\\"x\\\"\"} 1"));
        assert!(check("xone_x 1\n").is_err());
        assert!(check("# TYPE a_x counter\na_x 1\n").is_err());
    }

    #[test]
    fn categories_select_families_and_every_family_has_one() {
        let all = encode_all(&Snapshot::default());
        let names = |t: &str| -> Vec<String> {
            t.lines()
                .filter_map(|l| l.strip_prefix("# TYPE "))
                .map(|r| r.split(' ').next().unwrap().to_owned())
                .collect()
        };
        for n in names(&all) {
            assert!(category(&n).is_some(), "{n} has no category");
        }
        let sel = select(&all, parse_categories("p2p, rpc").unwrap());
        check(&sel).unwrap();
        let got = names(&sel);
        assert!(got.contains(&"xone_peers".to_owned()));
        assert!(!got.contains(&"xone_head_block_age_seconds".to_owned()));
        for n in &got {
            assert!([Some(2), Some(4)].contains(&category(n)), "{n} leaked");
        }
        assert_eq!(select(&all, 0x7f), all);
        assert!(parse_categories("p2p,nope").is_err());
    }

    #[test]
    fn built_series_sum_sealed_blocks() {
        let t = Tallies::default();
        let one = Built {
            blocks: 1,
            txs: 3,
            gas: 63_000,
            fees_gwei: 7,
            skipped_gas: 2,
            select_ms: 1500,
            ..Built::default()
        };
        t.built(&one);
        t.built(&one);
        let mut s = snap();
        s.built = t.built_totals();
        let text = encode(&s);
        assert!(check(&text).is_ok(), "{:?}", check(&text));
        assert!(text.contains("xone_built_blocks_total 2\n"));
        assert!(text.contains("xone_built_txs_total 6\n"));
        assert!(text.contains("xone_built_gas_used_total 126000\n"));
        assert!(text.contains("xone_built_skipped_txs_total{reason=\"gas\"} 4\n"));
        assert!(text.contains("xone_built_select_seconds_total 3.000\n"));
    }

    #[test]
    fn peer_meter_series_render_with_fixed_labels() {
        let mut s = snap();
        s.p2p = xone_net::peers::meter::MeterSnapshot {
            traffic: vec![("p2p", 1, 1, 2, 2), ("eth", 300, 3, 400, 4)],
            handshakes: vec![("ok", 5), ("busy", 1)],
            disconnects: vec![
                ("protocol_error", "local", "geth", 2),
                ("quitting", "remote", "other", 1),
            ],
            out_queue_full: 7,
            in_queue_full: 8,
        };
        let text = encode(&s);
        check(&text).unwrap();
        for want in [
            "xone_p2p_ingress_bytes_total{protocol=\"eth\"} 300",
            "xone_p2p_ingress_messages_total{protocol=\"eth\"} 3",
            "xone_p2p_egress_bytes_total{protocol=\"eth\"} 400",
            "xone_p2p_egress_messages_total{protocol=\"p2p\"} 2",
            "xone_p2p_handshakes_total{outcome=\"busy\"} 1",
            "xone_p2p_disconnects_total{reason=\"protocol_error\",side=\"local\",client=\"geth\"} 2",
            "xone_p2p_peer_clients{client=\"xdc\"} 0",
            "xone_p2p_queue_full_total{queue=\"outbound\"} 7",
            "xone_p2p_queue_full_total{queue=\"inbound\"} 8",
        ] {
            assert!(text.contains(want), "missing {want}");
        }
    }

    #[test]
    fn discovery_series_render_with_fixed_labels() {
        let mut s = snap();
        s.disc.v4[0][2] = 3;
        s.disc.v5[1][0] = 4;
        s.disc.ops[1] = ([0, 1, 1, 1, 2, 2, 2, 2], 3, 1_000_740);
        let text = encode(&s);
        check(&text).unwrap();
        for want in [
            "xone_discv4_messages_total{dir=\"in\",type=\"findnode\"} 3",
            "xone_discv4_messages_total{dir=\"out\",type=\"enrresponse\"} 0",
            "xone_discv5_messages_total{dir=\"out\",type=\"findnode\"} 4",
            "xone_discv4_table_op_seconds_bucket{op=\"insert\",le=\"0.000500\"} 1",
            "xone_discv4_table_op_seconds_bucket{op=\"insert\",le=\"+Inf\"} 3",
            "xone_discv4_table_op_seconds_sum{op=\"insert\"} 1.000740",
            "xone_discv4_table_op_seconds_count{op=\"lookup\"} 0",
        ] {
            assert!(text.contains(want), "missing {want}");
        }
    }

    #[test]
    fn readiness_rules() {
        let mut s = snap();
        assert!(s.ready(60));
        s.now = 2000; // stale head
        assert!(!s.ready(60));
        let mut s = snap();
        s.syncing = true;
        assert!(!s.ready(60));
        let mut s = snap();
        s.degraded = true;
        assert!(!s.ready(60));
        let mut s = snap();
        s.head_number = None;
        assert!(!s.ready(60));
        s = snap();
        s.shutting_down = true;
        assert!(!s.ready(60));
    }

    struct Src(AtomicU64, AtomicBool);
    impl MetricsSource for Src {
        fn snapshot(&self) -> Snapshot {
            Snapshot {
                missed_eligible_turns_total: self.0.load(SeqCst),
                syncing: self.1.load(SeqCst),
                ..snap()
            }
        }
    }

    fn get(addr: std::net::SocketAddr, path: &str) -> (String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        let (h, b) = r.split_once("\r\n\r\n").unwrap();
        (h.lines().next().unwrap().to_owned(), b.to_owned())
    }

    #[test]
    fn scrape_missed_turn_and_health_endpoints() {
        let src = Arc::new(Src(AtomicU64::new(0), AtomicBool::new(true)));
        let mut srv = MetricsServer::new(
            MetricsCfg {
                addr: "127.0.0.1".into(),
                port: 0,
                max_head_age_secs: 60,
            },
            src.clone(),
        );
        srv.start().unwrap();
        let a = srv.local_addr().unwrap();
        let missed = |a| {
            let (st, body) = get(a, "/metrics");
            assert!(st.contains("200"));
            check(&body)
                .unwrap()
                .into_iter()
                .find(|(n, _, _)| n == "xone_missed_eligible_turns_total")
                .unwrap()
                .2
        };
        assert_eq!(missed(a), 0.0);
        src.0.fetch_add(1, SeqCst); // a simulated miss
        assert_eq!(missed(a), 1.0);
        assert!(get(a, "/readyz").0.contains("503")); // syncing
        src.1.store(false, SeqCst);
        assert!(get(a, "/readyz").0.contains("200")); // at tip
        assert!(get(a, "/livez").0.contains("200"));
        assert!(get(a, "/nope").0.contains("404"));
        srv.stop();
    }

    #[test]
    fn a_stalled_scrape_does_not_block_readiness() {
        let src = Arc::new(Src(AtomicU64::new(0), AtomicBool::new(false)));
        let mut srv = MetricsServer::new(
            MetricsCfg {
                addr: "127.0.0.1".into(),
                port: 0,
                max_head_age_secs: 60,
            },
            src,
        );
        srv.start().unwrap();
        let a = srv.local_addr().unwrap();
        // a client that connects and sends half a request line, then nothing
        let mut stalled = TcpStream::connect(a).unwrap();
        write!(stalled, "GET /met").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let t = std::time::Instant::now();
        assert!(get(a, "/readyz").0.contains("200"));
        assert!(get(a, "/livez").0.contains("200"));
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        // beyond the bound, a connection gets a quick 503 instead of waiting
        let held: Vec<TcpStream> = (0..MAX_CONCURRENT)
            .map(|_| TcpStream::connect(a).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        assert!(get(a, "/livez").0.contains("503"));
        drop(held);
        drop(stalled);
        // stop joins every connection within its deadline
        let t = std::time::Instant::now();
        srv.stop();
        assert!(t.elapsed() < REQUEST_DEADLINE + Duration::from_secs(1));
    }

    /// jemalloc series only with allocator counters.
    #[test]
    fn jemalloc_series_follow_the_allocator_hook() {
        let mut s = snap();
        assert!(!encode(&s).contains("xone_jemalloc_"), "system allocator");
        s.process.alloc = Some(xone_rpc::memstats::AllocStats {
            allocated: 10,
            active: 20,
            metadata: 3,
            mapped: 40,
            resident: 30,
            retained: 5,
        });
        let t = encode(&s);
        for (name, v) in [
            ("allocated", 10),
            ("active", 20),
            ("metadata", 3),
            ("mapped", 40),
            ("resident", 30),
            ("retained", 5),
        ] {
            assert!(t.contains(&format!("# TYPE xone_jemalloc_{name}_bytes gauge")));
            assert!(t.contains(&format!("xone_jemalloc_{name}_bytes {v}\n")));
        }
    }

    #[test]
    fn process_series_are_exposed_and_unavailable_ones_omitted() {
        let mut s = snap();
        assert!(
            !encode(&s).contains("process_"),
            "nothing sampled, nothing sent"
        );
        s.process = super::super::process::ProcessStats {
            cpu_seconds: Some(1.5),
            resident_bytes: Some(4096),
            open_fds: Some(7),
            ..Default::default()
        };
        let text = encode(&s);
        let m = check(&text).unwrap();
        let v = |n: &str| m.iter().find(|(x, _, _)| x == n).map(|x| x.2);
        assert_eq!(v("process_cpu_seconds_total"), Some(1.5));
        assert_eq!(v("process_resident_memory_bytes"), Some(4096.0));
        assert_eq!(v("process_open_fds"), Some(7.0));
        assert_eq!(v("xone_cgroup_memory_limit_bytes"), None);
    }

    #[test]
    fn written_stages_drops_stages_that_never_ran() {
        let g = stage_gauges(&[("headers", 0), ("execution", 9), ("finish", 0)], 9);
        assert_eq!(written_stages(g), vec![("execution", 9, 0)]);
        let z = stage_gauges(&[("headers", 0), ("execution", 0)], 0);
        assert_eq!(written_stages(z.clone()), z);
    }
}

#[cfg(test)]
mod readiness_reasons {
    use super::Snapshot;

    /// the default 180 s limit is above one V2 timeoutPeriod (60 s), so a 61 s head is ready.
    #[test]
    fn default_readyz_age_allows_one_timeout_round() {
        let fresh = Snapshot {
            head_number: Some(5),
            head_timestamp: 100,
            now: 100,
            ..Default::default()
        };
        let at = |age: u64| Snapshot {
            now: 100 + age,
            ..fresh.clone()
        };
        assert!(at(61).ready(180), "61 s must be ready at the 180 s default");
        assert!(at(61).not_ready_reasons(180).is_empty());
        assert!(
            !at(181).ready(180),
            "181 s must be stale at the 180 s default"
        );
        assert_eq!(at(181).not_ready_reasons(180), vec!["stale_head"]);
    }

    #[test]
    fn each_predicate_has_a_stable_reason_and_causes_combine() {
        let fresh = Snapshot {
            head_number: Some(5),
            head_timestamp: 100,
            now: 100,
            ..Default::default()
        };
        assert!(fresh.ready(30) && fresh.not_ready_reasons(30).is_empty());
        let r = |s: Snapshot| (s.ready(30), s.not_ready_reasons(30));
        assert_eq!(r(Snapshot::default()), (false, vec!["no_head"]));
        assert_eq!(
            r(Snapshot {
                now: 200,
                ..fresh.clone()
            }),
            (false, vec!["stale_head"])
        );
        assert_eq!(
            r(Snapshot {
                syncing: true,
                ..fresh.clone()
            }),
            (false, vec!["syncing"])
        );
        assert_eq!(
            r(Snapshot {
                no_peers: true,
                ..fresh.clone()
            }),
            (false, vec!["no_peers"])
        );
        assert_eq!(
            r(Snapshot {
                degraded: true,
                ..fresh.clone()
            }),
            (false, vec!["degraded"])
        );
        assert_eq!(
            r(Snapshot {
                shutting_down: true,
                ..fresh.clone()
            }),
            (false, vec!["shutting_down"])
        );
        // an operator pause is its own cause
        assert_eq!(
            r(Snapshot {
                paused: true,
                ..fresh.clone()
            }),
            (false, vec!["paused"])
        );
        // one snapshot, two causes
        assert_eq!(
            r(Snapshot {
                syncing: true,
                shutting_down: true,
                ..fresh
            }),
            (false, vec!["syncing", "shutting_down"])
        );
    }

    #[test]
    fn engine_and_import_families_are_exported() {
        let t = crate::observe::metrics::EngineTallies::default();
        t.new_payload(0, 1);
        t.new_payload(0, 1);
        t.new_payload(2, 1);
        t.forkchoice(0, 1_000);
        t.forkchoice(4, 1_010);
        let im = crate::observe::metrics::ImportTallies::default();
        im.block(21_000, std::time::Duration::from_millis(120));
        im.block(9_000, std::time::Duration::from_millis(3));
        // a block of two legacy (one failed) and one dynamic-fee receipt
        let rc = |ty: u8, ok: bool| {
            let r = xone_consensus::verify::Receipt {
                tx_type: ty,
                post_state_or_status: if ok {
                    vec![1].into()
                } else {
                    Default::default()
                },
                cumulative_gas_used: 21_000,
                logs: vec![],
                frame: None,
            };
            alloy_primitives::Bytes::from(r.encode_consensus())
        };
        im.receipts(&[rc(0, true), rc(0, false), rc(2, true)]);
        let s = Snapshot {
            now: 1_012,
            engine: crate::observe::metrics::EngineCounts {
                get_blobs: (5, 2),
                ..t.snapshot()
            },
            import: im.snapshot(),
            witness: crate::observe::metrics::WitnessCounts {
                hits: 4,
                disk_hits: 2,
                misses: 1,
                buckets: [0, 1, 1, 1, 1, 1, 1, 1, 1],
                count: 1,
                sum_ms: 75,
                evicted: 0,
            },
            shadow: crate::observe::metrics::ShadowCounts {
                blocks: 7,
                findings: [0, 2, 0, 0, 0, 1],
                expected: 3,
                skipped: 1,
                stopped: 0,
                ..Default::default()
            },
            ..Snapshot::default()
        };
        let out = crate::observe::metrics::encode(&s);
        for want in [
            "xone_engine_new_payload_total{status=\"valid\"} 2",
            "xone_engine_new_payload_total{status=\"syncing\"} 1",
            "xone_engine_new_payload_total{status=\"invalid\"} 0",
            "xone_engine_forkchoice_updated_total{status=\"error\"} 1",
            "xone_engine_forkchoice_age_seconds 2",
            "xone_engine_get_blobs_total{result=\"hit\"} 5",
            "xone_engine_get_blobs_total{result=\"miss\"} 2",
            "xone_gas_imported_total 30000",
            "xone_txs_executed_total{type=\"legacy\",status=\"success\"} 1",
            "xone_txs_executed_total{type=\"legacy\",status=\"failed\"} 1",
            "xone_txs_executed_total{type=\"dynamic_fee\",status=\"success\"} 1",
            "xone_txs_executed_total{type=\"blob\",status=\"failed\"} 0",
            "xone_block_import_seconds_bucket{le=\"0.005\"} 1\n",
            "xone_block_import_seconds_bucket{le=\"0.010\"} 1\n",
            "xone_block_import_seconds_bucket{le=\"0.020\"} 1\n",
            "xone_block_import_seconds_bucket{le=\"0.050\"} 1\n",
            "xone_block_import_seconds_bucket{le=\"0.100\"} 1\n",
            "xone_block_import_seconds_bucket{le=\"0.250\"} 2\n",
            "xone_block_import_seconds_bucket{le=\"16.000\"} 2\n",
            "xone_block_import_seconds_bucket{le=\"+Inf\"} 2\n",
            "xone_block_import_seconds_sum 0.123000\n",
            "# TYPE xone_block_import_seconds histogram",
            "xone_shadow_blocks_total 7",
            "xone_shadow_findings_total{kind=\"status\"} 2",
            "xone_shadow_findings_total{kind=\"state\"} 1",
            "xone_shadow_findings_total{kind=\"halt\"} 0",
            "xone_shadow_expected_total 3",
            "xone_shadow_skipped_total 1",
            "xone_shadow_stopped 0",
            "xone_witness_cache_hits_total 4",
            "xone_witness_store_hits_total 2",
            "xone_witness_cache_misses_total 1",
            "xone_witness_record_seconds_bucket{le=\"0.050\"} 0",
            "xone_witness_record_seconds_bucket{le=\"0.100\"} 1",
            "xone_witness_record_seconds_sum 0.075",
            "xone_witness_record_seconds_count 1",
            "# TYPE xone_witness_record_seconds histogram",
        ] {
            assert!(out.contains(want), "missing {want}");
        }
        // the bounds are in order and keep the old ones; the witness histogram is unchanged
        let bounds: Vec<_> = out
            .lines()
            .filter_map(|l| l.strip_prefix("xone_block_import_seconds_bucket{le=\""))
            .filter_map(|l| l.split('"').next())
            .collect();
        assert_eq!(
            bounds,
            [
                "0.005", "0.010", "0.020", "0.050", "0.100", "0.250", "0.500", "1.000", "2.000",
                "4.000", "8.000", "16.000", "+Inf"
            ]
        );
        assert_eq!(
            out.lines()
                .filter(|l| l.starts_with("xone_witness_record_seconds_bucket{"))
                .count(),
            10
        );
        // before the first forkchoiceUpdated the age is declared but has no sample
        let empty = crate::observe::metrics::encode(&crate::observe::metrics::Snapshot::default());
        assert!(empty.contains("# TYPE xone_engine_forkchoice_age_seconds gauge"));
        assert!(!empty.contains("xone_engine_forkchoice_age_seconds 0"));
    }

    /// A bound is compared in microseconds: exactly 5 ms is in the 5 ms bucket, 5.001 ms and
    /// 5.9 ms are not (whole milliseconds would have put both in it), and the sum keeps the
    /// microseconds.
    #[test]
    fn import_buckets_compare_microseconds() {
        use std::time::Duration;
        let im = crate::observe::metrics::ImportTallies::default();
        im.block(0, Duration::from_millis(5));
        im.block(0, Duration::from_micros(5_001));
        im.block(0, Duration::from_micros(5_900));
        im.block(0, Duration::from_micros(19_999));
        im.block(0, Duration::from_secs(20));
        let c = im.snapshot();
        assert_eq!(c.buckets, [1, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4]);
        assert_eq!(c.count, 5);
        assert_eq!(c.sum_us, 5_000 + 5_001 + 5_900 + 19_999 + 20_000_000);
    }

    /// The per-block gauges follow the last block, the import gas counter sums every block, and
    /// all four parity series are in the scrape with those values.
    #[test]
    fn last_block_gauges_and_import_gas_are_exported() {
        use std::time::Duration;
        let im = crate::observe::metrics::ImportTallies::default();
        let empty = crate::observe::metrics::encode(&crate::observe::metrics::Snapshot {
            import: im.snapshot(),
            ..Default::default()
        });
        for want in [
            "# TYPE xone_block_gas_used gauge\nxone_block_gas_used 0\n",
            "# TYPE xone_block_import_last_seconds gauge\nxone_block_import_last_seconds 0.000000\n",
            "# TYPE xone_block_import_gas_total counter\nxone_block_import_gas_total 0\n",
        ] {
            assert!(empty.contains(want), "missing {want}");
        }
        // no head yet: the received time has no series
        assert!(!empty.contains("xone_head_block_received_timestamp_seconds"));

        im.block(21_000, Duration::from_micros(4_500));
        im.block(1_234_567, Duration::from_micros(12_345));
        let h = alloy_primitives::B256::repeat_byte(7);
        im.seen(h, 1_764_560_000_250);
        im.head(h, 1_764_560_000_900);
        let out = crate::observe::metrics::encode(&crate::observe::metrics::Snapshot {
            import: im.snapshot(),
            ..Default::default()
        });
        for want in [
            "xone_block_gas_used 1234567\n",
            "xone_block_import_last_seconds 0.012345\n",
            "xone_block_import_gas_total 1255567\n",
            "xone_gas_imported_total 1255567\n",
            "xone_block_import_seconds_count 2\n",
            "# TYPE xone_head_block_received_timestamp_seconds gauge\nxone_head_block_received_timestamp_seconds 1764560000.250\n",
        ] {
            assert!(out.contains(want), "missing {want}");
        }
        // every new family has a category, so --metrics.categories chain keeps them and p2p drops them
        for name in [
            "xone_block_gas_used",
            "xone_block_import_last_seconds",
            "xone_block_import_gas_total",
            "xone_head_block_received_timestamp_seconds",
        ] {
            assert_eq!(super::category(name), Some(0), "{name}");
        }
    }

    /// The block access lists kept with imported blocks are counted by size, accounts and slots.
    #[test]
    fn bal_families_render_after_a_list_is_recorded() {
        let a = |n: u8| alloy_primitives::Address::repeat_byte(n);
        let k = |n: u64| {
            alloy_primitives::B256::from(alloy_primitives::U256::from(n).to_be_bytes::<32>())
        };
        let mut b = xone_executor::Bal::default();
        b.balance(1, a(1), alloy_primitives::U256::from(50));
        b.storage_write(1, a(2), k(1), k(9));
        b.storage_read(a(4), k(5));
        let raw = b.encode();
        xone_executor::record_bal(&raw);
        xone_executor::record_bal(&[0xff]); // not a list: not counted
        let out = crate::observe::metrics::encode(&crate::observe::metrics::Snapshot {
            bal: crate::observe::metrics::BalCounts::now(),
            ..Default::default()
        });
        // other tests may record too: the global is at least this list
        for name in [
            "xone_bal_size_bytes_count",
            "xone_bal_accounts_total",
            "xone_bal_storage_slots_total",
        ] {
            let v: u64 = out
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            assert!(v >= 1, "{name} {v}");
        }
        assert!(out.contains("xone_bal_size_bytes_bucket{le=\"1024\"}"));
        for name in [
            "xone_bal_size_bytes",
            "xone_bal_accounts_total",
            "xone_bal_storage_slots_total",
        ] {
            assert_eq!(super::category(name), Some(0), "{name}");
        }
    }

    /// The received time of a head is its first arrival: a later announcement of the same block
    /// does not move it, a head no one announced takes its import time, and the memory is bounded.
    #[test]
    fn head_received_is_the_first_arrival() {
        use alloy_primitives::B256;
        let im = crate::observe::metrics::ImportTallies::default();
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        im.seen(a, 1_000);
        im.seen(a, 2_000); // a second peer, later: ignored
        im.head(a, 3_000);
        assert_eq!(im.snapshot().head_received_ms, 1_000);
        im.head(b, 4_000); // never announced (downloaded or sealed here)
        assert_eq!(im.snapshot().head_received_ms, 4_000);
        for i in 0..(crate::observe::metrics::SEEN_CAP as u64 + 10) {
            let mut x = [0u8; 32];
            x[..8].copy_from_slice(&i.to_be_bytes());
            x[31] = 0xff;
            im.seen(B256::from(x), 5_000 + i);
        }
        assert_eq!(
            im.seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            crate::observe::metrics::SEEN_CAP
        );
        // `a` was pushed out: becoming the head again now takes the head time
        im.head(a, 9_000);
        assert_eq!(im.snapshot().head_received_ms, 9_000);
    }
}
