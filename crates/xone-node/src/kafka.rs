//! Chain-data exporter: stream blocks, receipts, logs and traces to a Kafka-like
//! broker (#232). Import never waits on the broker: records go through a bounded
//! try-send queue, a worker delivers them, and a checkpoint file records the last
//! acknowledged block (key, number and hash), written once per block. At start the node reads it
//! and exports the blocks after it before live blocks ([`resume_point`], [`Exporter::backfill`]),
//! so a restart is at-least-once (consumers dedupe on the key) (#1615).
//! A reorg is exported as revert records for the removed blocks, then the new branch.

use std::{
    fs,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde::{Deserialize, Serialize};

pub const RECORD_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Block,
    Receipts,
    Logs,
    Traces,
    Revert,
}

/// One exported record. `key` is the at-least-once dedupe key (`{kind}:{hash}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub v: u32,
    pub kind: Kind,
    pub key: String,
    pub number: u64,
    pub hash: String,
    pub parent: Option<String>,
    pub payload: serde_json::Value,
}

impl Record {
    pub fn new(
        kind: Kind,
        number: u64,
        hash: &str,
        parent: Option<&str>,
        payload: serde_json::Value,
    ) -> Self {
        let tag = match kind {
            Kind::Block => "block",
            Kind::Receipts => "receipts",
            Kind::Logs => "logs",
            Kind::Traces => "traces",
            Kind::Revert => "revert",
        };
        Self {
            v: RECORD_VERSION,
            kind,
            key: format!("{tag}:{hash}"),
            number,
            hash: hash.to_owned(),
            parent: parent.map(str::to_owned),
            payload,
        }
    }
}

/// A committed canonical block the exporter should stream.
#[derive(Debug, Clone)]
pub struct BlockExport {
    pub number: u64,
    pub hash: String,
    pub parent: String,
    pub receipts: serde_json::Value,
    pub logs: serde_json::Value,
    pub traces: serde_json::Value,
}

/// Where records go. The worker thread calls [`Broker::send`]; import never does.
pub trait Broker: Send + 'static {
    fn send(&mut self, rec: &Record) -> Result<(), String>;
}

/// In-memory broker used by tests and as a stand-in when a real Kafka client is not configured.
#[derive(Clone, Default)]
pub struct MemoryBroker {
    inner: Arc<Mutex<MemoryState>>,
}

#[derive(Default)]
struct MemoryState {
    records: Vec<Record>,
    down: bool,
}

impl MemoryBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn down(&self) {
        self.inner.lock().expect("broker").down = true;
    }

    pub fn up(&self) {
        self.inner.lock().expect("broker").down = false;
    }

    pub fn records(&self) -> Vec<Record> {
        self.inner.lock().expect("broker").records.clone()
    }

    /// Unique keys in first-seen order (dedupe).
    pub fn unique_keys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in self.records() {
            if seen.insert(r.key.clone()) {
                out.push(r.key);
            }
        }
        out
    }
}

impl Broker for MemoryBroker {
    fn send(&mut self, rec: &Record) -> Result<(), String> {
        let mut g = self.inner.lock().expect("broker");
        if g.down {
            return Err("broker down".into());
        }
        g.records.push(rec.clone());
        Ok(())
    }
}

/// Non-blocking exporter. `ingest_*` never waits on the broker.
pub struct Exporter {
    tx: SyncSender<Msg>,
    worker: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    queued: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    acked: Arc<AtomicU64>,
    saturated: Arc<AtomicBool>,
    /// Records in the queue, not yet taken by the worker (#1568).
    pending: Arc<AtomicU64>,
    bound: u64,
    /// First and last block dropped since the export started to drop; `u64::MAX` when none.
    first_drop: AtomicU64,
    last_drop: AtomicU64,
}

enum Msg {
    Rec(Record),
    Stop,
}

impl Exporter {
    pub fn start(broker: impl Broker, checkpoint: Option<PathBuf>, bound: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel(bound.max(1));
        let stop = Arc::new(AtomicBool::new(false));
        let queued = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let acked = Arc::new(AtomicU64::new(0));
        let saturated = Arc::new(AtomicBool::new(false));
        let stop_w = stop.clone();
        let acked_w = acked.clone();
        let pending = Arc::new(AtomicU64::new(0));
        let pending_w = pending.clone();
        let worker = thread::Builder::new()
            .name("xone-kafka-export".into())
            .spawn(move || worker_loop(rx, broker, checkpoint, stop_w, acked_w, pending_w))
            .expect("export worker");
        Self {
            tx,
            worker: Some(worker),
            stop,
            queued,
            dropped,
            acked,
            saturated,
            pending,
            bound: u64::try_from(bound.max(1)).unwrap_or(u64::MAX),
            first_drop: AtomicU64::new(u64::MAX),
            last_drop: AtomicU64::new(u64::MAX),
        }
    }

    /// Enqueue the block, receipts, logs and traces for a committed block. Never blocks.
    /// When the queue is full (broker down), the block is dropped whole after two atomic loads, so
    /// import cost stays close to the exporter being off. The export resumes once the worker has
    /// drained the queue to half its bound (#1568).
    pub fn commit(&self, b: &BlockExport) {
        let pending = self.pending.load(Ordering::Relaxed);
        if self.saturated.load(Ordering::Relaxed) {
            if pending > self.bound / 2 {
                self.drop_block(b.number);
                return;
            }
            self.saturated.store(false, Ordering::Relaxed);
            let first = self.first_drop.swap(u64::MAX, Ordering::Relaxed);
            let last = self.last_drop.swap(u64::MAX, Ordering::Relaxed);
            eprintln!(
                "kafka export: queue drained, export resumes at block {}; blocks {first}..={last} were not exported",
                b.number
            );
        }
        // a block is four records: all of them or none (#1568)
        if pending.saturating_add(4) > self.bound {
            self.saturated.store(true, Ordering::Relaxed);
            eprintln!(
                "kafka export: queue full ({} records), dropping blocks from {}",
                self.bound, b.number
            );
            self.drop_block(b.number);
            return;
        }
        let recs = [
            Record::new(
                Kind::Block,
                b.number,
                &b.hash,
                Some(&b.parent),
                serde_json::json!({"number": b.number}),
            ),
            Record::new(
                Kind::Receipts,
                b.number,
                &b.hash,
                Some(&b.parent),
                b.receipts.clone(),
            ),
            Record::new(
                Kind::Logs,
                b.number,
                &b.hash,
                Some(&b.parent),
                b.logs.clone(),
            ),
            Record::new(
                Kind::Traces,
                b.number,
                &b.hash,
                Some(&b.parent),
                b.traces.clone(),
            ),
        ];
        for r in recs {
            self.push(r);
        }
    }

    /// Enqueue a revert record for a block that left the canonical chain. Must be called
    /// for each removed block (high to low) before commits of the new branch.
    pub fn revert(&self, number: u64, hash: &str) {
        self.push(Record::new(
            Kind::Revert,
            number,
            hash,
            None,
            serde_json::json!({"number": number}),
        ));
    }

    fn drop_block(&self, number: u64) {
        self.dropped.fetch_add(4, Ordering::Relaxed);
        let _ = self.first_drop.compare_exchange(
            u64::MAX,
            number,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        self.last_drop.store(number, Ordering::Relaxed);
    }

    fn push(&self, r: Record) {
        self.queued.fetch_add(1, Ordering::Relaxed);
        // counted before the send so the worker never takes a record not yet counted
        self.pending.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(Msg::Rec(r)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.pending.fetch_sub(1, Ordering::Relaxed);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                self.saturated.store(true, Ordering::Relaxed);
            }
        }
    }

    pub fn queued(&self) -> u64 {
        self.queued.load(Ordering::Relaxed)
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    pub fn acked(&self) -> u64 {
        self.acked.load(Ordering::Relaxed)
    }

    /// Wait until the worker has acknowledged `n` records or `timeout` elapses.
    pub fn wait_acked(&self, n: u64, timeout: Duration) -> bool {
        let t0 = std::time::Instant::now();
        while self.acked() < n {
            if t0.elapsed() > timeout {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Msg::Stop);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        self.stop();
    }
}

fn worker_loop(
    rx: mpsc::Receiver<Msg>,
    mut broker: impl Broker,
    checkpoint: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    acked: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
) {
    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Msg::Stop) => break,
            Ok(Msg::Rec(r)) => {
                pending.fetch_sub(1, Ordering::Relaxed);
                // Retry until the broker accepts or we are asked to stop: at-least-once.
                loop {
                    match broker.send(&r) {
                        Ok(()) => {
                            acked.fetch_add(1, Ordering::Relaxed);
                            // once per block: after its last record, or a revert (#1615)
                            if matches!(r.kind, Kind::Traces | Kind::Revert) {
                                if let Some(p) = checkpoint.as_ref() {
                                    if let Err(e) = write_checkpoint(p, &r) {
                                        eprintln!("kafka export: checkpoint {}: {e}", p.display());
                                    }
                                }
                            }
                            break;
                        }
                        Err(_) => {
                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// The last acknowledged block of the export (#1615). `number` and `hash` are absent in a file
/// written before they were recorded (version 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub key: String,
    #[serde(default)]
    pub number: Option<u64>,
    #[serde(default)]
    pub hash: Option<String>,
    /// The record was a revert of `number`: the consumer's chain ends below it.
    #[serde(default)]
    pub reverted: bool,
}

fn write_checkpoint(path: &Path, r: &Record) -> Result<(), String> {
    let ck = Checkpoint {
        key: r.key.clone(),
        number: Some(r.number),
        hash: Some(r.hash.clone()),
        reverted: r.kind == Kind::Revert,
    };
    let mut v = serde_json::to_value(&ck).map_err(|e| e.to_string())?;
    v["v"] = serde_json::json!(2);
    if let Some(d) = path.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(format!("{v}\n").as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::File::open(d)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn read_checkpoint(path: &Path) -> Result<Option<Checkpoint>, String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(s) => serde_json::from_str(&s)
            .map(Some)
            .map_err(|e| e.to_string()),
    }
}

/// Where the export resumes after a restart (#1615).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resume {
    /// A checkpointed block that left the canonical chain while the node was off: revert it first.
    pub revert: Option<(u64, String)>,
    /// The first canonical block to export.
    pub from: u64,
}

/// The resume point of `ck` on the canonical chain (`canonical(n)` is the hash of block `n`).
/// `None` when the checkpoint has no block number (an old file): nothing can be replayed.
pub fn resume_point(ck: &Checkpoint, canonical: impl Fn(u64) -> Option<String>) -> Option<Resume> {
    let n = ck.number?;
    if ck.reverted {
        return Some(Resume {
            revert: None,
            from: n,
        });
    }
    let hash = ck.hash.as_deref()?;
    let on_chain = canonical(n).is_some_and(|h| h.eq_ignore_ascii_case(hash));
    Some(if on_chain {
        Resume {
            revert: None,
            from: n.saturating_add(1),
        }
    } else {
        // the checkpointed block was reorged out: revert it, then export the canonical block there
        Resume {
            revert: Some((n, hash.to_owned())),
            from: n,
        }
    })
}

impl Exporter {
    /// Records in the queue, not yet taken by the worker.
    pub fn pending(&self) -> u64 {
        self.pending.load(Ordering::Relaxed)
    }

    /// Export the blocks a restart missed (#1615), in order and before live blocks: wait for queue
    /// room instead of dropping. `stall` bounds the wait for a broker that takes nothing; then the
    /// rest is left unexported and logged. Returns the number of blocks queued.
    pub fn backfill(
        &self,
        resume: &Resume,
        to: u64,
        block: impl Fn(u64) -> Option<BlockExport>,
        stall: Duration,
    ) -> u64 {
        if let Some((n, h)) = &resume.revert {
            self.revert(*n, h);
        }
        let mut done = 0u64;
        for n in resume.from..=to {
            let t0 = std::time::Instant::now();
            while self.pending().saturating_add(4) > self.bound / 2 {
                if t0.elapsed() > stall {
                    eprintln!(
                        "kafka export: the broker took nothing for {} s; blocks {n}..={to} were not exported",
                        stall.as_secs()
                    );
                    return done;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let Some(b) = block(n) else {
                eprintln!(
                    "kafka export: block {n} is not in the store; blocks {n}..={to} were not exported"
                );
                return done;
            };
            self.commit(&b);
            done += 1;
            if done.is_multiple_of(1000) {
                eprintln!("kafka export: resumed {done} blocks, at {n} of {to}");
            }
        }
        done
    }
}

#[cfg(test)]
fn dummy(n: u64) -> BlockExport {
    let hash = format!("0x{n:064x}");
    let parent = if n == 0 {
        format!("0x{:064x}", 0)
    } else {
        format!("0x{:064x}", n - 1)
    };
    BlockExport {
        number: n,
        hash,
        parent,
        receipts: serde_json::json!([{"status": "0x1"}]),
        logs: serde_json::json!([]),
        traces: serde_json::json!([]),
    }
}

/// Parse a comma-separated `host:port` list. Credentials and URL userinfo are refused.
pub fn parse_brokers(s: &str) -> Result<Vec<(String, u16)>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("a host:port list".into());
    }
    if s.contains('@') || s.contains("://") {
        return Err("credentials and URL userinfo are refused; use host:port".into());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (host, port) = part
            .rsplit_once(':')
            .ok_or_else(|| format!("{part} is not host:port"))?;
        if host.is_empty() {
            return Err(format!("{part} is not host:port"));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| format!("{part} is not host:port"))?;
        out.push((host.to_owned(), port));
    }
    if out.is_empty() {
        return Err("a host:port list".into());
    }
    Ok(out)
}

/// Kafka Produce client (v3, record-batch magic 2). Connects lazily; a failed send
/// drops the socket so the exporter worker can retry without blocking import.
/// Produce v0 (magic 0) is refused by Kafka 4.x (KIP-896, #1148).
pub struct KafkaBroker {
    brokers: Vec<(String, u16)>,
    topic: String,
    sock: Option<TcpStream>,
    corr: i32,
}

impl KafkaBroker {
    pub fn new(brokers: &str, topic: String) -> Result<Self, String> {
        if topic.is_empty() {
            return Err("a non-empty topic name".into());
        }
        Ok(Self {
            brokers: parse_brokers(brokers)?,
            topic,
            sock: None,
            corr: 0,
        })
    }

    fn connect(&mut self) -> Result<&mut TcpStream, String> {
        if self.sock.is_none() {
            self.sock = Some(self.open()?);
        }
        self.sock
            .as_mut()
            .ok_or_else(|| "no connection".to_string())
    }

    /// A new connection to the first broker that answers.
    fn open(&self) -> Result<TcpStream, String> {
        let mut last = "no brokers".to_string();
        for (host, port) in &self.brokers {
            let addr = match (host.as_str(), *port)
                .to_socket_addrs()
                .map_err(|e| e.to_string())
            {
                Ok(mut i) => match i.next() {
                    Some(a) => a,
                    None => {
                        last = format!("{host}:{port} did not resolve");
                        continue;
                    }
                },
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    return Ok(s);
                }
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }
}

impl Broker for KafkaBroker {
    fn send(&mut self, rec: &Record) -> Result<(), String> {
        let value = serde_json::to_vec(rec).map_err(|e| e.to_string())?;
        self.corr = self.corr.wrapping_add(1);
        let req = produce_v3(self.corr, &self.topic, rec.key.as_bytes(), &value);
        let sock = self.connect()?;
        if let Err(e) = sock.write_all(&req) {
            self.sock = None;
            return Err(e.to_string());
        }
        let mut sz = [0u8; 4];
        if let Err(e) = sock.read_exact(&mut sz) {
            self.sock = None;
            return Err(e.to_string());
        }
        let n = i32::from_be_bytes(sz);
        if !(0..=1_000_000).contains(&n) {
            self.sock = None;
            return Err(format!("kafka response length {n}"));
        }
        let mut body = vec![0u8; n as usize];
        if let Err(e) = sock.read_exact(&mut body) {
            self.sock = None;
            return Err(e.to_string());
        }
        produce_error(&body)
    }
}

/// CRC-32C (Castagnoli) of `data`, the checksum of a Kafka record batch (magic 2).
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Zig-zag varint (Kafka record fields).
fn put_varint(buf: &mut Vec<u8>, v: i64) {
    let mut u = ((v << 1) ^ (v >> 63)) as u64;
    loop {
        if u < 0x80 {
            buf.push(u as u8);
            return;
        }
        buf.push(((u as u8) & 0x7f) | 0x80);
        u >>= 7;
    }
}

fn put_nullable_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => put_i16(buf, -1),
        Some(s) => put_str(buf, s),
    }
}

fn record_v2(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.push(0u8); // attributes
    put_varint(&mut inner, 0); // timestamp delta
    put_varint(&mut inner, 0); // offset delta
    put_varint(&mut inner, i64::try_from(key.len()).unwrap_or(i64::MAX));
    inner.extend_from_slice(key);
    put_varint(&mut inner, i64::try_from(value.len()).unwrap_or(i64::MAX));
    inner.extend_from_slice(value);
    put_varint(&mut inner, 0); // headers
    let mut rec = Vec::new();
    put_varint(&mut rec, i64::try_from(inner.len()).unwrap_or(i64::MAX));
    rec.extend_from_slice(&inner);
    rec
}

/// One-record batch, magic 2, no compression or transactions.
fn record_batch(key: &[u8], value: &[u8], ts: i64) -> Vec<u8> {
    let rec = record_v2(key, value);
    let mut after_crc = Vec::new();
    put_i16(&mut after_crc, 0); // attributes
    put_i32(&mut after_crc, 0); // lastOffsetDelta
    put_i64(&mut after_crc, ts);
    put_i64(&mut after_crc, ts);
    put_i64(&mut after_crc, -1); // producerId
    put_i16(&mut after_crc, -1);
    put_i32(&mut after_crc, -1); // baseSequence
    put_i32(&mut after_crc, 1); // record count
    after_crc.extend_from_slice(&rec);
    let crc = crc32c(&after_crc);
    let mut from_epoch = Vec::new();
    put_i32(&mut from_epoch, -1); // partitionLeaderEpoch
    from_epoch.push(2u8); // magic
    from_epoch.extend_from_slice(&crc.to_be_bytes());
    from_epoch.extend_from_slice(&after_crc);
    let mut batch = Vec::new();
    put_i64(&mut batch, 0); // baseOffset
    put_i32(
        &mut batch,
        i32::try_from(from_epoch.len()).unwrap_or(i32::MAX),
    );
    batch.extend_from_slice(&from_epoch);
    batch
}

fn put_i16(buf: &mut Vec<u8>, v: i16) {
    buf.extend_from_slice(&v.to_be_bytes());
}
fn put_i32(buf: &mut Vec<u8>, v: i32) {
    buf.extend_from_slice(&v.to_be_bytes());
}
fn put_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_be_bytes());
}
fn put_str(buf: &mut Vec<u8>, s: &str) {
    put_i16(buf, i16::try_from(s.len()).unwrap_or(i16::MAX));
    buf.extend_from_slice(s.as_bytes());
}
/// Produce request v3, one record-batch on partition 0, acks=1, no transaction (#1148).
fn produce_v3(corr: i32, topic: &str, key: &[u8], value: &[u8]) -> Vec<u8> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    produce_v3_at(corr, topic, key, value, ts)
}

fn produce_v3_at(corr: i32, topic: &str, key: &[u8], value: &[u8], ts: i64) -> Vec<u8> {
    let batch = record_batch(key, value, ts);
    let mut body = Vec::new();
    put_i16(&mut body, 0); // api Produce
    put_i16(&mut body, 3); // version 3 (record batches; accepted by Kafka 4.x)
    put_i32(&mut body, corr);
    put_str(&mut body, "xone");
    put_nullable_str(&mut body, None); // transactional_id
    put_i16(&mut body, 1); // acks
    put_i32(&mut body, 5000); // timeout ms
    put_i32(&mut body, 1); // topic count
    put_str(&mut body, topic);
    put_i32(&mut body, 1); // partition count
    put_i32(&mut body, 0); // partition 0
    put_i32(&mut body, i32::try_from(batch.len()).unwrap_or(i32::MAX));
    body.extend_from_slice(&batch);

    let mut req = Vec::new();
    put_i32(&mut req, i32::try_from(body.len()).unwrap_or(i32::MAX));
    req.extend_from_slice(&body);
    req
}

/// Produce v0–v4 response: skip correlation id, one topic, one partition, then error_code i16.
/// v2+ adds log_append_time after the offset; the error code stays in the same place.
fn produce_error(body: &[u8]) -> Result<(), String> {
    // correlation_id (4) + topic string (2+n) + partition count (4) + partition (4) + error (2)
    if body.len() < 4 + 2 {
        return Err("short kafka produce response".into());
    }
    let mut i = 4; // skip correlation
                   // a nullable string: -1 (null) has no bytes; a negative length must not wrap (#1775)
    let tlen = usize::try_from(i16::from_be_bytes([body[i], body[i + 1]])).unwrap_or(0);
    i += 2 + tlen;
    i += 4 + 4; // array len + partition id
    if i + 2 > body.len() {
        return Err("short kafka produce response".into());
    }
    let err = i16::from_be_bytes([body[i], body[i + 1]]);
    if err != 0 {
        return Err(format!("kafka produce error {err}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    /// #1775: a negative (null) topic length reads as empty instead of wrapping the offset.
    #[test]
    fn produce_error_reads_a_null_topic_as_empty() {
        let mut ok = vec![0, 0, 0, 1, 0xff, 0xff];
        ok.extend_from_slice(&[0; 8]);
        ok.extend_from_slice(&[0, 0]);
        assert!(produce_error(&ok).is_ok());
        let mut failed = ok.clone();
        let n = failed.len();
        failed[n - 1] = 3;
        assert_eq!(produce_error(&failed).unwrap_err(), "kafka produce error 3");
        let short = [0, 0, 0, 1, 0x7f, 0xff, 0, 0];
        assert!(produce_error(&short).is_err());
    }

    #[test]
    fn parse_brokers_refuses_userinfo_and_produce_v3_is_framed() {
        assert!(parse_brokers("user:pass@localhost:9092").is_err());
        assert!(parse_brokers("kafka://localhost:9092").is_err());
        let list = parse_brokers("127.0.0.1:9092, localhost:9093").unwrap();
        assert_eq!(
            list,
            vec![("127.0.0.1".into(), 9092), ("localhost".into(), 9093)]
        );
        let req = produce_v3_at(7, "xone.chain", b"block:00", b"{\"v\":1}", 0);
        let size = i32::from_be_bytes(req[..4].try_into().unwrap()) as usize;
        assert_eq!(size + 4, req.len());
        // api_key 0, api_version 3, correlation_id 7
        assert_eq!(&req[4..8], &[0, 0, 0, 3]);
        assert_eq!(&req[8..12], &7i32.to_be_bytes());
        // transactional_id is null (i16 -1) right after the client id "xone"
        let client = b"xone";
        let after_client = 12 + 2 + client.len();
        assert_eq!(&req[12..14], &(client.len() as i16).to_be_bytes());
        assert_eq!(&req[14..after_client], client);
        assert_eq!(&req[after_client..after_client + 2], &(-1i16).to_be_bytes());
        // record batch magic 2 sits after baseOffset (8) + batchLength (4) + leader epoch (4)
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        let batch = record_batch(b"block:00", b"{\"v\":1}", 0);
        assert_eq!(batch[8 + 4 + 4], 2, "magic 2");
        // Kafka 4.x refuses Produce v0; this request must not advertise version 0
        assert_ne!(&req[4..8], &[0, 0, 0, 0]);
    }

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-kafka-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn committed_blocks_appear_in_order_after_a_broker_restart() {
        let dir = tmp();
        let ck = dir.join("ckpt.json");
        let broker = MemoryBroker::new();
        let mut exp = Exporter::start(broker.clone(), Some(ck.clone()), 16_384);
        for n in 1..=30 {
            if n == 16 {
                broker.down();
            }
            exp.commit(&dummy(n));
        }
        // broker is down; queued records wait
        thread::sleep(Duration::from_millis(40));
        broker.up();
        assert!(
            exp.wait_acked(30 * 4, Duration::from_secs(5)),
            "acked={}",
            exp.acked()
        );
        exp.stop();
        // restart a new exporter (nothing more to send); records already on the broker
        let keys = broker.unique_keys();
        let blocks: Vec<_> = keys
            .iter()
            .filter(|k| k.starts_with("block:"))
            .cloned()
            .collect();
        assert_eq!(blocks.len(), 30, "{blocks:?}");
        for n in 1..=30 {
            assert_eq!(blocks[(n - 1) as usize], format!("block:{}", dummy(n).hash));
        }
        assert!(read_checkpoint(&ck).unwrap().is_some());
        fs::remove_dir_all(&dir).ok();
    }

    /// #1615: export 1-3, stop, blocks 4-6 land with the exporter off, start: the broker gets the
    /// records of 4-6 once each, in order, and the checkpoint is written once per block.
    #[test]
    fn a_restart_resumes_after_the_checkpoint() {
        let dir = tmp();
        let ck = dir.join("ckpt.json");
        let broker = MemoryBroker::new();
        let mut exp = Exporter::start(broker.clone(), Some(ck.clone()), 64);
        for n in 1..=3 {
            exp.commit(&dummy(n));
        }
        assert!(exp.wait_acked(12, Duration::from_secs(5)));
        exp.stop();
        let c = read_checkpoint(&ck).unwrap().unwrap();
        assert_eq!(c.number, Some(3));
        assert_eq!(c.hash.as_deref(), Some(dummy(3).hash.as_str()));
        assert_eq!(c.key, format!("traces:{}", dummy(3).hash));
        let canonical = |n: u64| (n <= 6).then(|| dummy(n).hash);
        let r = resume_point(&c, canonical).unwrap();
        assert_eq!(
            r,
            Resume {
                revert: None,
                from: 4
            }
        );
        // a small queue: the backfill waits for room instead of dropping
        let mut exp = Exporter::start(broker.clone(), Some(ck.clone()), 8);
        assert_eq!(
            exp.backfill(&r, 6, |n| Some(dummy(n)), Duration::from_secs(5)),
            3
        );
        assert!(exp.wait_acked(12, Duration::from_secs(5)));
        exp.stop();
        assert_eq!(exp.dropped(), 0);
        let blocks: Vec<u64> = broker
            .records()
            .iter()
            .filter(|r| r.kind == Kind::Block)
            .map(|r| r.number)
            .collect();
        assert_eq!(blocks, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(read_checkpoint(&ck).unwrap().unwrap().number, Some(6));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_reorged_checkpoint_is_reverted_and_an_old_file_has_no_resume_point() {
        let c = Checkpoint {
            key: "traces:0xaa".into(),
            number: Some(5),
            hash: Some("0xAA".into()),
            reverted: false,
        };
        assert_eq!(
            resume_point(&c, |_| Some("0xbb".into())).unwrap(),
            Resume {
                revert: Some((5, "0xAA".into())),
                from: 5
            }
        );
        assert_eq!(resume_point(&c, |_| Some("0xaa".into())).unwrap().from, 6);
        let reverted = Checkpoint {
            reverted: true,
            ..c.clone()
        };
        assert_eq!(
            resume_point(&reverted, |_| None).unwrap(),
            Resume {
                revert: None,
                from: 5
            }
        );
        let dir = tmp();
        let ck = dir.join("old.json");
        fs::write(&ck, "{\"v\":1,\"key\":\"block:0x01\"}\n").unwrap();
        let old = read_checkpoint(&ck).unwrap().unwrap();
        assert_eq!(old.number, None);
        assert_eq!(resume_point(&old, |_| None), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_reorg_emits_revert_records_before_the_new_branch() {
        let broker = MemoryBroker::new();
        let mut exp = Exporter::start(broker.clone(), None, 4096);
        exp.commit(&dummy(1));
        exp.commit(&dummy(2));
        // 2 is removed, 2' and 3 land
        exp.revert(2, &dummy(2).hash);
        let mut alt = dummy(2);
        alt.hash = format!("0x{:064x}", 0xA2);
        exp.commit(&alt);
        exp.commit(&dummy(3));
        assert!(exp.wait_acked(4 * 2 + 1 + 4 * 2, Duration::from_secs(2)));
        exp.stop();
        let recs = broker.records();
        let kinds: Vec<_> = recs.iter().map(|r| (r.kind, r.hash.clone())).collect();
        // find the revert of 2, and the next block commit
        let rev = kinds
            .iter()
            .position(|(k, h)| *k == Kind::Revert && h == &dummy(2).hash)
            .expect("revert");
        let new_block = kinds
            .iter()
            .position(|(k, h)| *k == Kind::Block && h == &alt.hash)
            .expect("new branch");
        assert!(
            rev < new_block,
            "revert must come before the new branch: {kinds:?}"
        );
    }

    #[test]
    fn the_export_resumes_after_the_queue_drains_and_drops_whole_blocks() {
        struct GateBroker(Arc<(Mutex<bool>, std::sync::Condvar)>);
        impl Broker for GateBroker {
            fn send(&mut self, _: &Record) -> Result<(), String> {
                let (lock, wake) = &*self.0;
                let mut open = lock.lock().expect("release");
                while !*open {
                    open = wake.wait(open).expect("release");
                }
                Ok(())
            }
        }
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let mut exp = Exporter::start(GateBroker(gate.clone()), None, 16);
        let block = |i: u64| {
            let mut b = dummy(1);
            b.number = i;
            b.hash = format!("0x{i:064x}");
            b
        };
        for i in 1..=6 {
            exp.commit(&block(i));
        }
        assert!(exp.saturated.load(Ordering::Relaxed));
        let dropped = exp.dropped();
        assert!(
            dropped > 0 && dropped.is_multiple_of(4),
            "whole blocks only: {dropped}"
        );
        let sent = 6 * 4 - dropped;
        {
            let (lock, wake) = &*gate;
            *lock.lock().expect("release") = true;
            wake.notify_all();
        }
        assert!(exp.wait_acked(sent, Duration::from_secs(5)));
        exp.commit(&block(7));
        assert!(exp.wait_acked(sent + 4, Duration::from_secs(5)));
        assert_eq!(exp.dropped(), dropped);
        assert!(!exp.saturated.load(Ordering::Relaxed));
        exp.stop();
    }

    #[test]
    fn import_with_broker_down_does_not_wait_for_the_worker() {
        struct StuckBroker(Arc<(Mutex<bool>, std::sync::Condvar)>);
        impl Broker for StuckBroker {
            fn send(&mut self, _: &Record) -> Result<(), String> {
                let (lock, wake) = &*self.0;
                let mut open = lock.lock().expect("release");
                while !*open {
                    open = wake.wait(open).expect("release");
                }
                Ok(())
            }
        }

        let payload = dummy(1);
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let mut exp = Exporter::start(StuckBroker(release.clone()), None, 64);
        for _ in 0..=64 {
            exp.commit(&payload);
        }
        assert!(exp.saturated.load(Ordering::Relaxed));

        let (done, finished) = mpsc::channel();
        let result = thread::scope(|s| {
            s.spawn(|| {
                let t0 = std::time::Instant::now();
                for i in 1..=8_000u64 {
                    let mut b = payload.clone();
                    b.number = i;
                    b.hash = format!("0x{i:064x}");
                    exp.commit(&b);
                }
                let _ = done.send(t0.elapsed());
            });
            let answer = finished.recv_timeout(Duration::from_secs(1));
            let (lock, wake) = &*release;
            *lock.lock().expect("release") = true;
            wake.notify_all();
            answer
        });
        let on = result.expect("import waited for the stuck broker");
        exp.stop();
        assert!(
            exp.dropped() > 0,
            "stuck broker overflow was not dropped: {on:?}"
        );
    }
}
