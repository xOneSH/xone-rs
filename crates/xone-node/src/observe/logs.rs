//! Logging (XB-21, ADR-007 section 6): a tracing layer with a byte budget per subsystem, a
//! global bytes/s cap, a reserved lane for ERROR lines, a bounded queue to one writer thread,
//! and a size-rotated file sink. The only global state in this crate is the subscriber that
//! [`Logs`] installs on `start`.

use std::{
    fmt::{self, Write as _},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
        Arc, Mutex, OnceLock, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tracing::{field::Visit, Event, Level, Metadata, Subscriber};
use tracing_subscriber::{layer::Context, prelude::*, registry::Registry, Layer};

use crate::{
    lifecycle::{Service, ServiceError},
    TokenBucket,
};

/// ADR-007 Q17.
pub const QUEUE_LINES: usize = 8192;
const SUMMARY_EVERY_MS: u64 = 10_000;
const KIB: u64 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sub {
    Consensus,
    Exec,
    Net,
    Sync,
    Rpc,
    Db,
    Other,
}
const SUBS: [Sub; 7] = [
    Sub::Consensus,
    Sub::Exec,
    Sub::Net,
    Sub::Sync,
    Sub::Rpc,
    Sub::Db,
    Sub::Other,
];

impl Sub {
    fn of(target: &str) -> Self {
        let krate = target.split("::").next().unwrap_or("");
        match krate {
            "xone_consensus" | "xone_signer" => Sub::Consensus,
            "xone_executor" | "xone_evm" | "xone_state" | "xone_builder" => Sub::Exec,
            "xone_net" => Sub::Net,
            "xone_sync" => Sub::Sync,
            "xone_rpc" => Sub::Rpc,
            "xone_db" => Sub::Db,
            _ => Sub::Other,
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
    fn name(self) -> &'static str {
        ["consensus", "exec", "net", "sync", "rpc", "db", "other"][self.idx()]
    }
    /// (sustained bytes/s, burst bytes), ADR-007 section 6 table.
    fn budget(self) -> (u64, u64) {
        match self {
            Sub::Consensus | Sub::Exec => (8 * KIB, 32 * KIB),
            Sub::Net | Sub::Sync | Sub::Rpc => (4 * KIB, 16 * KIB),
            Sub::Db | Sub::Other => (2 * KIB, 8 * KIB),
        }
    }
}

/// The budgets. Pure: callers pass milliseconds.
pub struct Limiter {
    subs: Vec<TokenBucket>,
    global: TokenBucket,
    alarm: TokenBucket,
    suppressed: [(u64, u64); 7], // (lines, bytes) since the last summary
    last_summary: [u64; 7],
    format: Format,
}

/// `--log.format`: geth's `text` (logfmt-like) or `json` (one object per line).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    #[default]
    Text,
    Json,
}

impl Format {
    fn summary(self, lines: u64, bytes: u64, sub: Sub) -> String {
        match self {
            Format::Text => {
                format!(
                    "suppressed lines={lines} bytes={bytes} subsystem={}\n",
                    sub.name()
                )
            }
            Format::Json => format!(
                "{}\n",
                serde_json::json!({
                    "t": wall_ms(), "lvl": "WARN", "target": "xone_node::observe::logs",
                    "msg": "suppressed", "lines": lines, "bytes": bytes, "subsystem": sub.name(),
                })
            ),
        }
    }
}

impl std::str::FromStr for Format {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "text" | "terminal" | "logfmt" => Ok(Format::Text),
            "json" => Ok(Format::Json),
            _ => Err("text or json"),
        }
    }
}

/// `--log.vmodule`: `target=level` pairs, comma separated, e.g. `xone_net=4,xone_sync::snap=5`.
/// A target is a tracing target prefix (a crate or module path), not geth's file pattern.
/// Upper bound on the per-module filter list (#1215): enough for every crate target, small enough
/// that an admin query stays bounded.
pub const MAX_VMODULE: usize = 256;

pub fn parse_vmodule(s: &str) -> Result<Vec<(String, u8)>, &'static str> {
    const WHY: &str = "target=level pairs, level 0 to 5, e.g. xone_net=4,xone_sync::snap=5";
    let out: Vec<(String, u8)> = s
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (t, v) = p.split_once('=').ok_or(WHY)?;
            let v: u8 = v.trim().parse().map_err(|_| WHY)?;
            let t = t.trim();
            if v > 5 || t.is_empty() {
                return Err(WHY);
            }
            Ok((t.to_owned(), v))
        })
        .collect::<Result<_, _>>()?;
    if out.len() > MAX_VMODULE {
        return Err("at most 256 target=level pairs");
    }
    Ok(out)
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Limiter {
    pub fn new(now_ms: u64) -> Self {
        Self {
            subs: SUBS
                .iter()
                .map(|s| TokenBucket::new(s.budget().1, s.budget().0, now_ms))
                .collect(),
            global: TokenBucket::new(128 * KIB, 32 * KIB, now_ms),
            alarm: TokenBucket::new(16 * KIB, 4 * KIB, now_ms),
            suppressed: [(0, 0); 7],
            last_summary: [now_ms; 7],
            format: Format::Text,
        }
    }

    /// Whether a line of `len` bytes may be written, and a summary line to write first when
    /// one is due. ERROR lines draw only from the alarm lane, so a flood of INFO cannot hide
    /// them and they do not count against the global bucket (ADR-007: the total bound is the
    /// global cap plus the lane).
    fn offer(&mut self, now_ms: u64, sub: Sub, alarm: bool, len: u64) -> (bool, Option<String>) {
        let i = sub.idx();
        let pass = if alarm {
            self.alarm.try_take(now_ms, len)
        } else {
            self.subs[i].try_take(now_ms, len) && self.global.try_take(now_ms, len)
        };
        if !pass {
            self.suppressed[i].0 += 1;
            self.suppressed[i].1 += len;
            return (false, None);
        }
        let (lines, bytes) = self.suppressed[i];
        if lines > 0 && now_ms.saturating_sub(self.last_summary[i]) >= SUMMARY_EVERY_MS {
            let s = self.format.summary(lines, bytes, sub);
            if self.alarm.try_take(now_ms, s.len() as u64) {
                self.suppressed[i] = (0, 0);
                self.last_summary[i] = now_ms;
                return (true, Some(s));
            }
        }
        (true, None)
    }

    /// Summaries still owed, written at shutdown.
    fn drain(&mut self) -> Vec<String> {
        let mut v = vec![];
        for s in SUBS {
            let (l, b) = std::mem::take(&mut self.suppressed[s.idx()]);
            if l > 0 {
                v.push(self.format.summary(l, b, s));
            }
        }
        v
    }
}

// ---- levels ----

/// geth verbosity: 0 silent, 1 error, 2 warn, 3 info, 4 debug, 5 trace.
fn allows(verbosity: u8, level: &Level) -> bool {
    let max = match verbosity {
        0 => return false,
        1 => Level::ERROR,
        2 => Level::WARN,
        3 => Level::INFO,
        4 => Level::DEBUG,
        _ => Level::TRACE,
    };
    *level <= max // tracing orders ERROR < WARN < INFO < DEBUG < TRACE
}

#[derive(Clone, Debug)]
pub struct LevelCfg {
    pub verbosity: u8,
    /// Per-module verbosity by target prefix, e.g. `("xone_net", 4)`; longest prefix wins.
    pub modules: Vec<(String, u8)>,
}

impl LevelCfg {
    fn allows(&self, m: &Metadata<'_>) -> bool {
        let t = m.target();
        let v = self
            .modules
            .iter()
            .filter(|(p, _)| {
                t == p
                    || t.strip_prefix(p.as_str())
                        .is_some_and(|r| r.starts_with("::"))
            })
            .max_by_key(|(p, _)| p.len())
            .map_or(self.verbosity, |(_, v)| *v);
        allows(v, m.level())
    }
}

// ---- sinks ----

fn open_private(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    let mut p = f.metadata()?.permissions();
    p.set_mode(0o600);
    fs::set_permissions(path, p)?;
    Ok(f)
}

fn gzip_to(src: &Path, dst: &Path) -> io::Result<()> {
    let mut input = File::open(src)?;
    let out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)?;
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::fast());
    io::copy(&mut input, &mut enc)?;
    enc.finish()?;
    Ok(())
}

/// `<path>`, then `<path>.1` (newest) to `<path>.<files-1>` (oldest).
pub struct Rotating {
    path: PathBuf,
    max: u64,
    files: usize,
    compress: bool,
    f: File,
    size: u64,
}

impl Rotating {
    pub fn open(path: PathBuf, max_bytes: u64, files: usize, compress: bool) -> io::Result<Self> {
        let f = open_private(&path)?;
        let size = f.metadata()?.len();
        Ok(Self {
            path,
            max: max_bytes,
            files: files.max(1),
            compress,
            f,
            size,
        })
    }

    fn numbered(&self, n: usize) -> PathBuf {
        let mut s = self.path.clone().into_os_string();
        if self.compress {
            s.push(format!(".{n}.gz"));
        } else {
            s.push(format!(".{n}"));
        }
        s.into()
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.f.flush()?;
        if self.files <= 1 {
            fs::remove_file(&self.path)?;
        } else {
            let _ = fs::remove_file(self.numbered(self.files - 1));
            for n in (1..self.files - 1).rev() {
                if self.numbered(n).exists() {
                    fs::rename(self.numbered(n), self.numbered(n + 1))?;
                }
            }
            if self.compress {
                gzip_to(&self.path, &self.numbered(1))?;
                fs::remove_file(&self.path)?;
            } else {
                fs::rename(&self.path, self.numbered(1))?;
            }
        }
        self.f = open_private(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

impl Write for Rotating {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.size > 0 && self.size + b.len() as u64 > self.max {
            self.rotate()?;
        }
        self.f.write_all(b)?;
        self.size += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

/// `Stdout` is for a supervisor (journald): the unit must set its own rate limit.
#[derive(Clone, Debug)]
pub enum SinkCfg {
    Stdout,
    File {
        path: PathBuf,
        max_bytes: u64,
        files: usize,
        compress: bool,
    },
}

impl SinkCfg {
    /// ADR-007: 64 MiB x 8.
    pub fn file(path: PathBuf) -> Self {
        Self::File {
            path,
            max_bytes: 64 * 1024 * 1024,
            files: 8,
            compress: false,
        }
    }
    fn open(&self) -> io::Result<Box<dyn Write + Send>> {
        Ok(match self {
            Self::Stdout => Box::new(io::stdout()),
            Self::File {
                path,
                max_bytes,
                files,
                compress,
            } => Box::new(Rotating::open(path.clone(), *max_bytes, *files, *compress)?),
        })
    }
}

// ---- the layer ----

enum Msg {
    Line(String),
    Flush(SyncSender<()>),
}

type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

struct Inner {
    levels: RwLock<LevelCfg>,
    format: Format,
    limiter: Mutex<Limiter>,
    tx: SyncSender<Msg>,
    clock: Clock,
    suppressed: AtomicU64,
    dropped: AtomicU64,
}

#[derive(Clone)]
pub struct LogLayer(Arc<Inner>);

#[derive(Default)]
struct Fields {
    msg: String,
    rest: String,
}
impl Visit for Fields {
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        if f.name() == "message" {
            self.msg.push_str(v);
        } else {
            let _ = write!(self.rest, " {}={v}", f.name());
        }
    }
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn fmt::Debug) {
        if f.name() == "message" {
            let _ = write!(self.msg, "{v:?}");
        } else {
            let _ = write!(self.rest, " {}={v:?}", f.name());
        }
    }
}

/// The JSON line's fields: numbers and booleans stay typed, everything else is its text.
#[derive(Default)]
struct JsonFields(serde_json::Map<String, serde_json::Value>);
impl JsonFields {
    fn put(&mut self, f: &tracing::field::Field, v: serde_json::Value) {
        let k = if f.name() == "message" {
            "msg"
        } else {
            f.name()
        };
        self.0.insert(k.to_owned(), v);
    }
}
impl Visit for JsonFields {
    fn record_u64(&mut self, f: &tracing::field::Field, v: u64) {
        self.put(f, v.into());
    }
    fn record_i64(&mut self, f: &tracing::field::Field, v: i64) {
        self.put(f, v.into());
    }
    fn record_bool(&mut self, f: &tracing::field::Field, v: bool) {
        self.put(f, v.into());
    }
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        self.put(f, v.into());
    }
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn fmt::Debug) {
        self.put(f, format!("{v:?}").into());
    }
}

impl LogLayer {
    fn send(&self, line: String) {
        match self.0.tx.try_send(Msg::Line(line)) {
            Ok(()) => {}
            // Q17: reject the newest, counted; hot threads never block on logging.
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.0.dropped.fetch_add(1, Relaxed);
            }
        }
    }
}

static INSTALLED: OnceLock<LogLayer> = OnceLock::new();
static INSTALLED_STDOUT: OnceLock<LogLayer> = OnceLock::new();

/// The stdout sink's layer when it runs beside `--log.file` (#2693), for its runtime levels.
pub fn installed_stdout() -> Option<LogLayer> {
    INSTALLED_STDOUT.get().cloned()
}

/// The layer of the installed subscriber, `None` before `Logs::start` (runtime level changes).
pub fn installed() -> Option<LogLayer> {
    INSTALLED.get().cloned()
}

impl LogLayer {
    /// (suppressed by the budgets, dropped by a full Q17 queue), for the metrics.
    pub fn counters(&self) -> (u64, u64) {
        (
            self.0.suppressed.load(Relaxed),
            self.0.dropped.load(Relaxed),
        )
    }
}

impl LogLayer {
    /// geth `debug_verbosity`: the default level, 0 silent to 5 trace; module levels stay.
    pub fn set_verbosity(&self, v: u8) -> Result<(), &'static str> {
        if v > 5 {
            return Err("level 0 to 5");
        }
        self.0
            .levels
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .verbosity = v;
        tracing::callsite::rebuild_interest_cache();
        Ok(())
    }

    /// geth `debug_vmodule`: replaces the module levels (`target=level,..`; empty clears them).
    pub fn set_vmodule(&self, pattern: &str) -> Result<(), &'static str> {
        let modules = parse_vmodule(pattern)?;
        self.0
            .levels
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .modules = modules;
        tracing::callsite::rebuild_interest_cache();
        Ok(())
    }

    /// The active default level and per-module filters (#1215), not the startup copy.
    pub fn snapshot(&self) -> (u8, Vec<(String, u8)>) {
        let l = self.0.levels.read().unwrap_or_else(|e| e.into_inner());
        (l.verbosity, l.modules.clone())
    }
}

/// The same levels as a per-layer filter (#2318): each exporter in the subscriber keeps its own
/// filter, and no layer's levels disable an event or span for the others.
impl<S: Subscriber> tracing_subscriber::layer::Filter<S> for LogLayer {
    fn enabled(&self, m: &Metadata<'_>, _: &Context<'_, S>) -> bool {
        self.0
            .levels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .allows(m)
    }
}

/// The installed subscriber: the log writer, the OTLP span exporter and the OTLP log exporter,
/// each behind its own per-layer filter (#2318).
pub(crate) fn subscriber(
    log: LogLayer,
    tee: Option<LogLayer>,
    spans: Option<super::otlp::OtlpLayer>,
    records: Option<super::otlp_logs::OtlpLogsLayer>,
) -> impl Subscriber + Send + Sync {
    Registry::default()
        .with(log.clone().with_filter(log))
        // #2693: the second sink (stdout beside `--log.file`) behind its own levels
        .with(tee.map(|t| t.clone().with_filter(t)))
        .with(spans.map(|l| {
            l.with_filter(tracing_subscriber::filter::filter_fn(|m| {
                m.is_span() && m.target() == super::otlp::TRACE_TARGET
            }))
        }))
        .with(records.map(|l| {
            let f = l.filter.clone();
            l.with_filter(f)
        }))
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn enabled(&self, m: &Metadata<'_>, _: Context<'_, S>) -> bool {
        self.0
            .levels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .allows(m)
    }

    fn on_event(&self, ev: &Event<'_>, _: Context<'_, S>) {
        let m = ev.metadata();
        let wall = wall_ms();
        let line = match self.0.format {
            Format::Text => {
                let mut f = Fields::default();
                ev.record(&mut f);
                format!(
                    "{wall} {:<5} {} {}{}\n",
                    m.level(),
                    m.target(),
                    f.msg,
                    f.rest
                )
            }
            Format::Json => {
                let mut f = JsonFields::default();
                ev.record(&mut f);
                // ponytail: the envelope wins over a field of the same name (none today).
                f.0.insert("t".into(), wall.into());
                f.0.insert("lvl".into(), m.level().as_str().into());
                f.0.insert("target".into(), m.target().into());
                f.0.entry("msg").or_insert_with(|| "".into());
                format!("{}\n", serde_json::Value::Object(f.0))
            }
        };
        let now = (self.0.clock)();
        let (pass, summary) = {
            let mut l = self.0.limiter.lock().unwrap_or_else(|e| e.into_inner());
            l.offer(
                now,
                Sub::of(m.target()),
                *m.level() == Level::ERROR,
                line.len() as u64,
            )
        };
        if !pass {
            self.0.suppressed.fetch_add(1, Relaxed);
            return;
        }
        if let Some(s) = summary {
            self.send(s);
        }
        self.send(line);
    }
}

/// Handle on the writer thread; the `Service` installs the subscriber.
pub struct Logs {
    layer: LogLayer,
    rx: Option<Receiver<Msg>>,
    sink: Option<Box<dyn Write + Send>>,
    th: Option<JoinHandle<()>>,
    install: bool,
    /// #2693: stdout beside the file sink, with its own levels and its own writer thread.
    tee: Option<Box<Logs>>,
}

impl Logs {
    /// Opens the sink. `install` false builds the layer only (tests).
    pub fn new(levels: LevelCfg, format: Format, sink: &SinkCfg) -> io::Result<Self> {
        let t0 = Instant::now();
        let clock = Box::new(move || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX));
        Ok(Self::with(levels, format, sink.open()?, clock, true))
    }

    fn with(
        levels: LevelCfg,
        format: Format,
        sink: Box<dyn Write + Send>,
        clock: Clock,
        install: bool,
    ) -> Self {
        let (tx, rx) = sync_channel(QUEUE_LINES);
        let now = clock();
        let mut limiter = Limiter::new(now);
        limiter.format = format;
        let layer = LogLayer(Arc::new(Inner {
            levels: RwLock::new(levels),
            format,
            limiter: Mutex::new(limiter),
            tx,
            clock,
            suppressed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }));
        Self {
            layer,
            rx: Some(rx),
            sink: Some(sink),
            th: None,
            install,
            tee: None,
        }
    }

    /// #2693: also write to stdout, filtered by `levels`, beside the opened sink (`--log.file`).
    pub fn tee_stdout(mut self, levels: LevelCfg) -> Self {
        self.tee = Some(Box::new(Self::tee_with(
            levels,
            self.layer.0.format,
            Box::new(io::stdout()),
        )));
        self
    }

    fn tee_with(levels: LevelCfg, format: Format, sink: Box<dyn Write + Send>) -> Self {
        let t0 = Instant::now();
        let clock = Box::new(move || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX));
        Self::with(levels, format, sink, clock, false)
    }

    /// The stdout sink's layer when one runs beside the file (#2693).
    pub fn tee_layer(&self) -> Option<LogLayer> {
        self.tee.as_ref().map(|t| t.layer())
    }

    /// (lines suppressed by the budgets, lines dropped by a full queue), for the metrics.
    pub fn counters(&self) -> (u64, u64) {
        (
            self.layer.0.suppressed.load(Relaxed),
            self.layer.0.dropped.load(Relaxed),
        )
    }

    pub fn layer(&self) -> LogLayer {
        self.layer.clone()
    }

    /// Writes the owed summaries and waits (bounded) until everything queued is written.
    pub fn flush(&self) {
        let owed = self
            .layer
            .0
            .limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain();
        for s in owed {
            self.layer.send(s);
        }
        let (ack_tx, ack_rx) = sync_channel(1);
        if send_bounded(&self.layer.0.tx, Msg::Flush(ack_tx)) {
            let _ = ack_rx.recv_timeout(Duration::from_secs(1));
        }
    }
}

/// std has no send_timeout for sync_channel: poll try_send for up to a second.
fn send_bounded(tx: &SyncSender<Msg>, mut m: Msg) -> bool {
    for _ in 0..100 {
        match tx.try_send(m) {
            Ok(()) => return true,
            Err(TrySendError::Full(x)) => {
                m = x;
                thread::sleep(Duration::from_millis(10));
            }
            Err(TrySendError::Disconnected(_)) => return false,
        }
    }
    false
}

impl Service for Logs {
    fn name(&self) -> &str {
        "logs"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (Some(rx), Some(mut sink)) = (self.rx.take(), self.sink.take()) else {
            return Err(ServiceError("logs already started".into()));
        };
        self.th = Some(
            thread::Builder::new()
                .name("log-writer".into())
                .spawn(move || {
                    while let Ok(m) = rx.recv() {
                        match m {
                            Msg::Line(l) => {
                                let _ = sink.write_all(l.as_bytes());
                            }
                            Msg::Flush(ack) => {
                                let _ = sink.flush();
                                let _ = ack.send(());
                            }
                        }
                    }
                })
                .map_err(|e| ServiceError(e.to_string()))?,
        );
        if let Some(t) = self.tee.as_mut() {
            t.start()?;
        }
        if self.install {
            tracing::subscriber::set_global_default(subscriber(
                self.layer(),
                self.tee_layer(),
                super::otlp::layer(),
                super::otlp_logs::layer(),
            ))
            .map_err(|e| ServiceError(format!("a tracing subscriber is already set: {e}")))?;
            // ponytail: one process, one subscriber, so one handle; `debug_verbosity` reads it here
            let _ = INSTALLED.set(self.layer());
            if let Some(t) = self.tee_layer() {
                let _ = INSTALLED_STDOUT.set(t);
            }
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.flush();
        if let Some(t) = self.tee.as_mut() {
            t.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    #[derive(Clone, Default)]
    pub(super) struct Mem(pub(super) Arc<Mutex<Vec<u8>>>);
    impl Write for Mem {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(super) fn lv(v: u8) -> LevelCfg {
        LevelCfg {
            verbosity: v,
            modules: vec![],
        }
    }

    /// One simulated hour, one 200-byte line per millisecond rotating over every subsystem:
    /// the bytes passed stay within the global cap times elapsed time plus the burst.
    #[test]
    fn flood_is_bounded_by_the_global_cap() {
        let mut l = Limiter::new(0);
        let (mut bytes, mut total) = (0u64, 0u64);
        for t in 0..3_600_000u64 {
            let sub = SUBS[(t % 7) as usize];
            let (pass, sum) = l.offer(t, sub, false, 200);
            if pass {
                bytes += 200;
            }
            if let Some(s) = sum {
                total += s.len() as u64;
            }
        }
        assert!(bytes <= 128 * KIB + 32 * KIB * 3600, "{bytes}");
        assert!(
            bytes >= 32 * KIB * 3600 - 200 * 8,
            "limiter starves: {bytes}"
        ); // and it is not under-delivering
           // Summaries: one per subsystem per 10 s at most, drawn from the alarm lane.
        assert!(total <= 16 * KIB + 4 * KIB * 3600);
    }

    #[test]
    fn error_lane_survives_an_info_flood() {
        let mut l = Limiter::new(0);
        for _ in 0..100_000 {
            l.offer(0, Sub::Net, false, 200);
        }
        assert!(!l.offer(0, Sub::Net, false, 200).0);
        assert!(l.offer(0, Sub::Net, true, 200).0);
    }

    fn run(levels: LevelCfg, clock: &Arc<AtomicU64>, f: impl FnOnce()) -> (String, (u64, u64)) {
        run_as(Format::Text, levels, clock, f)
    }

    fn run_as(
        format: Format,
        levels: LevelCfg,
        clock: &Arc<AtomicU64>,
        f: impl FnOnce(),
    ) -> (String, (u64, u64)) {
        let mem = Mem::default();
        let c = clock.clone();
        let mut logs = Logs::with(
            levels,
            format,
            Box::new(mem.clone()),
            Box::new(move || c.load(SeqCst)),
            false,
        );
        logs.start().unwrap();
        tracing::subscriber::with_default(Registry::default().with(logs.layer()), f);
        logs.stop();
        let out = String::from_utf8(mem.0.lock().unwrap().clone()).unwrap();
        (out, logs.counters())
    }

    #[test]
    fn layer_bounds_a_flood_summarises_and_keeps_errors() {
        let clock = Arc::new(AtomicU64::new(0));
        let c2 = clock.clone();
        let (out, (suppressed, dropped)) = run(lv(3), &clock, || {
            for i in 0..10_000 {
                tracing::info!(target: "xone_net::peer", i, "peer message");
            }
            tracing::error!(target: "xone_net::peer", "alarm");
            c2.store(10_000, SeqCst);
            tracing::info!(target: "xone_net::peer", "later");
        });
        let flood: usize = out
            .lines()
            .filter(|l| l.contains("peer message"))
            .map(|l| l.len() + 1)
            .sum();
        assert!(flood <= 16 * 1024, "{flood}"); // the net burst, clock frozen
        assert!(out.contains(" ERROR xone_net::peer alarm"));
        assert!(
            out.contains("suppressed lines=") && out.contains("subsystem=net"),
            "{out}"
        );
        assert!(out.contains("later"));
        assert!(suppressed > 9_000 && dropped == 0);
    }

    /// Every line parses, including the suppression summaries; the budgets bound JSON as they
    /// bound text; a secret's redacting Debug is what reaches the line, in both formats.
    #[test]
    fn json_lines_parse_obey_budgets_and_redact() {
        let pw = xone_signer::Password::new(b"hunter2-secret".to_vec());
        for format in [Format::Text, Format::Json] {
            let clock = Arc::new(AtomicU64::new(0));
            let c2 = clock.clone();
            let (out, (suppressed, _)) = run_as(format, lv(3), &clock, || {
                tracing::info!(target: "xone_sync::x", n = 7u64, ok = true, s = "a\"b\nc", pw = ?pw, "hello");
                for i in 0..10_000 {
                    tracing::info!(target: "xone_net::peer", i, "peer message");
                }
                c2.store(10_000, SeqCst);
                tracing::warn!(target: "xone_net::peer", "later");
            });
            assert!(!out.contains("hunter2"), "{format:?}: {out}");
            assert!(out.contains("<redacted>"), "{format:?}");
            assert!(suppressed > 9_000);
            let flood: usize = out
                .lines()
                .filter(|l| l.contains("peer message"))
                .map(|l| l.len() + 1)
                .sum();
            assert!(flood <= 16 * 1024, "{flood}");
            if format == Format::Text {
                assert!(out.contains("suppressed lines="));
                continue;
            }
            let v: Vec<serde_json::Value> = out
                .lines()
                .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
                .collect();
            assert_eq!(v[0]["msg"], "hello");
            assert_eq!(v[0]["lvl"], "INFO");
            assert_eq!(v[0]["target"], "xone_sync::x");
            assert_eq!(v[0]["n"], 7);
            assert_eq!(v[0]["ok"], true);
            assert_eq!(v[0]["s"], "a\"b\nc");
            assert!(v[0]["t"].as_u64().unwrap() > 1_600_000_000_000);
            assert!(v
                .iter()
                .any(|x| x["msg"] == "suppressed" && x["subsystem"] == "net"));
            assert!(v.iter().any(|x| x["msg"] == "later" && x["lvl"] == "WARN"));
        }
    }

    #[test]
    fn vmodule_and_format_parse() {
        assert_eq!(
            parse_vmodule(" xone_net=4, xone_sync::snap=5 ,").unwrap(),
            [
                ("xone_net".to_owned(), 4),
                ("xone_sync::snap".to_owned(), 5)
            ]
        );
        assert_eq!(parse_vmodule("").unwrap(), []);
        for bad in ["xone_net", "xone_net=6", "=3", "xone_net=x"] {
            assert!(parse_vmodule(bad).is_err(), "{bad}");
        }
        assert_eq!("json".parse(), Ok(Format::Json));
        assert_eq!("text".parse(), Ok(Format::Text));
        assert!("xml".parse::<Format>().is_err());
    }

    #[test]
    fn verbosity_and_module_levels() {
        let c = LevelCfg {
            verbosity: 3,
            modules: vec![("xone_net".into(), 5), ("xone_net::peer".into(), 1)],
        };
        let (out, _) = run(c, &Arc::new(AtomicU64::new(0)), || {
            tracing::debug!(target: "xone_net::sync", "a-net-debug");
            tracing::info!(target: "xone_net::peer", "b-peer-info"); // longest prefix: error only
            tracing::debug!(target: "xone_db", "c-db-debug"); // global 3: no debug
            tracing::info!(target: "xone_db", "d-db-info");
            tracing::info!(target: "xone_network", "e-prefix-is-not-a-module-match");
        });
        assert!(
            out.contains("a-net-debug") && out.contains("d-db-info") && out.contains("e-prefix")
        );
        assert!(!out.contains("b-peer-info") && !out.contains("c-db-debug"));
        assert!(allows(3, &Level::INFO) && !allows(3, &Level::DEBUG) && !allows(0, &Level::ERROR));
    }

    #[test]
    fn a_runtime_level_change_is_visible_in_the_log() {
        let mem = Mem::default();
        let mut logs = Logs::with(
            lv(3),
            Format::Text,
            Box::new(mem.clone()),
            Box::new(|| 0),
            false,
        );
        logs.start().unwrap();
        let layer = logs.layer();
        tracing::subscriber::with_default(Registry::default().with(logs.layer()), || {
            tracing::debug!(target: "xone_net", "d1-before");
            layer.set_verbosity(4).unwrap();
            tracing::debug!(target: "xone_net", "d2-after-verbosity");
            layer.set_verbosity(3).unwrap();
            layer.set_vmodule("xone_net=5").unwrap();
            tracing::debug!(target: "xone_net::peer", "d3-after-vmodule");
            tracing::debug!(target: "xone_db", "d4-other-module");
            layer.set_vmodule("").unwrap();
            tracing::debug!(target: "xone_net", "d5-cleared");
            assert!(layer.set_verbosity(6).is_err() && layer.set_vmodule("x").is_err());
        });
        logs.stop();
        let out = String::from_utf8(mem.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("d2-after-verbosity") && out.contains("d3-after-vmodule"));
        assert!(!out.contains("d1-before") && !out.contains("d4-other") && !out.contains("d5-"));
    }

    /// #2318: in the installed stack each layer keeps its own filter: the log writer follows the
    /// verbosity (also when it changes), the OTLP log exporter its own directive.
    #[test]
    fn the_installed_stack_keeps_each_filter() {
        let mem = Mem::default();
        let mut logs = Logs::with(
            lv(3),
            Format::Text,
            Box::new(mem.clone()),
            Box::new(|| 0),
            false,
        );
        logs.start().unwrap();
        let layer = logs.layer();
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let records = super::super::otlp_logs::OtlpLogsLayer::for_test(tx, "warn");
        tracing::subscriber::with_default(
            subscriber(logs.layer(), None, None, Some(records)),
            || {
                tracing::info!(target: "xone_net", "i1-logged-not-exported");
                tracing::warn!(target: "xone_net", "w1-both");
                tracing::debug!(target: "xone_net", "d1-neither");
                layer.set_verbosity(4).unwrap();
                tracing::debug!(target: "xone_net", "d2-logged");
            },
        );
        logs.stop();
        let out = String::from_utf8(mem.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("i1-logged") && out.contains("w1-both") && out.contains("d2-logged"));
        assert!(!out.contains("d1-neither"));
        let got: Vec<String> = rx.try_iter().collect();
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("w1-both"));
    }

    #[test]
    fn snapshot_reads_the_active_filters() {
        let mem = Mem::default();
        let mut logs = Logs::with(
            lv(3),
            Format::Text,
            Box::new(mem.clone()),
            Box::new(|| 0),
            false,
        );
        logs.start().unwrap();
        let layer = logs.layer();
        assert_eq!(layer.snapshot(), (3, vec![]));
        layer.set_verbosity(4).unwrap();
        layer.set_vmodule("xone_net=5,xone_sync::snap=1").unwrap();
        assert_eq!(
            layer.snapshot(),
            (
                4,
                vec![("xone_net".into(), 5), ("xone_sync::snap".into(), 1)]
            )
        );
        logs.stop();
    }

    #[test]
    fn rotation_keeps_at_most_n_files_of_at_most_max_bytes() {
        let dir = std::env::temp_dir().join(format!("xone-logs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("xone.log");
        let mut r = Rotating::open(p.clone(), 100, 3, false).unwrap();
        for i in 0..50 {
            r.write_all(format!("{i:029}\n").as_bytes()).unwrap();
        }
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["xone.log", "xone.log.1", "xone.log.2"]);
        for n in &names {
            assert!(fs::metadata(dir.join(n)).unwrap().len() <= 100);
        }
        assert!(fs::read_to_string(&p)
            .unwrap()
            .contains("00000000000000000000000000049"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// ADR-007 rule 1: no INFO on a per-message path. The peer, sync and pool sources must not
    /// call `info!`; per-message events log at debug or trace.
    #[test]
    fn no_info_on_per_message_paths() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = vec![];
        for d in [
            "xone-net/src",
            "xone-sync/src",
            "xone-builder/src/txpool",
            "xone-rpc/src",
        ] {
            let mut stack = vec![root.join(d)];
            while let Some(p) = stack.pop() {
                let Ok(rd) = fs::read_dir(&p) else { continue };
                for e in rd.flatten() {
                    let q = e.path();
                    if q.is_dir() {
                        stack.push(q);
                    } else if q.extension().is_some_and(|x| x == "rs") {
                        files.push(q);
                    }
                }
            }
        }
        assert!(
            files.len() > 5,
            "hot-path sources not found: the test would pass vacuously"
        );
        let mut bad = vec![];
        for f in files {
            let text = fs::read_to_string(&f).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for (n, l) in lines.iter().enumerate() {
                let code = l.trim_start();
                // a call that logs once per start says so on its line or the next: `// info-ok: once per start`
                let ok = |s: &str| s.contains("// info-ok:");
                if code.starts_with("//") || ok(code) || lines.get(n + 1).is_some_and(|x| ok(x)) {
                    continue;
                }
                let mut at = 0;
                while let Some(i) = code[at..].find("info!(") {
                    let j = at + i;
                    let prev = code[..j].chars().last();
                    if !prev.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        bad.push(format!("{}:{}", f.display(), n + 1));
                    }
                    at = j + 1;
                }
            }
        }
        assert!(bad.is_empty(), "INFO on a per-message path: {bad:?}");
    }
}

#[cfg(test)]
mod file_sink_tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rotating_file_caps_size_and_uses_private_mode() {
        let dir = tempfile_dir();
        let path = dir.join("node.log");
        let mut r = Rotating::open(path.clone(), 16, 3, false).unwrap();
        r.write_all(b"abcdefghijklmnop").unwrap();
        r.write_all(b"QRST").unwrap();
        r.flush().unwrap();
        assert!(path.exists());
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(r.numbered(1).exists());
        // oldest not yet needed
        drop(r);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rotating_file_can_gzip_retired_logs() {
        let dir = tempfile_dir();
        let path = dir.join("node.log");
        let mut r = Rotating::open(path.clone(), 8, 3, true).unwrap();
        r.write_all(b"12345678").unwrap();
        r.write_all(b"ABCD").unwrap();
        r.flush().unwrap();
        let gz = dir.join("node.log.1.gz");
        assert!(gz.exists(), "retired log should be gzipped");
        assert!(!dir.join("node.log.1").exists());
        let mut dec = flate2::read::GzDecoder::new(File::open(&gz).unwrap());
        let mut s = String::new();
        dec.read_to_string(&mut s).unwrap();
        assert_eq!(s, "12345678");
        drop(r);
        let _ = fs::remove_dir_all(dir);
    }

    fn tempfile_dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// #2693: a file sink at info and a stdout sink at debug for one module, at the same time:
    /// each gets only the lines its own levels allow.
    #[test]
    fn two_sinks_keep_their_own_levels() {
        let (file, out) = (super::tests::Mem::default(), super::tests::Mem::default());
        let mut logs = Logs::with(
            super::tests::lv(3),
            Format::Text,
            Box::new(file.clone()),
            Box::new(|| 0),
            false,
        );
        logs.tee = Some(Box::new(Logs::tee_with(
            LevelCfg {
                verbosity: 2,
                modules: vec![("xone_sync".into(), 4)],
            },
            Format::Text,
            Box::new(out.clone()),
        )));
        logs.start().unwrap();
        let tee = logs.tee_layer().unwrap();
        tracing::subscriber::with_default(subscriber(logs.layer(), Some(tee), None, None), || {
            tracing::info!(target: "xone_net", "i-net");
            tracing::debug!(target: "xone_sync", "d-sync");
            tracing::warn!(target: "xone_net", "w-net");
        });
        logs.stop();
        let f = String::from_utf8(file.0.lock().unwrap().clone()).unwrap();
        let o = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        assert!(
            f.contains("i-net") && f.contains("w-net") && !f.contains("d-sync"),
            "{f}"
        );
        assert!(
            o.contains("d-sync") && o.contains("w-net") && !o.contains("i-net"),
            "{o}"
        );
    }
}
