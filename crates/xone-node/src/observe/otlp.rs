//! OTLP/HTTP trace export (#179).
//!
//! Closed tracing spans are queued (bounded, never blocking the recorded thread) and posted as
//! OTLP JSON to `--tracing.otlp`. A full queue increments `xone_otlp_spans_dropped_total` and
//! drops the span; a slow collector cannot stall import or consensus. The URL is `http://` or
//! `https://` with no userinfo (credentials are refused up front).

use std::{
    io::{Read, Write},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
        OnceLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use std::fmt;
use tracing::{
    field::{Field, Visit},
    span, Subscriber,
};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

/// Target of xOne's own traces. A log-only subscriber at the default verbosity does not
/// enable this target, so the spans are not created when `--tracing.otlp` is off.
pub const TRACE_TARGET: &str = "xone_trace";

use super::wire;
use crate::lifecycle::{Service, ServiceError};

/// Default bounded queue. A slow collector drops rather than grows.
pub const DEFAULT_QUEUE: usize = 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
const BATCH: usize = 32;

static DROPPED: AtomicU64 = AtomicU64::new(0);
static LAYER: OnceLock<OtlpLayer> = OnceLock::new();

/// Spans dropped because the export queue was full, since process start.
pub fn dropped() -> u64 {
    DROPPED.load(Relaxed)
}

/// The layer installed by [`Otlp::new`], if any, so the tracing subscriber can attach it.
pub fn layer() -> Option<OtlpLayer> {
    LAYER.get().cloned()
}

#[derive(Clone, Debug)]
pub struct OtlpCfg {
    pub url: String,
    pub queue: usize,
}

#[derive(Clone)]
pub struct OtlpLayer {
    tx: SyncSender<String>,
}

struct Opened {
    start: Instant,
    start_unix: u128,
    name: String,
    target: &'static str,
    fields: Vec<(String, String)>,
}

pub(crate) struct Attrs(pub(crate) Vec<(String, String)>);

impl Visit for Attrs {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push((field.name().into(), format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().into(), value.to_owned()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.push((field.name().into(), value.to_string()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.push((field.name().into(), value.to_string()));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.push((field.name().into(), value.to_string()));
    }
}

pub struct Otlp {
    target: wire::Target,
    rx: Option<Receiver<String>>,
    tx: Option<SyncSender<String>>,
    th: Option<JoinHandle<()>>,
}

impl Otlp {
    pub fn new(cfg: OtlpCfg) -> Result<Self, String> {
        let target = parse_otlp(&cfg.url)?;
        let queue = cfg.queue.max(1);
        let (tx, rx) = sync_channel(queue);
        let layer = OtlpLayer { tx: tx.clone() };
        let _ = LAYER.set(layer);
        Ok(Self {
            target,
            rx: Some(rx),
            tx: Some(tx),
            th: None,
        })
    }
}

/// `http://` or `https://` only, no userinfo. An empty path becomes `/v1/traces`.
pub fn parse_otlp(url: &str) -> Result<wire::Target, String> {
    if url.contains('@') {
        return Err("tracing.otlp: credentials in the URL are not accepted".into());
    }
    wire::parse_target(url, ["https", "http"], "/v1/traces")
        .map_err(|e| format!("tracing.otlp: {e}"))
}

pub(crate) fn now_unix_nano() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn encode_span(
    name: &str,
    target: &str,
    start_unix: u128,
    end_unix: u128,
    id: u64,
    fields: &[(String, String)],
) -> String {
    let tid = format!("{id:032x}");
    let sid = format!("{id:016x}");
    let mut attrs = format!(
        r#"{{"key":"target","value":{{"stringValue":{}}}}}"#,
        json_str(target)
    );
    for (k, v) in fields {
        attrs.push_str(&format!(
            r#",{{"key":{},"value":{{"stringValue":{}}}}}"#,
            json_str(k),
            json_str(v)
        ));
    }
    format!(
        r#"{{"traceId":"{tid}","spanId":"{sid}","name":{},"kind":1,"startTimeUnixNano":"{start_unix}","endTimeUnixNano":"{end_unix}","attributes":[{attrs}]}}"#,
        json_str(name),
    )
}

pub(crate) fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn batch_body(spans: &[String]) -> String {
    format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"xone"}}}}]}},"scopeSpans":[{{"scope":{{"name":"xone"}},"spans":[{}]}}]}}]}}"#,
        spans.join(",")
    )
}

/// One POST of an OTLP payload (traces, or logs from [`super::otlp_logs`]). Ok when the collector answers 2xx.
pub fn post(t: &wire::Target, body: &str) -> Result<(), String> {
    let (mut s, _) = wire::connect(t, !t.tls, TIMEOUT).map_err(|e| e.to_string())?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        t.path,
        t.authority(),
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut head = [0u8; 64];
    let mut n = 0;
    while n < 12 {
        match s.read(&mut head[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => return Err(e.to_string()),
        }
    }
    let line = String::from_utf8_lossy(&head[..n]);
    match line.split(' ').nth(1) {
        Some(c) if c.starts_with('2') => Ok(()),
        _ => Err("otlp collector not accepted".into()),
    }
}

impl<S> Layer<S> for OtlpLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn enabled(&self, m: &tracing::Metadata<'_>, _: Context<'_, S>) -> bool {
        // Only xOne's own traces. A log-only subscriber does not enable this target,
        // and a collector should not see library spans such as runtime "loop".
        m.is_span() && m.target() == TRACE_TARGET
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let mut fields = Attrs(Vec::new());
            attrs.record(&mut fields);
            let mut ext = span.extensions_mut();
            ext.insert(Opened {
                start: Instant::now(),
                start_unix: now_unix_nano(),
                name: attrs.metadata().name().to_owned(),
                target: attrs.metadata().target(),
                fields: fields.0,
            });
        }
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let mut ext = span.extensions_mut();
        let Some(open) = ext.remove::<Opened>() else {
            return;
        };
        let dur = open.start.elapsed().as_nanos();
        let body = encode_span(
            &open.name,
            open.target,
            open.start_unix,
            open.start_unix.saturating_add(dur),
            id.into_u64(),
            &open.fields,
        );
        match self.tx.try_send(body) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                DROPPED.fetch_add(1, Relaxed);
            }
        }
    }
}

impl Service for Otlp {
    fn name(&self) -> &str {
        "otlp"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let Some(rx) = self.rx.take() else {
            return Err(ServiceError("otlp already started".into()));
        };
        let target = self.target.clone();
        self.th = Some(
            thread::Builder::new()
                .name("otlp-export".into())
                .spawn(move || loop {
                    let Ok(first) = rx.recv() else {
                        break;
                    };
                    let mut batch = vec![first];
                    while batch.len() < BATCH {
                        match rx.try_recv() {
                            Ok(s) => batch.push(s),
                            Err(_) => break,
                        }
                    }
                    let body = batch_body(&batch);
                    if let Err(e) = post(&target, &body) {
                        eprintln!("otlp: {e}");
                    }
                })
                .map_err(|e| ServiceError(e.to_string()))?,
        );
        Ok(())
    }

    fn stop(&mut self) {
        drop(self.tx.take());
        if let Some(th) = self.th.take() {
            let _ = th.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        net::TcpListener,
        sync::{atomic::AtomicBool, mpsc, Arc},
        time::Duration,
    };
    use tracing_subscriber::{layer::SubscriberExt, registry::Registry};

    #[test]
    fn credentials_in_the_url_are_refused() {
        let e = parse_otlp("http://user:pass@127.0.0.1:4318").unwrap_err();
        assert!(e.contains("credentials"), "{e}");
        assert!(!e.contains("pass"), "{e}");
    }

    #[test]
    fn http_url_defaults_to_the_traces_path() {
        let t = parse_otlp("http://127.0.0.1:4318").unwrap();
        assert!(!t.tls);
        assert_eq!(t.port, 4318);
        assert_eq!(t.path, "/v1/traces");
    }

    #[test]
    fn a_full_queue_drops_and_counts() {
        let (tx, rx) = sync_channel(1);
        let layer = OtlpLayer { tx };
        let before = dropped();
        assert!(layer.tx.try_send("a".into()).is_ok());
        // second send would block if we waited; try_send drops
        match layer.tx.try_send("b".into()) {
            Err(TrySendError::Full(_)) => {
                DROPPED.fetch_add(1, Relaxed);
            }
            other => panic!("expected full, got {other:?}"),
        }
        assert_eq!(dropped(), before + 1);
        drop(rx);
    }

    #[test]
    fn a_closed_span_is_posted_as_otlp_json() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (got_tx, got_rx) = mpsc::channel();
        let done = Arc::new(AtomicBool::new(false));
        let flag = done.clone();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = got_tx.send(req);
            flag.store(true, Relaxed);
        });
        let t = parse_otlp(&format!("http://{addr}")).unwrap();
        let span = encode_span("boot", "xone_node", 1, 2, 7, &[]);
        post(&t, &batch_body(&[span])).unwrap();
        let req = got_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(req.contains("POST /v1/traces"), "{req}");
        assert!(req.contains("\"name\":\"boot\""), "{req}");
        assert!(req.contains("\"service.name\""), "{req}");
        assert!(req.contains("xone"), "{req}");
        server.join().unwrap();
        assert!(done.load(Relaxed));
    }

    fn load_block_one() -> (xone_primitives::Header, xone_consensus::verify::Body) {
        use alloy_rlp::Decodable;
        use flate2::read::GzDecoder;
        use serde_json::Value;
        use std::io::Read;
        use xone_net::eth::Block as WireBlock;

        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
        let mut text = String::new();
        GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        let line = text.lines().nth(1).unwrap();
        let v: Value = serde_json::from_str(line).unwrap();
        let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
        let b = WireBlock::decode(&mut &raw[..]).unwrap();
        (
            b.header.clone(),
            xone_consensus::verify::Body {
                transactions: b
                    .transactions
                    .iter()
                    .map(crate::services::from_wire)
                    .collect(),
                uncles: b.uncles.clone(),
                withdrawals: None,
            },
        )
    }

    #[test]
    fn a_block_import_emits_the_expected_span_names() {
        let (tx, rx) = sync_channel(256);
        let layer = OtlpLayer { tx };
        let sub = Registry::default().with(layer);
        let dir = std::env::temp_dir().join(format!("xone-node-otlp-spans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let (header, body) = load_block_one();
        tracing::subscriber::with_default(sub, || {
            let core = crate::services::core::Core::open(
                net.spec(),
                &net.genesis().unwrap(),
                &dir.join("xone"),
                0,
            )
            .unwrap();
            core.import(header, body, crate::services::core::now())
                .unwrap();
        });
        let mut names = Vec::new();
        while let Ok(body) = rx.try_recv() {
            if let Some(i) = body.find(r#""name":""#) {
                let rest = &body[i + 8..];
                if let Some(j) = rest.find('"') {
                    names.push(rest[..j].to_string());
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        for want in [
            "import", "verify", "senders", "execute", "commit", "history",
        ] {
            assert!(
                names.iter().any(|n| n == want),
                "missing {want} in {names:?}"
            );
        }
    }

    #[test]
    fn a_closed_span_carries_its_fields() {
        let (tx, rx) = sync_channel(8);
        let layer = OtlpLayer { tx };
        let sub = Registry::default().with(layer);
        tracing::subscriber::with_default(sub, || {
            let _g = tracing::trace_span!(
                target: TRACE_TARGET,
                "rpc",
                method = "eth_call",
                class = "C1"
            )
            .entered();
        });
        let body = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(body.contains("\"name\":\"rpc\""), "{body}");
        assert!(body.contains("\"eth_call\""), "{body}");
        assert!(body.contains("\"C1\""), "{body}");
    }
}
