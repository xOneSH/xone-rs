//! #2318 `--logs.otlp <url>`: log events exported over OTLP/HTTP next to the traces of
//! `--tracing.otlp`, as reth `--logs-otlp` does.
//!
//! Each event that `--logs.otlp.filter` admits is queued (bounded, never blocking the logging
//! thread) and posted as an OTLP JSON log record to `/v1/logs`. A record logged inside an xOne
//! trace span carries that span's trace and span id in the form the trace exporter uses, so a
//! collector can join the log line to its span. A full queue drops the record and counts
//! `xone_otlp_logs_dropped_total`. The URL is `http://` or `https://` with no userinfo.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{sync_channel, Receiver, SyncSender},
        OnceLock,
    },
    thread::{self, JoinHandle},
};

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::{
    filter::Targets,
    layer::{Context, Layer},
    registry::LookupSpan,
};

use super::otlp::{json_str, now_unix_nano, post, Attrs, TRACE_TARGET};
use super::wire;
use crate::lifecycle::{Service, ServiceError};

const BATCH: usize = 64;

static DROPPED: AtomicU64 = AtomicU64::new(0);
static LAYER: OnceLock<OtlpLogsLayer> = OnceLock::new();

/// Log records dropped because the export queue was full, since process start.
pub fn dropped() -> u64 {
    DROPPED.load(Relaxed)
}

/// The layer installed by [`OtlpLogs::new`], if any, with its filter.
pub fn layer() -> Option<OtlpLogsLayer> {
    LAYER.get().cloned()
}

#[derive(Clone, Debug)]
pub struct OtlpLogsCfg {
    pub url: String,
    /// `--logs.otlp.filter`, for example `info` or `warn,xone_rpc=debug`.
    pub filter: String,
    pub queue: usize,
}

#[derive(Clone)]
pub struct OtlpLogsLayer {
    tx: SyncSender<String>,
    /// The events this exporter takes; applied as a per-layer filter, so the other layers keep
    /// their own levels.
    pub filter: LogsFilter,
}

impl OtlpLogsLayer {
    /// A layer on `tx` with the `filter` directive, for tests of the installed stack.
    #[cfg(test)]
    pub(crate) fn for_test(tx: SyncSender<String>, filter: &str) -> Self {
        Self {
            tx,
            filter: parse_filter(filter).unwrap_or_else(|e| panic!("{e}")),
        }
    }
}

/// The per-layer filter: events by `--logs.otlp.filter`, and xOne trace spans, so a record can
/// name the span it was logged in.
#[derive(Clone, Debug)]
pub struct LogsFilter(Targets);

impl<S> tracing_subscriber::layer::Filter<S> for LogsFilter {
    fn enabled(&self, m: &tracing::Metadata<'_>, _: &Context<'_, S>) -> bool {
        if m.is_span() {
            m.target() == TRACE_TARGET
        } else {
            self.0.would_enable(m.target(), m.level())
        }
    }
}

/// `http://` or `https://` only, no userinfo. An empty path becomes `/v1/logs`.
pub fn parse_url(url: &str) -> Result<wire::Target, String> {
    if url.contains('@') {
        return Err("logs.otlp: credentials in the URL are not accepted".into());
    }
    wire::parse_target(url, ["https", "http"], "/v1/logs").map_err(|e| format!("logs.otlp: {e}"))
}

/// A `--logs.otlp.filter` directive: a default level and `target=level` entries.
pub fn parse_filter(s: &str) -> Result<LogsFilter, String> {
    s.parse::<Targets>()
        .map(LogsFilter)
        .map_err(|e| format!("logs.otlp.filter: {e}"))
}

fn severity(l: &Level) -> (u8, &'static str) {
    match *l {
        Level::TRACE => (1, "TRACE"),
        Level::DEBUG => (5, "DEBUG"),
        Level::INFO => (9, "INFO"),
        Level::WARN => (13, "WARN"),
        Level::ERROR => (17, "ERROR"),
    }
}

/// One OTLP log record. `span`: the id of the enclosing xOne trace span, if any.
fn encode_record(
    time: u128,
    level: &Level,
    target: &str,
    fields: &[(String, String)],
    span: Option<u64>,
) -> String {
    let (num, text) = severity(level);
    let mut body = String::new();
    let mut attrs = format!(
        r#"{{"key":"target","value":{{"stringValue":{}}}}}"#,
        json_str(target)
    );
    for (k, v) in fields {
        if k == "message" {
            body.clone_from(v);
            continue;
        }
        attrs.push_str(&format!(
            r#",{{"key":{},"value":{{"stringValue":{}}}}}"#,
            json_str(k),
            json_str(v)
        ));
    }
    let ids = span
        .map(|id| format!(r#","traceId":"{id:032x}","spanId":"{id:016x}""#))
        .unwrap_or_default();
    format!(
        r#"{{"timeUnixNano":"{time}","severityNumber":{num},"severityText":"{text}","body":{{"stringValue":{}}},"attributes":[{attrs}]{ids}}}"#,
        json_str(&body)
    )
}

fn batch_body(records: &[String]) -> String {
    format!(
        r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"xone"}}}}]}},"scopeLogs":[{{"scope":{{"name":"xone"}},"logRecords":[{}]}}]}}]}}"#,
        records.join(",")
    )
}

impl<S> Layer<S> for OtlpLogsLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, ev: &Event<'_>, ctx: Context<'_, S>) {
        let m = ev.metadata();
        let mut fields = Attrs(Vec::new());
        ev.record(&mut fields);
        let span = ctx.event_scope(ev).and_then(|scope| {
            scope
                .into_iter()
                .find(|s| s.metadata().target() == TRACE_TARGET)
                .map(|s| s.id().into_u64())
        });
        let rec = encode_record(now_unix_nano(), m.level(), m.target(), &fields.0, span);
        if self.tx.try_send(rec).is_err() {
            DROPPED.fetch_add(1, Relaxed);
        }
    }
}

pub struct OtlpLogs {
    target: wire::Target,
    rx: Option<Receiver<String>>,
    tx: Option<SyncSender<String>>,
    th: Option<JoinHandle<()>>,
}

impl OtlpLogs {
    pub fn new(cfg: OtlpLogsCfg) -> Result<Self, String> {
        let target = parse_url(&cfg.url)?;
        let filter = parse_filter(&cfg.filter)?;
        let (tx, rx) = sync_channel(cfg.queue.max(1));
        let _ = LAYER.set(OtlpLogsLayer {
            tx: tx.clone(),
            filter,
        });
        Ok(Self {
            target,
            rx: Some(rx),
            tx: Some(tx),
            th: None,
        })
    }
}

impl Service for OtlpLogs {
    fn name(&self) -> &str {
        "otlp-logs"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let Some(rx) = self.rx.take() else {
            return Err(ServiceError("otlp logs already started".into()));
        };
        let target = self.target.clone();
        self.th = Some(
            thread::Builder::new()
                .name("otlp-logs".into())
                .spawn(move || {
                    while let Ok(first) = rx.recv() {
                        let mut batch = vec![first];
                        while batch.len() < BATCH {
                            match rx.try_recv() {
                                Ok(s) => batch.push(s),
                                Err(_) => break,
                            }
                        }
                        // not a tracing event: that would feed the queue it drains
                        if let Err(e) = post(&target, &batch_body(&batch)) {
                            eprintln!("otlp logs: {e}");
                        }
                    }
                })
                .map_err(|e| ServiceError(e.to_string()))?,
        );
        Ok(())
    }

    fn stop(&mut self) {
        drop(self.tx.take());
        // the installed layer keeps a sender: the worker ends with the process
        drop(self.th.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        time::Duration,
    };
    use tracing_subscriber::{layer::SubscriberExt, registry::Registry};

    fn layer(filter: &str, queue: usize) -> (OtlpLogsLayer, Receiver<String>) {
        let (tx, rx) = sync_channel(queue);
        (
            OtlpLogsLayer {
                tx,
                filter: parse_filter(filter).unwrap(),
            },
            rx,
        )
    }

    #[test]
    fn urls_and_filters_are_checked() {
        assert_eq!(parse_url("http://127.0.0.1:4318").unwrap().path, "/v1/logs");
        let e = parse_url("https://u:secret@collector.example.org").unwrap_err();
        assert!(e.contains("credentials") && !e.contains("secret"), "{e}");
        assert!(parse_filter("warn,xone_rpc=debug").is_ok());
        assert!(parse_filter("xone_rpc=loud").is_err());
    }

    /// A record inside an xOne trace span carries that span's ids; the filter holds per layer.
    #[test]
    fn a_record_carries_the_span_ids_and_the_filter_holds() {
        let (l, rx) = layer("info", 8);
        let f = l.filter.clone();
        let sub = Registry::default().with(l.with_filter(f));
        let mut id = 0;
        tracing::subscriber::with_default(sub, || {
            let s = tracing::trace_span!(target: TRACE_TARGET, "import", number = 7u64);
            id = s.id().map(|i| i.into_u64()).unwrap_or(0);
            let _g = s.entered();
            tracing::info!(target: "xone_sync", block = 7u64, "imported");
            tracing::debug!(target: "xone_sync", "not exported at info");
        });
        let rec = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(rx.try_recv().is_err(), "the debug record is filtered");
        assert!(id != 0);
        assert!(rec.contains(&format!(r#""traceId":"{id:032x}""#)), "{rec}");
        assert!(rec.contains(&format!(r#""spanId":"{id:016x}""#)), "{rec}");
        assert!(rec.contains(r#""severityText":"INFO""#), "{rec}");
        assert!(
            rec.contains(r#""body":{"stringValue":"imported"}"#),
            "{rec}"
        );
        assert!(rec.contains(r#""stringValue":"xone_sync""#), "{rec}");
    }

    #[test]
    fn a_full_queue_drops_counts_and_never_blocks() {
        let (l, rx) = layer("info", 1);
        let f = l.filter.clone();
        let sub = Registry::default().with(l.with_filter(f));
        let before = dropped();
        tracing::subscriber::with_default(sub, || {
            for i in 0..5u64 {
                tracing::warn!(target: "xone", i, "flood");
            }
        });
        assert_eq!(dropped() - before, 4);
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn a_batch_is_posted_to_the_logs_path() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (got_tx, got_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = got_tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
        });
        let t = parse_url(&format!("http://{addr}")).unwrap();
        let rec = encode_record(
            1,
            &Level::WARN,
            "xone",
            &[("message".into(), "hi".into())],
            None,
        );
        post(&t, &batch_body(&[rec])).unwrap();
        let req = got_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(req.contains("POST /v1/logs"), "{req}");
        assert!(req.contains("\"resourceLogs\""), "{req}");
        assert!(req.contains("\"severityNumber\":13"), "{req}");
        assert!(!req.contains("traceId"), "{req}");
        server.join().unwrap();
    }
}
