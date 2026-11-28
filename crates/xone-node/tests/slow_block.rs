#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--debug.logslowblock` (#226): threshold 0 logs every imported block, a threshold no block
//! reaches and the default (off) log none; the import result is the same either way.

mod common;

use std::{
    sync::{atomic::Ordering, Mutex},
    time::Duration,
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core};

const N: usize = 6;

/// The two tests share one `tracing` callsite; a scoped subscriber on one thread races the callsite
/// interest cache of the other, so the tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn import_with(tag: &str, threshold: Option<Duration>) -> (u64, (u64, alloy_primitives::B256)) {
    let dir = scratch(tag);
    let net = Network::Apothem;
    let mut core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    core.slow_block = threshold;
    for b in &vectors(N)[1..] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    (core.slow_blocks.load(Ordering::Relaxed), core.head())
}

#[test]
fn threshold_zero_logs_every_block_and_off_logs_none() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (all, head) = import_with("slow-all", Some(Duration::ZERO));
    assert_eq!(all, N as u64);
    let (none, head_off) = import_with("slow-off", None);
    assert_eq!(none, 0);
    let (high, _) = import_with("slow-high", Some(Duration::from_secs(3600)));
    assert_eq!(high, 0);
    assert_eq!(head, head_off);
    assert_eq!(head.0, N as u64);
}

/// The slow-block line is a warn record of the node's logger (geth `log.Warn(string(jsonBytes))`), so
/// `--log.format` and the verbosity apply to it; its message is the JSON object.
#[test]
fn the_slow_block_line_is_a_warn_record_with_the_json_message() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::{layer::SubscriberExt, Layer, Registry};

    struct Msg(String);
    impl tracing::field::Visit for Msg {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            if f.name() == "message" {
                self.0 = format!("{v:?}");
            }
        }
    }
    struct Capture(Arc<Mutex<Vec<(tracing::Level, String)>>>);
    impl<S: tracing::Subscriber> Layer<S> for Capture {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            let mut m = Msg(String::new());
            e.record(&mut m);
            self.0.lock().unwrap().push((*e.metadata().level(), m.0));
        }
    }
    let seen = Arc::new(Mutex::new(vec![]));
    let sub = Registry::default().with(Capture(seen.clone()));
    tracing::subscriber::with_default(sub, || {
        import_with("slow-record", Some(Duration::ZERO));
    });
    let lines: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, m)| m.contains("\"number\""))
        .cloned()
        .collect();
    assert_eq!(lines.len(), N);
    for (level, msg) in lines {
        assert_eq!(level, tracing::Level::WARN);
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert!(v["block"]["number"].as_u64().is_some(), "{msg}");
    }
}
