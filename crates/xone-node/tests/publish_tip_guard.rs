#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Import used to pass `hist.read().tip()` straight into `publish`, so the history
//! read guard lived for the whole fan-out (hooks, subscribers, and a second history
//! read for finalized heads). A hook that tries to take the write side of that lock
//! succeeds only when the guard has already been dropped.

mod common;

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::{
    hooks::{ChainEvent, LiveHooks},
    services::core::{now, Core},
};

struct Probe {
    core: OnceLock<Arc<Core>>,
    write_ok: AtomicBool,
}

impl LiveHooks for Probe {
    fn on_block(&self, _ev: ChainEvent<'_>) {
        let core = self
            .core
            .get()
            .expect("the core is set before the first import");
        if core.hist.inner.try_write().is_ok() {
            self.write_ok.store(true, Ordering::Relaxed);
        }
    }
}

fn open(name: &str) -> (std::path::PathBuf, Arc<Core>, Arc<Probe>) {
    let dir = scratch(name);
    let net = Network::Apothem;
    let core =
        Arc::new(Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap());
    let probe = Arc::new(Probe {
        core: OnceLock::new(),
        write_ok: AtomicBool::new(false),
    });
    probe.core.set(core.clone()).ok().expect("set once");
    core.add_hook(probe.clone());
    (dir, core, probe)
}

#[test]
fn import_drops_the_history_read_guard_before_publish_hooks() {
    let blocks = vectors(2);
    let (dir, core, probe) = open("publish-tip-guard");

    let (h, body) = parts(&blocks[1]);
    core.import(h, body, now()).unwrap();
    assert!(
        probe.write_ok.load(Ordering::Relaxed),
        "import must drop the history read guard before notifying hooks"
    );

    probe.write_ok.store(false, Ordering::Relaxed);
    core.import_run(vec![parts(&blocks[2])], now()).unwrap();
    assert!(
        probe.write_ok.load(Ordering::Relaxed),
        "import_run must drop the history read guard before notifying hooks"
    );

    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}
