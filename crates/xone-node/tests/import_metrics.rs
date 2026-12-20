#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The block import metrics on every import path: a staged run (`Core::import_run`, the
//! catch-up and follower path, with and without `--sync.overlap`) and a single import
//! (`Core::import`, a p2p `NewBlock` or a sealed block) both record `xone_block_import_seconds`,
//! the last-block gauges, the import gas counter and the head received time.

mod common;

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::observe::metrics::{encode, unix_ms, Snapshot};
use xone_node::services::core::{now, Core};

const N: usize = 40;

fn open(name: &str) -> (std::path::PathBuf, Core) {
    let dir = scratch(name);
    let net = Network::Apothem;
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    (dir, core)
}

fn scrape(core: &Core) -> String {
    encode(&Snapshot {
        import: core.import_tallies.snapshot(),
        ..Snapshot::default()
    })
}

fn value(text: &str, name: &str) -> f64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

fn staged(name: &str, overlap: bool) {
    let blocks = vectors(N);
    let (dir, core) = open(name);
    core.chain.set_overlap(overlap);
    let before = scrape(&core);
    assert_eq!(value(&before, "xone_block_import_seconds_count"), 0.0);
    assert!(!before.contains("xone_head_block_received_timestamp_seconds"));

    // one block of the run was announced before the run reached it: its received time is that
    // announcement, not its import
    let last = blocks[N].header.hash();
    let announced = unix_ms() - 5_000;
    core.import_tallies.seen(last, announced);

    // two runs, as the follower imports batch after batch
    let half = N / 2;
    let run = |r: &[xone_net::eth::Block]| r.iter().map(parts).collect::<Vec<_>>();
    assert_eq!(
        core.import_run(run(&blocks[1..=half]), now()).unwrap(),
        half
    );
    let mid = scrape(&core);
    assert_eq!(
        value(&mid, "xone_block_import_seconds_count"),
        half as f64,
        "{mid}"
    );
    assert_eq!(
        value(&mid, "xone_block_gas_used"),
        blocks[half].header.gas_used as f64
    );
    let received_mid = value(&mid, "xone_head_block_received_timestamp_seconds");
    assert!(
        received_mid * 1000.0 > (announced + 4_000) as f64,
        "{received_mid}"
    );

    assert_eq!(
        core.import_run(run(&blocks[half + 1..]), now()).unwrap(),
        N - half
    );
    assert_eq!(core.head(), (N as u64, last));
    let out = scrape(&core);
    let gas: u64 = blocks[1..].iter().map(|b| b.header.gas_used).sum();
    assert_eq!(value(&out, "xone_block_import_seconds_count"), N as f64);
    assert_eq!(value(&out, "xone_block_import_gas_total"), gas as f64);
    assert_eq!(value(&out, "xone_gas_imported_total"), gas as f64);
    assert_eq!(
        value(&out, "xone_block_gas_used"),
        blocks[N].header.gas_used as f64
    );
    let sum = value(&out, "xone_block_import_seconds_sum");
    let last_s = value(&out, "xone_block_import_last_seconds");
    assert!(sum > 0.0 && last_s > 0.0 && last_s <= sum, "{sum} {last_s}");
    // the head is the announced block: the received time is the announcement
    assert_eq!(
        value(&out, "xone_head_block_received_timestamp_seconds"),
        announced as f64 / 1000.0
    );
    // the staged run also counts the transactions of its blocks
    let txs: usize = blocks[1..].iter().map(|b| b.transactions.len()).sum();
    let counted: u64 = core.import_tallies.snapshot().txs.iter().flatten().sum();
    assert_eq!(counted, txs as u64);
    drop(core);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn staged_run_records_import_metrics() {
    staged("import-metrics-staged", false);
}

#[test]
fn staged_overlapped_run_records_import_metrics() {
    staged("import-metrics-overlap", true);
}

/// A single import (a p2p `NewBlock`, a sealed block) updates the same series block by block.
#[test]
fn single_import_records_import_metrics() {
    let blocks = vectors(6);
    let (dir, core) = open("import-metrics-single");
    let mut prev_received = 0.0;
    for (i, b) in blocks[1..].iter().enumerate() {
        let (h, body) = parts(b);
        let t = unix_ms();
        core.import(h, body, now()).unwrap();
        let out = scrape(&core);
        assert_eq!(
            value(&out, "xone_block_import_seconds_count"),
            (i + 1) as f64
        );
        assert_eq!(value(&out, "xone_block_gas_used"), b.header.gas_used as f64);
        assert!(value(&out, "xone_block_import_last_seconds") > 0.0);
        // no announcement: the head's received time is when it became the head
        let r = value(&out, "xone_head_block_received_timestamp_seconds");
        assert!(r * 1000.0 >= t as f64 && r >= prev_received, "{r} {t}");
        prev_received = r;
    }
    drop(core);
    let _ = std::fs::remove_dir_all(dir);
}

/// The kept-trie series follow the store after a staged run, which never goes through
/// `Core::import`: the periodic sample publishes them.
#[test]
fn trie_cache_series_follow_a_staged_run() {
    use xone_node::services::core::Opts;
    let blocks = vectors(10);
    let dir = scratch("trie-cache-staged");
    let net = Network::Apothem;
    let core = Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        Opts {
            disk_state: true,
            trie_cache_mb: 8,
            ..Opts::default()
        },
    )
    .unwrap();
    // a stale value from an earlier import
    xone_node::observe::metrics::set_trie_cache(&xone_state::TrieCacheStats {
        tries: 77,
        ..Default::default()
    });
    let run: Vec<_> = blocks[1..=10].iter().map(parts).collect();
    assert_eq!(core.import_run(run, now()).unwrap(), 10);
    core.sample_trie_cache();
    let want = core.chain.with_store(|s| s.trie_cache_stats());
    let out = scrape(&core);
    assert_eq!(
        value(&out, "xone_trie_cache_storage_tries"),
        want.tries as f64
    );
    assert_eq!(value(&out, "xone_trie_cache_bytes"), want.bytes as f64);
    assert_eq!(value(&out, "xone_trie_cache_hits_total"), want.hits as f64);
    drop(core);
    let _ = std::fs::remove_dir_all(dir);
}
