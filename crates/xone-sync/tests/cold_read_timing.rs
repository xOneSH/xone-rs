#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // test code; the knobs are environment reads
//! The time of a state read below the in-memory window over a real MDBX store while the head
//! moves. Synthetic blocks (no execution), one committed between steps. Lab timing on the build
//! host, not a performance claim. Ignored: run it by hand with
//! `cargo test --release -p xone-sync --test cold_read_timing -- --ignored --nocapture`.
//! Knobs: `COLD_BLOCKS` (blocks before timing, default 4300), `COLD_ROWS` (account + slot rows a
//! block, default 600), `COLD_STEPS` (head moves timed, default 20; four head moves a step), `COLD_ROOT_STEPS` (default 5).

use alloy_primitives::{keccak256, Address, B256, U256};
use std::{hint::black_box, time::Instant};
use xone_db::segments::OsDir;
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, MemFlat, StateDiff};
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Record, Store},
};

const DEPTHS: [u64; 4] = [129, 512, 1024, 4096];
const POOL: u64 = 20_000;
const CONTRACTS: u64 = 64;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn addr(i: u64) -> Address {
    Address::from_slice(&keccak256(i.to_be_bytes())[..20])
}

fn contract(i: u64) -> Address {
    addr(1_000_000 + i)
}

fn slot(i: u64) -> B256 {
    B256::from(U256::from(i))
}

/// A cheap deterministic mix, so blocks touch spread keys with some overlap.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn diff(n: u64, rows: u64) -> StateDiff {
    let mut d = StateDiff::default();
    let accounts = rows / 3;
    for j in 0..accounts {
        let a = addr(mix(n * 10_007 + j) % POOL);
        d.accounts.insert(
            a,
            Some(Account {
                nonce: n,
                balance: WideBalance::from(U256::from(n * 1_000 + j)),
                ..Account::default()
            }),
        );
    }
    for j in 0..rows - accounts {
        let r = mix(n * 7_919 + j + 1);
        d.storage.insert(
            (contract(r % CONTRACTS), slot((r >> 8) % 4_096)),
            U256::from(n + 1),
        );
    }
    for c in 0..CONTRACTS {
        d.accounts.entry(contract(c)).or_insert_with(|| {
            Some(Account {
                nonce: 1,
                ..Account::default()
            })
        });
    }
    d
}

fn header(n: u64, parent: B256) -> Header {
    Header {
        number: n,
        parent_hash: parent,
        ..Header::default()
    }
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i]
}

fn line(name: &str, v: &mut [f64]) {
    let (p50, p99) = (pct(v, 0.5), pct(v, 0.99));
    let max = v.iter().copied().fold(0.0, f64::max);
    println!(
        "TIMING {name} n={} p50_ms={p50:.3} p99_ms={p99:.3} max_ms={max:.3}",
        v.len()
    );
}

#[test]
#[ignore = "timing: run by hand"]
fn cold_reads_with_a_moving_head() {
    let blocks = env("COLD_BLOCKS", 4_300);
    let rows = env("COLD_ROWS", 600);
    let steps = env("COLD_STEPS", 20);
    let root_steps = env("COLD_ROOT_STEPS", 5);
    let dir = std::env::temp_dir().join(format!("xone-cold-timing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        retention: blocks + 4 * steps + root_steps + 8,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg).unwrap();
    let mut flat = MemFlat::default();
    use xone_state::FlatWrite;
    for i in 0..POOL {
        flat.set_account(
            addr(i),
            Some(Account {
                balance: WideBalance::from(U256::from(i)),
                ..Account::default()
            }),
        );
    }
    let g = header(0, B256::ZERO);
    let mut hashes = vec![g.hash()];
    s.init_anchor(g, flat).unwrap();
    let mut commit_ms = Vec::new();
    let commit = |s: &mut MdbxStore<OsDir>, hashes: &mut Vec<B256>| -> f64 {
        let n = hashes.len() as u64;
        let h = header(n, *hashes.last().unwrap());
        hashes.push(h.hash());
        let rec = Record {
            block: Block::new(h, Default::default()),
            receipts: vec![],
            diff: diff(n, rows),
            aux: Default::default(),
        };
        let t = Instant::now();
        s.commit_block(&rec, None).unwrap();
        t.elapsed().as_secs_f64() * 1e3
    };
    let t = Instant::now();
    for _ in 0..blocks {
        commit(&mut s, &mut hashes);
    }
    println!(
        "SETUP blocks={blocks} rows={rows} fill_s={:.1}",
        t.elapsed().as_secs_f64()
    );

    let mut probe = 0u64;
    let mut next = || {
        probe += 1;
        mix(probe ^ 0x5208)
    };
    // one request: open the state of `h` and read; returns ms
    let read = |s: &MdbxStore<OsDir>, h: B256, kind: usize, r: u64| -> f64 {
        let t = Instant::now();
        let v = s.state_at(h).unwrap();
        match kind {
            // eth_getBalance of a pool account
            0 => {
                black_box(v.account(addr(r % POOL)));
            }
            // eth_getStorageAt of a written slot
            1 => {
                black_box(v.storage(contract(r % CONTRACTS), slot((r >> 8) % 4_096)));
            }
            // an account no block touches: every cold block is looked at for it
            2 => {
                black_box(v.account(addr(POOL + 7 + r % 1_000)));
            }
            // an eth_call-like read of 32 keys from one state
            _ => {
                for k in 0..16 {
                    black_box(v.account(addr((r + k * 977) % POOL)));
                    black_box(v.storage(contract((r + k) % CONTRACTS), slot((r + k * 31) % 4_096)));
                }
            }
        }
        drop(v);
        t.elapsed().as_secs_f64() * 1e3
    };
    let names = ["getBalance", "getStorageAt", "untouched", "call32"];
    let mut fixed_depth: Vec<[Vec<f64>; 4]> = DEPTHS.iter().map(|_| Default::default()).collect();
    let mut fixed_block: Vec<[Vec<f64>; 4]> = DEPTHS.iter().map(|_| Default::default()).collect();
    let pinned: Vec<u64> = DEPTHS.iter().map(|d| hashes.len() as u64 - 1 - d).collect();
    // each request kind gets its own head move, so none of them finds the merge of another
    for _ in 0..steps {
        for k in 0..4 {
            commit_ms.push(commit(&mut s, &mut hashes));
            let head = hashes.len() as u64 - 1;
            let r = next();
            for (i, d) in DEPTHS.iter().enumerate() {
                fixed_depth[i][k].push(read(&s, hashes[(head - d) as usize], k, r));
            }
            for (i, n) in pinned.iter().enumerate() {
                fixed_block[i][k].push(read(&s, hashes[*n as usize], k, r));
            }
        }
    }
    for (i, d) in DEPTHS.iter().enumerate() {
        for (k, name) in names.iter().enumerate() {
            line(&format!("fixed_depth d={d} {name}"), &mut fixed_depth[i][k]);
            line(&format!("fixed_block d={d} {name}"), &mut fixed_block[i][k]);
        }
    }
    line("commit", &mut commit_ms);

    // root_with_at: the root of an empty diff on a block below the head (a sibling's parent)
    let mut roots: Vec<Vec<f64>> = DEPTHS.iter().map(|_| Vec::new()).collect();
    for _ in 0..root_steps {
        commit(&mut s, &mut hashes);
        let head = hashes.len() as u64 - 1;
        for (i, d) in DEPTHS.iter().enumerate() {
            let t = Instant::now();
            let v = s.state_at(hashes[(head - d) as usize]).unwrap();
            let _ = v.root_with(&StateDiff::default()).unwrap();
            roots[i].push(t.elapsed().as_secs_f64() * 1e3);
        }
    }
    for (i, d) in DEPTHS.iter().enumerate() {
        line(&format!("root_with_at d={d}"), &mut roots[i]);
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
