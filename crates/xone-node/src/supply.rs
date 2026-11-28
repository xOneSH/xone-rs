//! #2310 `--vmtrace supply`: a live supply tracer, as geth `--vmtrace supply`.
//!
//! For each block the node executes, the executor compares the parent state with the block's new
//! account values and hands one record to [`SupplyTracer::record`]. A bounded queue feeds a writer
//! thread that appends JSON lines and rotates the file at `maxSize`; a full queue drops the record
//! and counts it, so import never waits on the file. Records carry raw balance deltas only: XDPoS
//! rewards appear in the delta of the epoch-switch block and are not split out.

use alloy_primitives::{Address, B256};
use num_bigint::BigUint;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::OnceLock;

/// The default rotation size: 256 MiB.
pub const DEFAULT_MAX_SIZE: u64 = 256 << 20;
/// Records queued for the writer before new ones are dropped.
const QUEUE: usize = 4096;

static TRACER: OnceLock<SupplyTracer> = OnceLock::new();
static DROPPED: AtomicU64 = AtomicU64::new(0);
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// `xone_supply_records_dropped_total`.
pub fn dropped() -> u64 {
    DROPPED.load(Relaxed)
}

/// `xone_supply_records_total`.
pub fn written() -> u64 {
    WRITTEN.load(Relaxed)
}

/// The installed tracer, if `--vmtrace supply` is on.
pub fn tracer() -> Option<&'static SupplyTracer> {
    TRACER.get()
}

/// Install the tracer for this process; a second call keeps the first.
pub fn install(t: SupplyTracer) {
    let _ = TRACER.set(t);
}

/// `--vmtrace.jsonconfig`: `{"path": "...", "maxSize": <bytes>}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplyConfig {
    pub path: PathBuf,
    pub max_size: u64,
}

impl SupplyConfig {
    /// Parse the JSON config; `datadir` gives the default path `<datadir>/xone/supply.jsonl`.
    pub fn parse(json: Option<&str>, datadir: &Path) -> Result<Self, String> {
        let mut c = Self {
            path: datadir.join("xone").join("supply.jsonl"),
            max_size: DEFAULT_MAX_SIZE,
        };
        let Some(json) = json.filter(|s| !s.trim().is_empty()) else {
            return Ok(c);
        };
        let v: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("not JSON: {e}"))?;
        let obj = v.as_object().ok_or("a JSON object")?;
        for (k, val) in obj {
            match k.as_str() {
                "path" => {
                    let p = val
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or("path: a string")?;
                    c.path = PathBuf::from(p);
                }
                "maxSize" => {
                    c.max_size = val
                        .as_u64()
                        .filter(|n| *n >= 4096)
                        .ok_or("maxSize: bytes, at least 4096")?;
                }
                other => return Err(format!("unknown key {other:?} (path, maxSize)")),
            }
        }
        Ok(c)
    }
}

/// Check a `--vmtrace` name: `supply` and `firehose` (#2665) are built in.
pub fn check_name(name: &str) -> Result<(), String> {
    match name {
        "supply" | "firehose" => Ok(()),
        other => Err(format!(
            "unknown tracer {other:?}: the built-in tracers are: supply, firehose"
        )),
    }
}

/// The balance change of one account in one block.
#[derive(Debug, Clone)]
pub struct Change {
    pub address: Address,
    pub before: BigUint,
    pub after: BigUint,
}

/// One block's supply record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub number: u64,
    pub hash: B256,
    pub parent: B256,
    pub minted: BigUint,
    pub destroyed: BigUint,
    pub coinbase_delta: (bool, BigUint),
    pub base_fee_total: Option<BigUint>,
    pub accounts: usize,
}

impl Record {
    /// Sum the increases and decreases of `changes`; `coinbase` gets its own signed delta.
    pub fn of(
        number: u64,
        hash: B256,
        parent: B256,
        coinbase: Address,
        base_fee_total: Option<BigUint>,
        changes: &[Change],
    ) -> Self {
        let mut minted = BigUint::default();
        let mut destroyed = BigUint::default();
        let mut coinbase_delta = (false, BigUint::default());
        for c in changes {
            let d = signed(&c.before, &c.after);
            if d.0 {
                destroyed += &d.1;
            } else {
                minted += &d.1;
            }
            if c.address == coinbase {
                coinbase_delta = d;
            }
        }
        Self {
            number,
            hash,
            parent,
            minted,
            destroyed,
            coinbase_delta,
            base_fee_total,
            accounts: changes.len(),
        }
    }

    /// The net supply change: minted minus destroyed, as (negative, magnitude).
    pub fn delta(&self) -> (bool, BigUint) {
        signed(&self.destroyed, &self.minted)
    }

    /// One JSON line; amounts are decimal wei strings (XDC balances can pass 2^256).
    pub fn json(&self) -> String {
        let s = |(neg, m): (bool, BigUint)| {
            if neg && m != BigUint::default() {
                format!("-{m}")
            } else {
                m.to_string()
            }
        };
        let v = serde_json::json!({
            "block": self.number,
            "hash": format!("{:#x}", self.hash),
            "parentHash": format!("{:#x}", self.parent),
            "minted": self.minted.to_string(),
            "destroyed": self.destroyed.to_string(),
            "delta": s(self.delta()),
            "coinbaseDelta": s(self.coinbase_delta.clone()),
            "baseFeeTotal": self.base_fee_total.as_ref().map(ToString::to_string),
            "accounts": self.accounts,
        });
        v.to_string()
    }
}

/// The record of an executed block, from the parent state and the block's diff.
pub fn of_block(
    parent: &dyn xone_state::StateRead,
    header: &xone_primitives::Header,
    diff: &xone_state::StateDiff,
    gas_used: u64,
) -> Record {
    let big = |b: &xone_primitives::WideBalance| BigUint::from_bytes_be(&b.to_be_bytes());
    let changes: Vec<Change> = diff
        .accounts
        .iter()
        .filter_map(|(a, post)| {
            let before = parent
                .account(*a)
                .map(|x| big(&x.balance))
                .unwrap_or_default();
            let after = post.as_ref().map(|x| big(&x.balance)).unwrap_or_default();
            (before != after).then_some(Change {
                address: *a,
                before,
                after,
            })
        })
        .collect();
    let base_fee_total = header
        .base_fee
        .map(|f| BigUint::from_bytes_be(&f.to_be_bytes::<32>()) * BigUint::from(gas_used));
    Record::of(
        header.number,
        header.hash(),
        header.parent_hash,
        header.coinbase,
        base_fee_total,
        &changes,
    )
}

/// `after - before` as (negative, magnitude).
fn signed(before: &BigUint, after: &BigUint) -> (bool, BigUint) {
    if after >= before {
        (false, after - before)
    } else {
        (true, before - after)
    }
}

/// The running tracer: a bounded queue to the writer thread.
#[derive(Debug)]
pub struct SupplyTracer {
    tx: SyncSender<String>,
}

impl SupplyTracer {
    /// Open (append) the file and start the writer thread.
    pub fn start(cfg: SupplyConfig) -> std::io::Result<Self> {
        if let Some(dir) = cfg.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let file = open(&cfg.path)?;
        let (tx, rx) = sync_channel::<String>(QUEUE);
        std::thread::Builder::new()
            .name("xone-supply".into())
            .spawn(move || {
                let mut w = Writer::new(cfg, file);
                while let Ok(line) = rx.recv() {
                    if let Err(e) = w.write(&line) {
                        tracing::warn!(target: "xone::supply", error = %e, "supply record not written");
                        DROPPED.fetch_add(1, Relaxed);
                    }
                }
            })?;
        Ok(Self { tx })
    }

    /// Queue a record; drop and count it when the writer is behind.
    pub fn record(&self, r: &Record) {
        match self.tx.try_send(r.json()) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                DROPPED.fetch_add(1, Relaxed);
            }
        }
    }
}

fn open(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Appends lines and rotates to `<path>.1` when the file would pass `max_size`.
struct Writer {
    cfg: SupplyConfig,
    file: std::io::BufWriter<std::fs::File>,
    size: u64,
}

impl Writer {
    fn new(cfg: SupplyConfig, file: std::fs::File) -> Self {
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Self {
            cfg,
            file: std::io::BufWriter::new(file),
            size,
        }
    }

    fn write(&mut self, line: &str) -> std::io::Result<()> {
        let n = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if self.size > 0 && self.size.saturating_add(n) > self.cfg.max_size {
            self.file.flush()?;
            let mut old = self.cfg.path.clone().into_os_string();
            old.push(".1");
            std::fs::rename(&self.cfg.path, PathBuf::from(old))?;
            self.file = std::io::BufWriter::new(open(&self.cfg.path)?);
            self.size = 0;
        }
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.flush()?;
        self.size = self.size.saturating_add(n);
        WRITTEN.fetch_add(1, Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-supply-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn b(n: u64) -> BigUint {
        BigUint::from(n)
    }

    #[test]
    fn record_sums_increases_and_decreases() {
        let cb = Address::repeat_byte(0xcb);
        let changes = [
            Change {
                address: Address::repeat_byte(1),
                before: b(100),
                after: b(40),
            },
            Change {
                address: Address::repeat_byte(2),
                before: b(0),
                after: b(50),
            },
            Change {
                address: cb,
                before: b(10),
                after: b(25),
            },
        ];
        let r = Record::of(
            7,
            B256::repeat_byte(7),
            B256::repeat_byte(6),
            cb,
            Some(b(5)),
            &changes,
        );
        assert_eq!(r.minted, b(65));
        assert_eq!(r.destroyed, b(60));
        assert_eq!(r.delta(), (false, b(5)));
        assert_eq!(r.coinbase_delta, (false, b(15)));
        let v: serde_json::Value = serde_json::from_str(&r.json()).unwrap();
        assert_eq!(v["block"], 7);
        assert_eq!(v["delta"], "5");
        assert_eq!(v["baseFeeTotal"], "5");
        assert_eq!(v["accounts"], 3);
    }

    #[test]
    fn burn_gives_a_negative_delta_and_wide_values_stay_exact() {
        let wide = BigUint::from(1u8) << 300u32;
        let changes = [Change {
            address: Address::repeat_byte(1),
            before: wide.clone() + b(9),
            after: wide,
        }];
        let r = Record::of(1, B256::ZERO, B256::ZERO, Address::ZERO, None, &changes);
        let v: serde_json::Value = serde_json::from_str(&r.json()).unwrap();
        assert_eq!(v["delta"], "-9");
        assert_eq!(v["coinbaseDelta"], "0");
        assert!(v["baseFeeTotal"].is_null());
    }

    struct Parent(std::collections::BTreeMap<Address, xone_state::Account>);
    impl xone_state::StateRead for Parent {
        fn account(&self, a: Address) -> Option<xone_state::Account> {
            self.0.get(&a).cloned()
        }
        fn storage(&self, _: Address, _: B256) -> alloy_primitives::U256 {
            alloy_primitives::U256::ZERO
        }
    }

    fn acct(wei: u64) -> xone_state::Account {
        xone_state::Account {
            balance: xone_primitives::WideBalance::from_be_bytes(&wei.to_be_bytes()),
            ..Default::default()
        }
    }

    #[test]
    fn block_record_reads_the_parent_and_the_diff() {
        let (a, x, c, cb) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
            Address::repeat_byte(0xcb),
        );
        let parent = Parent(
            [(a, acct(100)), (x, acct(7)), (cb, acct(1))]
                .into_iter()
                .collect(),
        );
        let mut diff = xone_state::StateDiff::default();
        diff.accounts.insert(a, Some(acct(70))); // paid 30
        diff.accounts.insert(x, None); // destroyed 7
        diff.accounts.insert(c, Some(acct(20))); // new account
        diff.accounts.insert(cb, Some(acct(11))); // fees 10
        let header = xone_primitives::Header {
            number: 9,
            coinbase: cb,
            base_fee: Some(alloy_primitives::U256::from(2u64)),
            ..Default::default()
        };
        let r = of_block(&parent, &header, &diff, 5);
        assert_eq!((r.minted.clone(), r.destroyed.clone()), (b(30), b(37)));
        assert_eq!(r.delta(), (true, b(7)));
        assert_eq!(r.coinbase_delta, (false, b(10)));
        assert_eq!(r.base_fee_total, Some(b(10)));
        assert_eq!((r.number, r.hash, r.accounts), (9, header.hash(), 4));
    }

    #[test]
    fn config_parses_and_refuses_unknown_keys() {
        let d = Path::new("/d");
        let c = SupplyConfig::parse(None, d).unwrap();
        assert_eq!(c.path, Path::new("/d/xone/supply.jsonl"));
        assert_eq!(c.max_size, DEFAULT_MAX_SIZE);
        let c = SupplyConfig::parse(Some(r#"{"path":"/t/s.jsonl","maxSize":8192}"#), d).unwrap();
        assert_eq!(
            (c.path.as_path(), c.max_size),
            (Path::new("/t/s.jsonl"), 8192)
        );
        assert!(SupplyConfig::parse(Some(r#"{"file":"x"}"#), d).is_err());
        assert!(SupplyConfig::parse(Some(r#"{"maxSize":10}"#), d).is_err());
        assert!(SupplyConfig::parse(Some("nope"), d).is_err());
        assert!(check_name("supply").is_ok());
        assert!(check_name("callTracer").is_err());
    }

    #[test]
    fn writer_rotates_at_max_size() {
        let dir = tmp("rotate");
        let path = dir.join("s.jsonl");
        let cfg = SupplyConfig {
            path: path.clone(),
            max_size: 4096,
        };
        let mut w = Writer::new(cfg, open(&path).unwrap());
        let line = "x".repeat(1000);
        for _ in 0..6 {
            w.write(&line).unwrap();
        }
        let old = std::fs::read_to_string(dir.join("s.jsonl.1")).unwrap();
        let cur = std::fs::read_to_string(&path).unwrap();
        assert_eq!(old.lines().count(), 4);
        assert_eq!(cur.lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tracer_writes_lines_through_the_queue() {
        let dir = tmp("queue");
        let path = dir.join("q.jsonl");
        let t = SupplyTracer::start(SupplyConfig {
            path: path.clone(),
            max_size: DEFAULT_MAX_SIZE,
        })
        .unwrap();
        let r = Record::of(3, B256::ZERO, B256::ZERO, Address::ZERO, None, &[]);
        t.record(&r);
        t.record(&r);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .count()
            < 2
        {
            assert!(std::time::Instant::now() < deadline, "records not written");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
