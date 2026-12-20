//! Optional persistent Parity `trace_*` store.
//!
//! Off by default: no side database is opened and RPC results are unchanged. When `--trace.store`
//! is on, flat call traces are written after a block becomes canonical (a hook, so import never
//! waits and a store error never changes the chain) into `<datadir>/xone/tracestore`, and
//! `trace_block` / `trace_transaction` / `trace_get` / `trace_filter` read them first. Rows older
//! than `--trace.store.blocks` (0: keep all) are dropped after each write. A reorg deletes the
//! displaced block.

use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Sender},
        Arc, Mutex, Weak,
    },
    thread,
};

use alloy_primitives::{Address, B256};
use serde_json::Value;
use xone_db::mdbx::Env;
use xone_rpc::flat::{flat, Where};

use crate::{
    hooks::{ChainEvent, LiveHooks},
    services::core::Core,
};

const TRACES: &str = "traces";
const TX: &str = "tx";
const HASH: &str = "hash";

/// Parses `--trace.store.types`: `trace` and/or `rewards`, comma-separated, case-insensitive.
/// `rewards` is accepted and ignored: this node does not emit reward traces today.
pub fn parse_types(s: &str) -> Result<(bool, bool), String> {
    let mut trace = false;
    let mut rewards = false;
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        match p.to_ascii_lowercase().as_str() {
            "trace" => trace = true,
            "rewards" => rewards = true,
            other => {
                return Err(format!(
                    "trace.store.types: unknown kind {other:?} (expected trace or rewards)"
                ))
            }
        }
    }
    if !trace && !rewards {
        return Err("trace.store.types: name at least one kind (trace or rewards)".into());
    }
    Ok((trace, rewards))
}

struct BlockRow {
    hash: B256,
    number: u64,
    txs: Vec<TxRow>,
}

struct TxRow {
    hash: B256,
    traces: Vec<Value>,
}

enum Job {
    Write { number: u64, hash: B256 },
    Remove { number: u64, hash: B256 },
    Flush(Sender<()>),
}

/// The side MDBX store and its background writer.
pub struct TraceStore {
    env: Env,
    blocks_to_keep: u64,
    persist_trace: bool,
    tx: Mutex<Option<Sender<Job>>>,
    /// Set while a writer thread is running.
    running: AtomicBool,
}

impl TraceStore {
    /// Opens `<datadir>/xone/tracestore` and starts no writer until [`Self::start`].
    pub fn open(datadir: &Path, blocks_to_keep: u64, types: &str) -> Result<Arc<Self>, String> {
        let (persist_trace, _) = parse_types(types)?;
        let dir = store_dir(datadir);
        let env = Env::open(&dir, &[TRACES, TX, HASH]).map_err(|e| format!("trace store: {e}"))?;
        Ok(Arc::new(Self {
            env,
            blocks_to_keep,
            persist_trace,
            tx: Mutex::new(None),
            running: AtomicBool::new(false),
        }))
    }

    /// Starts the background writer that traces canonical blocks through `core`.
    pub fn start(self: &Arc<Self>, core: Weak<Core>) {
        if !self.persist_trace {
            return;
        }
        let (tx, rx) = mpsc::channel();
        *self.tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        self.running.store(true, Ordering::SeqCst);
        let store = self.clone();
        let _ = thread::Builder::new()
            .name("trace-store".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    match job {
                        Job::Flush(d) => {
                            let _ = d.send(());
                        }
                        Job::Remove { number, hash } => {
                            if let Err(e) = store.remove(number, hash) {
                                eprintln!("trace store: drop block {number}: {e}");
                            }
                        }
                        Job::Write { number, hash } => {
                            if let Some(core) = core.upgrade() {
                                match compute(&core, hash) {
                                    Ok(row) => {
                                        if let Err(e) = store.put_with_retry(&row) {
                                            eprintln!("trace store: write block {number}: {e}");
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("trace store: trace block {number}: {e}");
                                    }
                                }
                            }
                        }
                    }
                }
                store.running.store(false, Ordering::SeqCst);
            });
    }

    /// A live hook: queues a write or a delete; import does not wait.
    pub fn hook(self: &Arc<Self>, core: Weak<Core>) -> Arc<dyn LiveHooks> {
        self.start(core);
        Arc::new(TraceHook {
            store: self.clone(),
        })
    }

    fn send(&self, job: Job) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(job);
        }
    }

    /// Waits until jobs queued so far have been processed (tests).
    pub fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        self.send(Job::Flush(tx));
        let _ = rx.recv();
    }

    pub fn traces_of(&self, block: B256, index: Option<usize>) -> Option<Vec<Value>> {
        let row = self.load_block_by_hash(block)?;
        match index {
            None => Some(row.txs.into_iter().flat_map(|t| t.traces).collect()),
            Some(i) => row.txs.get(i).map(|t| t.traces.clone()),
        }
    }

    pub fn traces_of_tx(&self, tx: B256) -> Option<Vec<Value>> {
        let loc = self.tx_loc(tx)?;
        let row = self.load_block(loc.0, loc.1)?;
        row.txs.get(loc.2 as usize).map(|t| t.traces.clone())
    }

    fn tx_loc(&self, tx: B256) -> Option<(u64, B256, u64)> {
        let raw = self.env.read().ok()?.get_in(TX, tx.as_slice()).ok()??;
        if raw.len() != 8 + 32 + 8 {
            return None;
        }
        let number = u64::from_be_bytes(raw[0..8].try_into().ok()?);
        let hash = B256::from_slice(&raw[8..40]);
        let index = u64::from_be_bytes(raw[40..48].try_into().ok()?);
        Some((number, hash, index))
    }

    fn load_block_by_hash(&self, hash: B256) -> Option<BlockRow> {
        let raw = self.env.read().ok()?.get_in(HASH, hash.as_slice()).ok()??;
        if raw.len() != 8 {
            return None;
        }
        let number = u64::from_be_bytes(raw[0..8].try_into().ok()?);
        self.load_block(number, hash)
    }

    fn load_block(&self, number: u64, hash: B256) -> Option<BlockRow> {
        let key = block_key(number, hash);
        let raw = self.env.read().ok()?.get_in(TRACES, &key).ok()??;
        decode_row(&key, &raw)
    }

    fn put_with_retry(&self, row: &BlockRow) -> Result<(), String> {
        match self.write_row(row) {
            Ok(()) => Ok(()),
            Err(e) => self.write_row(row).map_err(|_| e),
        }
    }

    /// Writes one block's traces and prunes rows below the retention window.
    pub fn put(&self, number: u64, hash: B256, txs: Vec<(B256, Vec<Value>)>) -> Result<(), String> {
        self.write_row(&BlockRow {
            hash,
            number,
            txs: txs
                .into_iter()
                .map(|(hash, traces)| TxRow { hash, traces })
                .collect(),
        })
    }

    fn write_row(&self, row: &BlockRow) -> Result<(), String> {
        if !self.persist_trace {
            return Ok(());
        }
        let key = block_key(row.number, row.hash);
        let body = encode_row(row).map_err(|e| format!("encode: {e}"))?;
        let wr = self.env.write().map_err(|e| e.to_string())?;
        wr.put_in(TRACES, &key, &body).map_err(|e| e.to_string())?;
        wr.put_in(HASH, row.hash.as_slice(), &row.number.to_be_bytes())
            .map_err(|e| e.to_string())?;
        for (i, tx) in row.txs.iter().enumerate() {
            let mut loc = Vec::with_capacity(48);
            loc.extend_from_slice(&row.number.to_be_bytes());
            loc.extend_from_slice(row.hash.as_slice());
            loc.extend_from_slice(&(i as u64).to_be_bytes());
            wr.put_in(TX, tx.hash.as_slice(), &loc)
                .map_err(|e| e.to_string())?;
        }
        if self.blocks_to_keep > 0 && row.number >= self.blocks_to_keep {
            let cut = row.number - self.blocks_to_keep + 1;
            self.prune_below(&wr, cut)?;
        }
        wr.commit().map_err(|e| e.to_string())
    }

    fn prune_below(&self, wr: &xone_db::mdbx::Wr<'_>, cut: u64) -> Result<(), String> {
        let to = cut.to_be_bytes();
        let rows = wr
            .range_in(TRACES, &[], Some(&to))
            .map_err(|e| e.to_string())?;
        for (k, v) in rows {
            if let Some(row) = decode_row(&k, &v) {
                wr.del_in(HASH, row.hash.as_slice())
                    .map_err(|e| e.to_string())?;
                for tx in row.txs {
                    wr.del_in(TX, tx.hash.as_slice())
                        .map_err(|e| e.to_string())?;
                }
            }
            wr.del_in(TRACES, &k).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Drops a reorged block and its transaction index rows.
    pub fn remove(&self, number: u64, hash: B256) -> Result<(), String> {
        let key = block_key(number, hash);
        let existing = self
            .env
            .read()
            .ok()
            .and_then(|rd| rd.get_in(TRACES, &key).ok().flatten());
        let wr = self.env.write().map_err(|e| e.to_string())?;
        if let Some(raw) = existing {
            if let Some(row) = decode_row(&key, &raw) {
                wr.del_in(HASH, row.hash.as_slice())
                    .map_err(|e| e.to_string())?;
                for tx in row.txs {
                    wr.del_in(TX, tx.hash.as_slice())
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        wr.del_in(TRACES, &key).map_err(|e| e.to_string())?;
        wr.commit().map_err(|e| e.to_string())
    }
}

fn store_dir(datadir: &Path) -> PathBuf {
    datadir.join("xone").join("tracestore")
}

fn block_key(number: u64, hash: B256) -> Vec<u8> {
    let mut k = Vec::with_capacity(40);
    k.extend_from_slice(&number.to_be_bytes());
    k.extend_from_slice(hash.as_slice());
    k
}

fn encode_row(row: &BlockRow) -> Result<Vec<u8>, serde_json::Error> {
    let txs: Vec<Value> = row
        .txs
        .iter()
        .map(|t| {
            serde_json::json!({
                "hash": format!("{:#x}", t.hash),
                "traces": t.traces,
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "hash": format!("{:#x}", row.hash),
        "number": row.number,
        "txs": txs,
    }))
}

fn decode_row(key: &[u8], raw: &[u8]) -> Option<BlockRow> {
    if key.len() != 40 {
        return None;
    }
    let number = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let hash = B256::from_slice(&key[8..40]);
    let v: Value = serde_json::from_slice(raw).ok()?;
    let mut txs = Vec::new();
    for t in v.get("txs")?.as_array()? {
        let h = t.get("hash")?.as_str()?;
        let hash = h.parse().ok()?;
        let traces = t.get("traces")?.as_array()?.clone();
        txs.push(TxRow { hash, traces });
    }
    Some(BlockRow { hash, number, txs })
}

struct TraceHook {
    store: Arc<TraceStore>,
}

impl LiveHooks for TraceHook {
    fn on_block(&self, ev: ChainEvent<'_>) {
        if ev.removed {
            self.store.send(Job::Remove {
                number: ev.number,
                hash: ev.hash,
            });
        } else {
            self.store.send(Job::Write {
                number: ev.number,
                hash: ev.hash,
            });
        }
    }
}

/// Re-executes canonical block `hash` with the call tracer: its number, its raw transactions and
/// one call frame per transaction. `None` for genesis.
type Traced = (
    u64,
    Vec<alloy_primitives::Bytes>,
    Vec<xone_rpc::api::CallFrame>,
);
fn call_frames(core: &Core, hash: B256) -> Result<Option<Traced>, String> {
    let header = core
        .hist
        .read()
        .header_by_hash(hash)
        .map(|h| h.into_owned())
        .ok_or_else(|| "block not found".to_string())?;
    if header.number == 0 {
        return Ok(None);
    }
    let (body, _) = core
        .records(header.number, hash)
        .ok_or_else(|| "block body not found".to_string())?;
    let cancel = AtomicBool::new(false);
    let kind = xone_rpc::exec::trace_kind(&xone_rpc::api::Tracer::Call {
        only_top_call: false,
        with_log: false,
    });
    let out = crate::services::reexec::with_parent(
        core,
        &header,
        xone_rpc::reexec::DEFAULT,
        &cancel,
        |view, parent, hist| {
            xone_executor::trace_block(&core.spec, view, &header, &body, parent, hist, kind, None)
        },
    )
    .map_err(|e| e.message)?
    .map_err(|e| format!("tracing failed: {e}"))?;
    let mut frames = Vec::with_capacity(out.len());
    for o in out {
        let xone_rpc::api::TraceOut::Call(f) = xone_rpc::exec::trace_out(o) else {
            return Err("a call trace was expected".into());
        };
        frames.push(f);
    }
    Ok(Some((header.number, body.transactions, frames)))
}

/// The `from` and `to` of every call frame of each transaction of `hash`, internal calls
/// included (`--ots.index.frames`).
pub(crate) fn frame_addresses(
    core: &Core,
    hash: B256,
) -> Result<Vec<std::collections::BTreeSet<Address>>, String> {
    fn walk(f: &xone_rpc::api::CallFrame, out: &mut std::collections::BTreeSet<Address>) {
        out.insert(f.from);
        out.extend(f.to);
        for c in &f.calls {
            walk(c, out);
        }
    }
    let Some((_, _, frames)) = call_frames(core, hash)? else {
        return Ok(Vec::new());
    };
    Ok(frames
        .iter()
        .map(|f| {
            let mut s = std::collections::BTreeSet::new();
            walk(f, &mut s);
            s
        })
        .collect())
}

/// Re-executes `hash` and flattens the call traces the same way `trace_block` does.
fn compute(core: &Core, hash: B256) -> Result<BlockRow, String> {
    let Some((number, transactions, frames)) = call_frames(core, hash)? else {
        return Ok(BlockRow {
            hash,
            number: 0,
            txs: vec![],
        });
    };
    let rules =
        xone_evm::spec::rules(&core.spec, number).map_err(|e| format!("fork rules: {e}"))?;
    let pre = xone_evm::precompiles::row(&core.spec, &rules, number).warm();
    let mut txs = Vec::new();
    for (i, f) in frames.into_iter().enumerate() {
        let tx_hash = transactions
            .get(i)
            .map(|t| xone_executor::tx::tx_hash(t))
            .unwrap_or(B256::ZERO);
        let w = Where {
            block_hash: Some(hash),
            block_number: number,
            tx_hash: Some(tx_hash),
            tx_index: u64::try_from(i).unwrap_or(u64::MAX),
        };
        txs.push(TxRow {
            hash: tx_hash,
            traces: flat(&f, Some(&pre), true, &w),
        });
    }
    Ok(BlockRow { hash, number, txs })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloy_primitives::B256;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-tracestore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn sample(n: u64, h: u8, tx: u8) -> (u64, B256, Vec<(B256, Vec<Value>)>) {
        let hash = B256::repeat_byte(h);
        let txh = B256::repeat_byte(tx);
        let traces = vec![serde_json::json!({"type": "call", "traceAddress": [], "n": n})];
        (n, hash, vec![(txh, traces)])
    }

    #[test]
    fn types_accept_trace_and_rewards_and_refuse_unknown() {
        assert_eq!(parse_types("trace,rewards").unwrap(), (true, true));
        assert_eq!(parse_types("TRACE").unwrap(), (true, false));
        assert!(parse_types("ot").is_err());
        assert!(parse_types("").is_err());
    }

    #[test]
    fn put_get_and_tx_lookup() {
        let dir = tmp("get");
        let s = TraceStore::open(&dir, 10_000, "trace").unwrap();
        let (n, h, txs) = sample(8, 1, 2);
        s.put(n, h, txs.clone()).unwrap();
        assert_eq!(s.traces_of(h, None).unwrap(), txs[0].1);
        assert_eq!(s.traces_of(h, Some(0)).unwrap(), txs[0].1);
        assert_eq!(s.traces_of_tx(txs[0].0).unwrap(), txs[0].1);
        assert!(s.traces_of(B256::repeat_byte(9), None).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_drops_rows_outside_the_window() {
        let dir = tmp("prune");
        let s = TraceStore::open(&dir, 2, "trace").unwrap();
        let a = sample(1, 1, 11);
        let b = sample(2, 2, 12);
        let c = sample(3, 3, 13);
        s.put(a.0, a.1, a.2.clone()).unwrap();
        s.put(b.0, b.1, b.2.clone()).unwrap();
        s.put(c.0, c.1, c.2.clone()).unwrap();
        // window is 2: after writing 3, block 1 is dropped; 2 and 3 stay
        assert!(s.traces_of(a.1, None).is_none());
        assert!(s.traces_of_tx(a.2[0].0).is_none());
        assert!(s.traces_of(b.1, None).is_some());
        assert!(s.traces_of(c.1, None).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_drops_a_reorged_block() {
        let dir = tmp("reorg");
        let s = TraceStore::open(&dir, 0, "trace").unwrap();
        let (n, h, txs) = sample(4, 4, 14);
        s.put(n, h, txs.clone()).unwrap();
        s.remove(n, h).unwrap();
        assert!(s.traces_of(h, None).is_none());
        assert!(s.traces_of_tx(txs[0].0).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn off_types_without_trace_write_nothing() {
        // parse_types requires a kind; "rewards" only is allowed and persist_trace is false
        let dir = tmp("rewards-only");
        let s = TraceStore::open(&dir, 10, "rewards").unwrap();
        let (n, h, txs) = sample(1, 1, 1);
        s.put(n, h, txs.clone()).unwrap();
        assert!(s.traces_of(h, None).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
