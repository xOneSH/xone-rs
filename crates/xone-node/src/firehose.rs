//! #2665 `--vmtrace firehose`: the Firehose 3.0 console protocol of StreamingFast, as the
//! instrumented geth (`streamingfast/go-ethereum` branch `firehose-fh3.0`, `eth/tracers/firehose.go`).
//!
//! At start the node prints `FIRE INIT 3.0 xone <version>`. After each block becomes canonical, a
//! background thread executes it again with the call tracer (with logs) and the prestate tracer in
//! diff mode, and prints one line:
//! `FIRE BLOCK <num> <hash> <parent num> <parent hash> <lib> <timestamp ns> <base64 sf.ethereum.type.v2.Block>`.
//! Import never waits for the tracer. A reorg prints the blocks of the new branch; the reader
//! follows the parent hashes.
//!
//! Ponytail (what this tracer does not do like the reference):
//! - The state changes of a transaction (balance, nonce, storage, code) come from the prestate diff
//!   and are attached to its root call with reason `REASON_UNKNOWN`. The reference attaches each
//!   one to the call that made it, with its reason.
//! - Gas changes, keccak preimages and system calls are not emitted. Block-level balance changes
//!   (rewards, withdrawals) are not emitted either.
//! - `executed_code` is true for a call to an account that has code in the parent state or that
//!   the block created.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{sync_channel, SyncSender, TrySendError},
        Arc, Weak,
    },
    thread,
};

use alloy_primitives::{keccak256, logs_bloom, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use xone_consensus::verify::{Body, Receipt};
use xone_executor::trace::{Frame, PreAccount, PrestateConfig, TraceKind, TxTrace};
use xone_primitives::Header;

use crate::{
    hooks::{ChainEvent, LiveHooks},
    services::core::Core,
};

/// The protocol version printed in `FIRE INIT`.
pub const PROTOCOL: &str = "3.0";
/// Blocks queued for the tracer thread before new ones are dropped and counted.
const QUEUE: usize = 1024;

static DROPPED: AtomicU64 = AtomicU64::new(0);
static PRINTED: AtomicU64 = AtomicU64::new(0);

/// `xone_firehose_blocks_dropped_total`.
pub fn dropped() -> u64 {
    DROPPED.load(Relaxed)
}

/// `xone_firehose_blocks_total`.
pub fn printed() -> u64 {
    PRINTED.load(Relaxed)
}

/// `--vmtrace.jsonconfig` of the firehose tracer: `{"path": "<file>"}` writes the lines to a file
/// instead of stdout.
pub fn parse_config(json: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(json) = json.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("not JSON: {e}"))?;
    let obj = v.as_object().ok_or("a JSON object")?;
    let mut path = None;
    for (k, val) in obj {
        match k.as_str() {
            "path" => {
                path = Some(PathBuf::from(
                    val.as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or("path: a string")?,
                ))
            }
            other => return Err(format!("unknown key {other:?} (path)")),
        }
    }
    Ok(path)
}

enum Job {
    Block { number: u64, hash: B256 },
    Flush(std::sync::mpsc::Sender<()>),
}

/// The tracer: a bounded queue and the thread that traces and prints.
pub struct Firehose {
    tx: SyncSender<Job>,
}

struct Hook(Arc<Firehose>);

impl LiveHooks for Hook {
    fn on_block(&self, ev: ChainEvent<'_>) {
        if ev.removed {
            return;
        }
        match self.0.tx.try_send(Job::Block {
            number: ev.number,
            hash: ev.hash,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                DROPPED.fetch_add(1, Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
}

impl Firehose {
    /// Prints `FIRE INIT` to `out` (stdout when `None`) and starts the tracer thread.
    pub fn start(core: Weak<Core>, out: Option<PathBuf>) -> Result<Arc<Self>, String> {
        let mut w: Box<dyn Write + Send> = match &out {
            None => Box::new(std::io::stdout()),
            Some(p) => Box::new(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .map_err(|e| format!("{}: {e}", p.display()))?,
            ),
        };
        writeln!(w, "FIRE INIT {PROTOCOL} xone {}", env!("CARGO_PKG_VERSION"))
            .and_then(|()| w.flush())
            .map_err(|e| e.to_string())?;
        let (tx, rx) = sync_channel(QUEUE);
        thread::Builder::new()
            .name("firehose".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    match job {
                        Job::Flush(d) => {
                            let _ = d.send(());
                        }
                        Job::Block { number, hash } => {
                            let Some(core) = core.upgrade() else { break };
                            match line(&core, hash) {
                                Ok(l) => {
                                    if w.write_all(l.as_bytes()).and_then(|()| w.flush()).is_err() {
                                        eprintln!(
                                            "firehose: the output is closed; the tracer stops"
                                        );
                                        break;
                                    }
                                    PRINTED.fetch_add(1, Relaxed);
                                }
                                Err(e) => eprintln!("firehose: block {number}: {e}"),
                            }
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(Self { tx }))
    }

    pub fn hook(self: &Arc<Self>) -> Arc<dyn LiveHooks> {
        Arc::new(Hook(self.clone()))
    }

    /// Waits until the blocks queued so far are printed (tests).
    pub fn flush(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        if self.tx.send(Job::Flush(tx)).is_ok() {
            let _ = rx.recv();
        }
    }
}

/// The traced parts of one block, input of [`encode_block`].
pub struct Traced<'a> {
    pub header: &'a Header,
    pub hash: B256,
    pub body: &'a Body,
    pub receipts: &'a [Receipt],
    pub chain_id: u64,
    /// One call tree per transaction.
    pub calls: &'a [Frame],
    /// One prestate diff (pre, post) per transaction.
    pub diffs: &'a [Diff],
    /// Accounts with code before the block, or created by it.
    pub has_code: &'a BTreeSet<Address>,
    pub size: u64,
}

/// The `FIRE BLOCK` line of canonical block `hash`.
fn line(core: &Core, hash: B256) -> Result<String, String> {
    let header = core
        .hist
        .read()
        .header_by_hash(hash)
        .map(|h| h.into_owned())
        .ok_or("block not found")?;
    let (body, raw_receipts) = core
        .records(header.number, hash)
        .ok_or("block body not found")?;
    let receipts: Vec<Receipt> = raw_receipts
        .iter()
        .map(|r| Receipt::decode(r).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let (calls, diffs, has_code) = if header.number == 0 || body.transactions.is_empty() {
        (vec![], vec![], BTreeSet::new())
    } else {
        trace(core, &header, &body)?
    };
    let size = u64::try_from(
        alloy_rlp::encode(xone_net::eth::Block {
            header: header.clone(),
            transactions: body
                .transactions
                .iter()
                .map(crate::services::to_wire)
                .collect(),
            uncles: body.uncles.clone(),
            withdrawals: body
                .withdrawals
                .as_ref()
                .map(|w| w.iter().cloned().map(xone_net::eth::Raw).collect()),
        })
        .len(),
    )
    .unwrap_or(u64::MAX);
    let block = encode_block(&Traced {
        header: &header,
        hash,
        body: &body,
        receipts: &receipts,
        chain_id: core.spec.chain_id,
        calls: &calls,
        diffs: &diffs,
        has_code: &has_code,
        size,
    })?;
    let lib = core
        .chain
        .committed()
        .map(|l| l.number)
        .filter(|n| *n <= header.number)
        .unwrap_or(header.number.saturating_sub(200));
    Ok(fire_line(&header, hash, lib, &block))
}

/// `FIRE BLOCK <num> <hash> <parent num> <parent hash> <lib> <timestamp ns> <base64>`; the hashes
/// are lowercase hex without `0x`, as geth's `hex.EncodeToString`.
pub fn fire_line(header: &Header, hash: B256, lib: u64, block: &[u8]) -> String {
    format!(
        "FIRE BLOCK {} {} {} {} {lib} {} {}\n",
        header.number,
        alloy_primitives::hex::encode(hash),
        header.number.saturating_sub(1),
        alloy_primitives::hex::encode(header.parent_hash),
        u128::from(header.timestamp) * 1_000_000_000,
        base64(block)
    )
}

/// The prestate diff of one transaction: (pre, post).
pub type Diff = (BTreeMap<Address, PreAccount>, BTreeMap<Address, PreAccount>);
type Traces = (Vec<Frame>, Vec<Diff>, BTreeSet<Address>);

/// Execute the block again with the call tracer and the prestate diff tracer.
fn trace(core: &Core, header: &Header, body: &Body) -> Result<Traces, String> {
    let cancel = AtomicBool::new(false);
    crate::services::reexec::with_parent(
        core,
        header,
        xone_rpc::reexec::DEFAULT,
        &cancel,
        |view, parent, hist| -> Result<_, String> {
            let run = |kind| {
                xone_executor::trace_block(&core.spec, view, header, body, parent, hist, kind, None)
                    .map_err(|e| format!("tracing failed: {e}"))
            };
            let calls: Vec<Frame> = run(TraceKind::Call {
                only_top_call: false,
                with_log: true,
            })?
            .into_iter()
            .map(|t| match t {
                TxTrace::Call(f) => f,
                _ => Frame::default(),
            })
            .collect();
            let diffs: Vec<Diff> = run(TraceKind::Prestate(PrestateConfig {
                diff_mode: true,
                disable_code: false,
                disable_storage: false,
                include_empty: false,
            }))?
            .into_iter()
            .map(|t| match t {
                TxTrace::Prestate { pre, post } => (pre, post.unwrap_or_else(BTreeMap::new)),
                _ => Diff::default(),
            })
            .collect();
            let mut has_code = BTreeSet::new();
            let mut stack: Vec<&Frame> = calls.iter().collect();
            while let Some(f) = stack.pop() {
                if let Some(to) = f.to {
                    if f.kind.starts_with("CREATE") && f.error.is_none()
                        || xone_state::StateRead::account(view, to)
                            .is_some_and(|a| a.code_hash != KECCAK256_EMPTY)
                    {
                        has_code.insert(to);
                    }
                }
                stack.extend(f.calls.iter());
            }
            Ok((calls, diffs, has_code))
        },
    )
    .map_err(|e| e.message)?
}

/// A protobuf message being written (proto3 wire format).
#[derive(Default)]
struct Pb(Vec<u8>);

impl Pb {
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(u8::try_from(v & 0x7f).unwrap_or(0) | 0x80);
            v >>= 7;
        }
        self.0.push(u8::try_from(v).unwrap_or(0));
    }
    fn key(&mut self, field: u32, wire: u64) {
        self.varint(u64::from(field) << 3 | wire);
    }
    fn u64(&mut self, field: u32, v: u64) {
        if v != 0 {
            self.key(field, 0);
            self.varint(v);
        }
    }
    /// A proto3 `optional` scalar: written when set, zero too.
    fn opt_u64(&mut self, field: u32, v: Option<u64>) {
        if let Some(v) = v {
            self.key(field, 0);
            self.varint(v);
        }
    }
    fn bool(&mut self, field: u32, v: bool) {
        self.u64(field, u64::from(v));
    }
    fn bytes(&mut self, field: u32, b: &[u8]) {
        if !b.is_empty() {
            self.len_field(field, b);
        }
    }
    fn len_field(&mut self, field: u32, b: &[u8]) {
        self.key(field, 2);
        self.varint(u64::try_from(b.len()).unwrap_or(u64::MAX));
        self.0.extend_from_slice(b);
    }
    /// A sub-message: written even when empty (presence).
    fn msg(&mut self, field: u32, m: Pb) {
        self.len_field(field, &m.0);
    }
    fn big(&mut self, field: u32, v: U256) {
        let mut m = Pb::default();
        m.bytes(1, &v.to_be_bytes_trimmed_vec());
        self.msg(field, m);
    }
}

/// Encode `sf.ethereum.type.v2.Block` (`proto/sf/ethereum/type/v2/type.proto`), `ver` 4,
/// detail level extended.
pub fn encode_block(t: &Traced<'_>) -> Result<Vec<u8>, String> {
    let h = t.header;
    let mut b = Pb::default();
    b.u64(1, 4);
    b.bytes(2, t.hash.as_slice());
    b.u64(3, h.number);
    b.u64(4, t.size);
    b.msg(5, header(h, t.hash));
    for u in &t.body.uncles {
        b.msg(6, header(u, u.hash()));
    }
    let mut ord = 0u64;
    let mut next = || {
        let o = ord;
        ord += 1;
        o
    };
    let mut log_in_block = 0u32;
    let mut gas_before = 0u64;
    for (i, raw) in t.body.transactions.iter().enumerate() {
        let tx = xone_executor::tx::decode(raw, t.chain_id).map_err(|e| format!("tx {i}: {e}"))?;
        let js = xone_rpc::json::tx_json(raw, t.chain_id, None).map_err(|e| e.message)?;
        let r = t
            .receipts
            .get(i)
            .ok_or("fewer receipts than transactions")?;
        let root = t.calls.get(i).cloned().unwrap_or_else(Frame::default);
        let mut m = Pb::default();
        if let Some(to) = tx.to {
            m.bytes(1, to.as_slice());
        }
        m.u64(2, tx.nonce);
        let base = h.base_fee.unwrap_or(U256::ZERO);
        let price = match tx.priority_fee {
            Some(tip) => U256::from(tx.gas_price).min(base + U256::from(tip)),
            None => U256::from(tx.gas_price),
        };
        m.big(3, price);
        m.u64(4, tx.gas);
        m.big(5, tx.value);
        m.bytes(6, &tx.data);
        for (f, k) in [(7, "v"), (8, "r"), (9, "s")] {
            let v = js[k]
                .as_str()
                .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(U256::ZERO);
            m.bytes(f, &v.to_be_bytes_trimmed_vec());
        }
        let gas_used = r.cumulative_gas_used.saturating_sub(gas_before);
        gas_before = r.cumulative_gas_used;
        m.u64(10, gas_used);
        if tx.priority_fee.is_some() {
            m.big(11, U256::from(tx.gas_price));
        }
        m.u64(12, u64::from(tx.ty));
        if let Some(tip) = tx.priority_fee {
            m.big(13, U256::from(tip));
        }
        for a in &tx.access_list {
            let mut e = Pb::default();
            e.bytes(1, a.address.as_slice());
            for k in &a.keys {
                e.len_field(2, k.as_slice());
            }
            m.msg(14, e);
        }
        m.u64(20, u64::try_from(i).unwrap_or(u64::MAX));
        let hash =
            keccak256(xone_executor::tx::consensus_encoding(raw).map_err(|e| e.to_string())?);
        m.bytes(21, hash.as_slice());
        m.bytes(22, tx.from.as_slice());
        m.bytes(23, root.output.as_ref().map_or(&[][..], |o| &o[..]));
        m.u64(25, next());
        let ok = r.post_state_or_status.len() == 32 || r.post_state_or_status.as_ref() == [1];
        let reverted = root.error.as_deref() == Some("execution reverted");
        // calls, with their logs and the transaction's state changes on the root call
        let mut calls = Vec::new();
        let diff = t.diffs.get(i);
        flatten(&root, 0, 0, &mut calls, false);
        // ordinals in execution order: a call begins, its changes and logs, its children, its end
        let n = calls.len();
        let (mut begin, mut finish) = (vec![0u64; n], vec![0u64; n]);
        let mut log_ord: Vec<Vec<u64>> = vec![vec![]; n];
        let mut change_msgs = Pb::default();
        let mut walk = vec![(0usize, false)];
        while let Some((ci, done)) = walk.pop() {
            if ci >= n {
                continue;
            }
            if done {
                finish[ci] = next();
                continue;
            }
            begin[ci] = next();
            if ci == 0 {
                if let Some((pre, post)) = diff {
                    changes(&mut change_msgs, pre, post, &mut next);
                }
            }
            log_ord[ci] = calls[ci].f.logs.iter().map(|_| next()).collect();
            walk.push((ci, true));
            let me = u64::try_from(ci + 1).unwrap_or(u64::MAX);
            let kids: Vec<usize> = (ci + 1..n).filter(|&k| calls[k].parent == me).collect();
            walk.extend(kids.into_iter().rev().map(|k| (k, false)));
        }
        let mut log_in_tx = 0u32;
        let mut log_ords: Vec<u64> = Vec::new();
        for (ci, c) in calls.iter().enumerate() {
            let mut cm = Pb::default();
            cm.u64(1, u64::try_from(ci + 1).unwrap_or(u64::MAX));
            cm.u64(2, c.parent);
            cm.u64(3, c.depth);
            cm.u64(4, call_type(c.f.kind));
            cm.bytes(5, c.f.from.as_slice());
            cm.bytes(6, c.f.to.unwrap_or(Address::ZERO).as_slice());
            if let Some(v) = c.f.value {
                cm.big(7, v);
            }
            cm.u64(8, c.f.gas);
            cm.u64(9, c.f.gas_used);
            cm.bool(10, c.f.error.is_some());
            if let Some(e) = &c.f.error {
                cm.bytes(11, e.as_bytes());
            }
            cm.bool(12, c.f.error.as_deref() == Some("execution reverted"));
            cm.bytes(13, c.f.output.as_ref().map_or(&[][..], |o| &o[..]));
            cm.bytes(14, &c.f.input);
            cm.bool(
                15,
                c.f.kind.starts_with("CREATE") || c.f.to.is_some_and(|a| t.has_code.contains(&a)),
            );
            cm.bool(16, c.suicide);
            if ci == 0 {
                cm.0.extend_from_slice(&std::mem::take(&mut change_msgs).0);
            }
            for (l, o) in c.f.logs.iter().zip(&log_ord[ci]) {
                let mut lm = Pb::default();
                lm.bytes(1, l.address.as_slice());
                for tp in &l.topics {
                    lm.len_field(2, tp.as_slice());
                }
                lm.bytes(3, &l.data);
                lm.u64(4, u64::from(log_in_tx));
                lm.u64(6, u64::from(log_in_block));
                lm.u64(7, *o);
                if !c.reverted {
                    log_ords.push(*o);
                    log_in_tx += 1;
                    log_in_block += 1;
                }
                cm.msg(25, lm);
            }
            cm.bool(30, c.reverted);
            cm.u64(31, begin[ci]);
            cm.u64(32, finish[ci]);
            m.msg(32, cm);
        }
        m.u64(26, next());
        m.u64(
            30,
            if ok {
                1
            } else if reverted {
                3
            } else {
                2
            },
        );
        let mut rm = Pb::default();
        if r.post_state_or_status.len() == 32 {
            rm.bytes(1, &r.post_state_or_status);
        }
        rm.u64(2, r.cumulative_gas_used);
        rm.bytes(3, logs_bloom(r.logs.iter()).as_slice());
        let first = log_in_block.saturating_sub(u32::try_from(r.logs.len()).unwrap_or(0));
        for (j, l) in r.logs.iter().enumerate() {
            let j = u32::try_from(j).unwrap_or(u32::MAX);
            let mut lm = Pb::default();
            lm.bytes(1, l.address.as_slice());
            for tp in l.data.topics() {
                lm.len_field(2, tp.as_slice());
            }
            lm.bytes(3, &l.data.data);
            lm.u64(4, u64::from(j));
            lm.u64(6, u64::from(first + j));
            lm.u64(
                7,
                log_ords
                    .get(usize::try_from(j).unwrap_or(usize::MAX))
                    .copied()
                    .unwrap_or(0),
            );
            rm.msg(4, lm);
        }
        if tx.ty == 3 {
            rm.opt_u64(
                5,
                Some(131_072 * u64::try_from(tx.blob_hashes.len()).unwrap_or(0)),
            );
        }
        m.msg(31, rm);
        if tx.ty == 3 {
            m.opt_u64(
                33,
                Some(131_072 * u64::try_from(tx.blob_hashes.len()).unwrap_or(0)),
            );
            m.big(34, U256::from(tx.blob_fee_cap.unwrap_or(0)));
            for bh in &tx.blob_hashes {
                m.len_field(35, bh.as_slice());
            }
        }
        for a in &tx.authorizations {
            let mut am = Pb::default();
            am.bytes(2, &a.chain_id.to_be_bytes_trimmed_vec());
            am.u64(3, a.nonce);
            am.u64(4, u64::from(a.y));
            am.bytes(5, &a.r.to_be_bytes_trimmed_vec());
            am.bytes(6, &a.s.to_be_bytes_trimmed_vec());
            am.bytes(8, a.address.as_slice());
            m.msg(36, am);
        }
        b.msg(10, m);
    }
    if let Some(ws) = &t.body.withdrawals {
        for w in ws {
            let (index, validator, address, amount) = withdrawal(w)?;
            let mut wm = Pb::default();
            wm.u64(1, index);
            wm.u64(2, validator);
            wm.bytes(3, address.as_slice());
            wm.u64(4, amount);
            b.msg(22, wm);
        }
    }
    Ok(b.0)
}

/// One withdrawal `[index, validator index, address, amount in gwei]`.
fn withdrawal(raw: &[u8]) -> Result<(u64, u64, Address, u64), String> {
    use alloy_rlp::Decodable;
    let mut buf = raw;
    let h = alloy_rlp::Header::decode(&mut buf).map_err(|e| e.to_string())?;
    if !h.list {
        return Err("withdrawal is not a list".into());
    }
    let index = u64::decode(&mut buf).map_err(|e| e.to_string())?;
    let validator = u64::decode(&mut buf).map_err(|e| e.to_string())?;
    let address = Address::decode(&mut buf).map_err(|e| e.to_string())?;
    let amount = u64::decode(&mut buf).map_err(|e| e.to_string())?;
    Ok((index, validator, address, amount))
}

struct Flat<'a> {
    f: &'a Frame,
    parent: u64,
    depth: u64,
    suicide: bool,
    reverted: bool,
}

/// Depth-first calls with 1-based indexes, as the reference. A `SELFDESTRUCT` frame is a flag on
/// its parent, not a call.
fn flatten<'a>(f: &'a Frame, parent: u64, depth: u64, out: &mut Vec<Flat<'a>>, reverted: bool) {
    let reverted = reverted || f.error.is_some();
    let me = out.len();
    out.push(Flat {
        f,
        parent,
        depth,
        suicide: f.calls.iter().any(|c| c.kind == "SELFDESTRUCT"),
        reverted,
    });
    let index = u64::try_from(me + 1).unwrap_or(u64::MAX);
    for c in f.calls.iter().filter(|c| c.kind != "SELFDESTRUCT") {
        flatten(c, index, depth + 1, out, reverted);
    }
}

fn call_type(kind: &str) -> u64 {
    match kind {
        "CALL" => 1,
        "CALLCODE" => 2,
        "DELEGATECALL" => 3,
        "STATICCALL" => 4,
        "CREATE" | "CREATE2" => 5,
        _ => 0,
    }
}

/// The balance, nonce, code and storage changes of one transaction from its prestate diff.
fn changes(
    cm: &mut Pb,
    pre: &BTreeMap<Address, PreAccount>,
    post: &BTreeMap<Address, PreAccount>,
    next: &mut dyn FnMut() -> u64,
) {
    let empty = PreAccount::default();
    let addrs: BTreeSet<&Address> = pre.keys().chain(post.keys()).collect();
    for a in addrs {
        let (p, q) = (pre.get(a).unwrap_or(&empty), post.get(a));
        let gone = q.is_none() && pre.contains_key(a);
        let q = q.unwrap_or(&empty);
        for (k, new) in &q.storage {
            let old = p.storage.get(k).copied().unwrap_or(B256::ZERO);
            let mut s = Pb::default();
            s.bytes(1, a.as_slice());
            s.bytes(2, k.as_slice());
            s.bytes(3, old.as_slice());
            s.bytes(4, new.as_slice());
            s.u64(5, next());
            cm.msg(21, s);
        }
        let new_balance = q.balance.or(gone.then_some(U256::ZERO));
        if let Some(new) = new_balance {
            let old = p.balance.unwrap_or(U256::ZERO);
            if old != new {
                let mut s = Pb::default();
                s.bytes(1, a.as_slice());
                s.big(2, old);
                s.big(3, new);
                s.u64(5, next());
                cm.msg(22, s);
            }
        }
        if let Some(new) = q.nonce {
            let mut s = Pb::default();
            s.bytes(1, a.as_slice());
            s.u64(2, p.nonce.unwrap_or(0));
            s.u64(3, new);
            s.u64(4, next());
            cm.msg(24, s);
        }
        if let Some(code) = &q.code {
            let old = p.code.clone().unwrap_or_else(Bytes::new);
            let mut s = Pb::default();
            s.bytes(1, a.as_slice());
            s.bytes(2, keccak256(&old).as_slice());
            s.bytes(3, &old);
            s.bytes(4, keccak256(code).as_slice());
            s.bytes(5, code);
            s.u64(6, next());
            cm.msg(26, s);
        }
    }
}

/// `sf.ethereum.type.v2.BlockHeader`.
fn header(h: &Header, hash: B256) -> Pb {
    let mut m = Pb::default();
    m.bytes(1, h.parent_hash.as_slice());
    m.bytes(2, h.uncle_hash.as_slice());
    m.bytes(3, h.coinbase.as_slice());
    m.bytes(4, h.state_root.as_slice());
    m.bytes(5, h.tx_root.as_slice());
    m.bytes(6, h.receipt_root.as_slice());
    m.bytes(7, h.bloom.as_slice());
    m.big(8, h.difficulty);
    m.u64(9, h.number);
    m.u64(10, h.gas_limit);
    m.u64(11, h.gas_used);
    let mut ts = Pb::default();
    ts.u64(1, h.timestamp);
    m.msg(12, ts);
    m.bytes(13, &h.extra_data);
    m.bytes(14, h.mix_digest.as_slice());
    m.u64(15, u64::from_be_bytes(h.nonce.0 .0));
    m.bytes(16, hash.as_slice());
    if let Some(f) = h.base_fee {
        m.big(18, f);
    }
    if let Some(w) = h.withdrawals_hash {
        m.bytes(19, w.as_slice());
    }
    m.opt_u64(22, h.blob_gas_used);
    m.opt_u64(23, h.excess_blob_gas);
    if let Some(r) = h.parent_beacon_root {
        m.len_field(24, r.as_slice());
    }
    if let Some(r) = h.requests_hash {
        m.len_field(25, r.as_slice());
    }
    m.opt_u64(26, h.slot_number);
    if let Some(r) = h.block_access_list_hash {
        m.len_field(28, r.as_slice());
    }
    m
}

/// Standard base64 with padding (RFC 4648), as Go `base64.StdEncoding`.
pub fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        let at = |s: u32| char::from(A[usize::try_from((n >> s) & 63).unwrap_or(0)]);
        out.push(at(18));
        out.push(at(12));
        out.push(if c.len() > 1 { at(6) } else { '=' });
        out.push(if c.len() > 2 { at(0) } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xone_executor::trace::FrameLog;

    /// Top-level fields of a protobuf message: (field, wire type, varint or bytes).
    fn fields(mut b: &[u8]) -> Vec<(u32, u64, u64, Vec<u8>)> {
        fn varint(b: &mut &[u8]) -> u64 {
            let (mut v, mut s) = (0u64, 0);
            loop {
                let x = b[0];
                *b = &b[1..];
                v |= u64::from(x & 0x7f) << s;
                s += 7;
                if x < 0x80 {
                    return v;
                }
            }
        }
        let mut out = vec![];
        while !b.is_empty() {
            let k = varint(&mut b);
            let (f, w) = (u32::try_from(k >> 3).unwrap(), k & 7);
            if w == 0 {
                out.push((f, w, varint(&mut b), vec![]));
            } else {
                let n = usize::try_from(varint(&mut b)).unwrap();
                out.push((f, w, 0, b[..n].to_vec()));
                b = &b[n..];
            }
        }
        out
    }
    fn get(m: &[(u32, u64, u64, Vec<u8>)], f: u32) -> Vec<&(u32, u64, u64, Vec<u8>)> {
        m.iter().filter(|x| x.0 == f).collect()
    }

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn config_takes_a_path_only() {
        assert_eq!(parse_config(None).unwrap(), None);
        assert_eq!(
            parse_config(Some(r#"{"path":"/x/fh.log"}"#)).unwrap(),
            Some(PathBuf::from("/x/fh.log"))
        );
        assert!(parse_config(Some(r#"{"maxSize":1}"#)).is_err());
    }

    /// #2665: one legacy transaction whose root call makes a child call that logs: the block, its
    /// header, the transaction trace, two calls with parent indexes, the log on the child call and
    /// in the receipt, the root call's balance change, ordered ordinals, and the FIRE BLOCK line.
    #[test]
    fn a_traced_block_encodes_as_sf_ethereum_type_v2_block() {
        // signed EIP-155 legacy transaction from the xone-executor tests (chain 1)
        let k = secp256k1::SecretKey::from_slice(&[3; 32]).unwrap();
        let raw = {
            use alloy_rlp::Encodable;
            let enc = |v: u64, r: U256, s: U256| {
                let mut p = vec![];
                0u64.encode(&mut p);
                1_000_000_000u64.encode(&mut p);
                50_000u64.encode(&mut p);
                Address::repeat_byte(0xaa).encode(&mut p);
                U256::from(7u64).encode(&mut p);
                Bytes::new().encode(&mut p);
                v.encode(&mut p);
                r.encode(&mut p);
                s.encode(&mut p);
                let mut o = vec![];
                alloy_rlp::Header {
                    list: true,
                    payload_length: p.len(),
                }
                .encode(&mut o);
                o.extend_from_slice(&p);
                o
            };
            let d = keccak256(enc(1, U256::ZERO, U256::ZERO));
            let sig = secp256k1::SECP256K1
                .sign_ecdsa_recoverable(&secp256k1::Message::from_digest(d.0), &k);
            let (id, rs) = sig.serialize_compact();
            Bytes::from(enc(
                37 + u64::try_from(i32::from(id)).unwrap(),
                U256::from_be_slice(&rs[..32]),
                U256::from_be_slice(&rs[32..]),
            ))
        };
        let pk = k.public_key(secp256k1::SECP256K1).serialize_uncompressed();
        let from = Address::from_slice(&keccak256(&pk[1..])[12..]);
        let log = alloy_primitives::Log::new_unchecked(
            Address::repeat_byte(0xbb),
            vec![B256::repeat_byte(1)],
            Bytes::from_static(b"hi"),
        );
        let receipt = Receipt {
            tx_type: 0,
            post_state_or_status: Bytes::from_static(&[1]),
            cumulative_gas_used: 30_000,
            logs: vec![log],
            frame: None,
        };
        let child = Frame {
            kind: "CALL",
            from: Address::repeat_byte(0xaa),
            to: Some(Address::repeat_byte(0xbb)),
            gas: 10_000,
            gas_used: 2_000,
            logs: vec![FrameLog {
                address: Address::repeat_byte(0xbb),
                topics: vec![B256::repeat_byte(1)],
                data: Bytes::from_static(b"hi"),
                position: 0,
            }],
            ..Frame::default()
        };
        let root = Frame {
            kind: "CALL",
            from,
            to: Some(Address::repeat_byte(0xaa)),
            value: Some(U256::from(7u64)),
            gas: 50_000,
            gas_used: 30_000,
            calls: vec![child],
            ..Frame::default()
        };
        let pre = BTreeMap::from([(
            from,
            PreAccount {
                balance: Some(U256::from(100u64)),
                nonce: Some(0),
                ..PreAccount::default()
            },
        )]);
        let post = BTreeMap::from([(
            from,
            PreAccount {
                balance: Some(U256::from(90u64)),
                nonce: Some(1),
                ..PreAccount::default()
            },
        )]);
        let header = Header {
            number: 5,
            timestamp: 1_700_000_000,
            gas_used: 30_000,
            ..Header::default()
        };
        let hash = header.hash();
        let body = Body {
            transactions: vec![raw],
            uncles: vec![],
            withdrawals: None,
        };
        let has_code = BTreeSet::from([Address::repeat_byte(0xaa), Address::repeat_byte(0xbb)]);
        let out = encode_block(&Traced {
            header: &header,
            hash,
            body: &body,
            receipts: &[receipt],
            chain_id: 1,
            calls: &[root],
            diffs: &[(pre, post)],
            has_code: &has_code,
            size: 600,
        })
        .unwrap();
        let b = fields(&out);
        assert_eq!(get(&b, 1)[0].2, 4, "ver");
        assert_eq!(get(&b, 2)[0].3, hash.to_vec());
        assert_eq!(get(&b, 3)[0].2, 5);
        let hd = fields(&get(&b, 5)[0].3);
        assert_eq!(get(&hd, 9)[0].2, 5);
        assert_eq!(get(&hd, 16)[0].3, hash.to_vec());
        assert_eq!(get(&fields(&get(&hd, 12)[0].3), 1)[0].2, 1_700_000_000);
        let txs = get(&b, 10);
        assert_eq!(txs.len(), 1);
        let tx = fields(&txs[0].3);
        assert_eq!(get(&tx, 22)[0].3, from.to_vec());
        assert_eq!(get(&tx, 10)[0].2, 30_000, "gas used");
        assert_eq!(get(&tx, 30)[0].2, 1, "SUCCEEDED");
        let calls = get(&tx, 32);
        assert_eq!(calls.len(), 2);
        let (c1, c2) = (fields(&calls[0].3), fields(&calls[1].3));
        assert_eq!(
            (get(&c1, 1)[0].2, get(&c2, 1)[0].2, get(&c2, 2)[0].2),
            (1, 2, 1)
        );
        assert_eq!(get(&c2, 3)[0].2, 1, "child depth");
        assert_eq!(get(&c1, 22).len(), 1, "balance change on the root call");
        assert_eq!(get(&c1, 24).len(), 1, "nonce change");
        assert_eq!(get(&c2, 25).len(), 1, "log on the child call");
        let ord = |m: &[(u32, u64, u64, Vec<u8>)], f| get(m, f).first().map_or(0, |x| x.2);
        let (b1, e1, b2, e2) = (ord(&c1, 31), ord(&c1, 32), ord(&c2, 31), ord(&c2, 32));
        assert!(ord(&tx, 25) <= b1 && b1 < b2 && b2 < e2 && e2 < e1 && e1 < ord(&tx, 26));
        let rc = fields(&get(&tx, 31)[0].3);
        assert_eq!(get(&rc, 2)[0].2, 30_000);
        assert_eq!(get(&rc, 4).len(), 1);
        let l = fields(&get(&c2, 25)[0].3);
        assert_eq!(
            ord(&fields(&get(&rc, 4)[0].3), 7),
            ord(&l, 7),
            "receipt log ordinal"
        );

        let line = fire_line(&header, hash, 3, &out);
        let parts: Vec<&str> = line.trim_end().split(' ').collect();
        assert_eq!(&parts[..3], &["FIRE", "BLOCK", "5"]);
        assert_eq!(parts[3], alloy_primitives::hex::encode(hash));
        assert_eq!(parts[4], "4");
        assert_eq!(parts[6], "3");
        assert_eq!(parts[7], "1700000000000000000");
        assert_eq!(parts[8], base64(&out));
    }
}
