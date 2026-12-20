//! Otterscan `ots_*` namespace, first slice: the methods Otterscan needs to show
//! blocks and their transactions, in the shapes of Erigon and reth (`crates/rpc/rpc/src/otterscan.rs`).
//! Served only when the API list names `ots`. Search walks the retained window, or reads the
//! blocks of the optional `--ots.index` (off by default) when the backend has it; creator
//! and sender+nonce binary-search the account history.

use crate::{
    eth::{block_of, state_block},
    json::{addr, block_json, decode_receipts, h256, hex, q, qu, receipt_json_at, tx_json, Loc},
    server::{Cost, Ctx, Registry},
    types::{BlockRef, Params, RpcError, R},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use serde_json::{json, Value};
use xone_executor::tx;
use xone_state::StateRead;
use xone_sync::bootstrap::retention::Class;

/// Otterscan's API level that the served methods match (Erigon `ots_getApiLevel`).
pub const API_LEVEL: u64 = 8;
/// The largest page `ots_getBlockTransactions` returns.
const MAX_PAGE: usize = 1_000;

pub fn register(r: &mut Registry) {
    r.add("ots_getApiLevel", Cost::C0, |_, _| Ok(json!(API_LEVEL)));
    // Erigon/Reth `ots_getHeaderByNumber`: the header as `eth_getHeaderByNumber`
    // (Otterscan sends the number as a JSON number)
    r.add("ots_getHeaderByNumber", Cost::C1, |c, p| match p.opt(0) {
        Some(Value::Number(n)) => {
            let n = n
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("invalid block number"))?;
            let v = [json!(crate::json::q(n))];
            crate::eth::header_by_number(c, &Params { v: &v, ..*p })
        }
        _ => crate::eth::header_by_number(c, p),
    });
    r.add("ots_hasCode", Cost::C1, has_code);
    r.add("ots_getBlockDetails", Cost::C2, |c, p| {
        details(c, BlockRef::Number(p.number_or_latest(0)?))
    });
    r.add("ots_getBlockDetailsByHash", Cost::C2, |c, p| {
        details(c, BlockRef::Hash(p.hash(0)?))
    });
    r.add("ots_getBlockTransactions", Cost::C2, block_transactions);
    r.add("ots_getInternalOperations", Cost::C3, internal_operations);
    r.add("ots_getTransactionError", Cost::C3, transaction_error);
    r.add("ots_traceTransaction", Cost::C3, trace_transaction);
    r.add(
        "ots_getTransactionBySenderAndNonce",
        Cost::C2,
        tx_by_sender_nonce,
    );
    r.add("ots_getContractCreator", Cost::C2, contract_creator);
    r.add("ots_searchTransactionsBefore", Cost::C2, search_before);
    r.add("ots_searchTransactionsAfter", Cost::C2, search_after);
}

fn has_code(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    let (_, h) = state_block(c, p, 1)?;
    let acct = c.be.state.query(h, |s| s.account(a))?;
    Ok(json!(acct.is_some_and(|x| x.code_hash != keccak256([]))))
}

/// A page index or size: a JSON number or a hex quantity.
fn num(p: &Params, i: usize) -> Result<usize, RpcError> {
    let bad = || RpcError::invalid_params(format!("invalid argument {i}"));
    let n = match p.opt(i) {
        Some(Value::Number(n)) => n.as_u64().ok_or_else(bad)?,
        Some(Value::String(s)) => {
            crate::types::hex_u64(s.strip_prefix("0x").ok_or_else(bad)?).ok_or_else(bad)?
        }
        _ => return Err(bad()),
    };
    usize::try_from(n).map_err(|_| bad())
}

/// The block object Otterscan wants: no `transactions`, a `transactionCount`, `logsBloom` null.
fn slim(mut b: Value, count: usize) -> Value {
    if let Value::Object(m) = &mut b {
        m.remove("transactions");
        m.insert("transactionCount".into(), json!(count));
        m.insert("logsBloom".into(), Value::Null);
    }
    b
}

/// Receipts of a block as JSON, and the fee total (gas used times effective price, summed).
fn receipts(c: &Ctx, b: &crate::api::BlockView) -> Result<(Vec<Value>, U256), RpcError> {
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let rc = c.receipts_of(b.hash, || RpcError::server("receipts not found"))?;
    let (mut out, mut fees, mut first_log, mut sum_before) =
        (Vec::with_capacity(b.txs.len()), U256::ZERO, 0usize, 0u64);
    let per_tx = c.be.chain.spec().is_eip8116_at(b.header.timestamp);
    for (i, t) in b.txs.iter().enumerate() {
        let l = Loc {
            block: b.hash,
            number: b.header.number,
            time: b.header.timestamp,
            index: u64::try_from(i).unwrap_or(u64::MAX),
            base_fee: b.header.base_fee,
            blob_base_fee: crate::json::loc_blob_fee(
                c.be.chain.spec(),
                b.header.timestamp,
                b.header.excess_blob_gas,
            ),
        };
        let r = receipt_json_at(t, &rc, i, first_log, sum_before, &l, c.be.chain.spec())?;
        if per_tx {
            sum_before = sum_before.saturating_add(rc.get(i).map_or(0, |r| r.cumulative_gas_used));
        }
        first_log += rc.get(i).map_or(0, |r| r.logs.len());
        let field = |k: &str| {
            r.get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|s| U256::from_str_radix(s, 16).ok())
                .unwrap_or(U256::ZERO)
        };
        fees = fees.saturating_add(field("gasUsed").saturating_mul(field("effectiveGasPrice")));
        out.push(r);
    }
    Ok((out, fees))
}

fn details(c: &Ctx, r: BlockRef) -> R {
    let Some(b) = block_of(c, r)? else {
        return Ok(Value::Null);
    };
    let (_, fees) = receipts(c, &b)?;
    let block = slim(block_json(&b, false, c.be.chain.spec())?, b.txs.len());
    Ok(json!({
        "block": block,
        // XDPoS pays rewards by system transactions at checkpoints, not by issuance per block;
        // Erigon and reth report zeros where they do not compute it.
        "issuance": {"blockReward": q(0), "uncleReward": q(0), "issuance": q(0)},
        "totalFees": format!("{fees:#x}"),
    }))
}

/// The index range of page `page` of `size` over `len` transactions, counted from the end.
fn page_range(len: usize, page: usize, size: usize) -> (usize, usize) {
    let end = len.saturating_sub(page.saturating_mul(size));
    (end.saturating_sub(size), end)
}

/// `ots_getBlockTransactions(number, pageNumber, pageSize)`: pages count from the end of the block
/// (page 0 holds the last transactions), as Erigon. Inputs are cut to the 4-byte selector; receipts
/// carry no logs and no bloom, and a `timestamp`.
fn block_transactions(c: &Ctx, p: &Params) -> R {
    let n = p.number_or_latest(0)?;
    let (page, size) = (num(p, 1)?, num(p, 2)?);
    if size == 0 || size > MAX_PAGE {
        return Err(RpcError::invalid_params("page size must be 1 to 1000"));
    }
    let Some(b) = block_of(c, BlockRef::Number(n))? else {
        return Ok(Value::Null);
    };
    let (rcs, _) = receipts(c, &b)?;
    let len = b.txs.len();
    let (start, end) = page_range(len, page, size);
    let mut full = block_json(&b, true, c.be.chain.spec())?;
    if let Some(Value::Array(txs)) = full.get_mut("transactions") {
        let mut page_txs: Vec<Value> = txs.drain(start..end).collect();
        for t in &mut page_txs {
            if let Some(Value::String(s)) = t.get_mut("input") {
                s.truncate(10);
            }
        }
        *txs = page_txs;
    }
    if let Value::Object(m) = &mut full {
        m.insert("transactionCount".into(), json!(len));
        m.insert("logsBloom".into(), Value::Null);
    }
    let ts = q(b.header.timestamp);
    let receipts: Vec<Value> = rcs[start..end]
        .iter()
        .cloned()
        .map(|mut r| {
            if let Value::Object(m) = &mut r {
                m.insert("logs".into(), Value::Null);
                m.insert("logsBloom".into(), Value::Null);
                m.insert("timestamp".into(), ts.clone());
            }
            r
        })
        .collect();
    Ok(json!({"fullblock": full, "receipts": receipts}))
}

const CALLS: crate::api::Tracer = crate::api::Tracer::Call {
    only_top_call: false,
    with_log: false,
};

fn located(c: &Ctx, h: B256) -> Result<Option<(crate::api::BlockView, usize)>, RpcError> {
    let Some((bh, i)) = c.be.chain.tx_location(h) else {
        return Ok(None);
    };
    let Some(b) = c.be.chain.block(bh) else {
        return Ok(None);
    };
    let i = usize::try_from(i).map_err(|_| RpcError::server("transaction index"))?;
    Ok(Some((b, i)))
}

fn call_frame(
    c: &Ctx,
    b: &crate::api::BlockView,
    i: usize,
) -> Result<Option<crate::api::CallFrame>, RpcError> {
    c.be.chain
        .history(Class::State, b.header.number.saturating_sub(1))?;
    let out = c.be.state.trace(b.hash, Some(i), &CALLS, c.cancel)?;
    Ok(out.into_iter().next().and_then(|o| match o {
        crate::api::TraceOut::Call(f) => Some(f),
        _ => None,
    }))
}

/// `ots_getInternalOperations(hash)`: value transfers, creates and selfdestructs of the tx.
fn internal_operations(c: &Ctx, p: &Params) -> R {
    let Some((b, i)) = located(c, p.hash(0)?)? else {
        return Ok(Value::Null);
    };
    let Some(f) = call_frame(c, &b, i)? else {
        return Ok(json!([]));
    };
    let mut out = Vec::new();
    collect_ops(&f, &mut out);
    Ok(Value::Array(out))
}

fn collect_ops(f: &crate::api::CallFrame, out: &mut Vec<Value>) {
    let typ = match f.kind.to_ascii_uppercase().as_str() {
        "CALL" if f.value.is_some_and(|v| !v.is_zero()) => Some(0),
        "SELFDESTRUCT" | "SUICIDE" => Some(1),
        "CREATE" => Some(2),
        "CREATE2" => Some(3),
        _ => None,
    };
    if let Some(ty) = typ {
        out.push(json!({
            "type": ty,
            "from": addr(f.from),
            "to": f.to.map(addr),
            "value": qu(f.value.unwrap_or(U256::ZERO)),
        }));
    }
    for ch in &f.calls {
        collect_ops(ch, out);
    }
}

/// `ots_getTransactionError(hash)`: revert data when the transaction failed, else null.
fn transaction_error(c: &Ctx, p: &Params) -> R {
    let Some((b, i)) = located(c, p.hash(0)?)? else {
        return Ok(Value::Null);
    };
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let raw = c.be.chain.receipts(b.hash).unwrap_or(Vec::new());
    let recs = decode_receipts(&raw)?;
    if recs.get(i).is_some_and(receipt_ok) {
        return Ok(Value::Null);
    }
    Ok(match call_frame(c, &b, i)? {
        Some(f) => f.output.as_ref().map_or(Value::Null, |b| hex(b)),
        None => Value::Null,
    })
}

fn receipt_ok(r: &xone_consensus::verify::Receipt) -> bool {
    r.post_state_or_status.as_ref() == [1]
}

/// `ots_traceTransaction(hash)`: the Otterscan flat call list (type, depth, from, to, value, input, output).
fn trace_transaction(c: &Ctx, p: &Params) -> R {
    let Some((b, i)) = located(c, p.hash(0)?)? else {
        return Ok(Value::Null);
    };
    let Some(f) = call_frame(c, &b, i)? else {
        return Ok(json!([]));
    };
    let mut out = Vec::new();
    collect_traces(&f, 0, &mut out);
    Ok(Value::Array(out))
}

fn collect_traces(f: &crate::api::CallFrame, depth: u64, out: &mut Vec<Value>) {
    out.push(json!({
        "type": f.kind,
        "depth": depth,
        "from": addr(f.from),
        "to": f.to.map(addr),
        "value": qu(f.value.unwrap_or(U256::ZERO)),
        "input": hex(&f.input),
        "output": f.output.as_ref().map_or(json!("0x"), |b| hex(b)),
    }));
    for ch in &f.calls {
        collect_traces(ch, depth + 1, out);
    }
}

/// The block walks below read the cancel flag once per block: a timed-out or dropped request ends
/// its scan and returns its C2 permit.
fn check_cancel(c: &Ctx) -> Result<(), RpcError> {
    if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    Ok(())
}

/// Blocks one `ots_*` history walk may read (follow-up to the cancel check). The cancel flag bounds a walk
/// by the request deadline; this bounds it when there is no deadline, and the error tells the
/// client the range is too large instead of holding a C2 permit for the whole chain.
const MAX_SCAN_BLOCKS: u64 = 1_000_000;

/// The block budget of one history walk.
struct Scan {
    left: u64,
}

impl Scan {
    fn new(limit: u64) -> Self {
        Self { left: limit }
    }

    /// Counts block `n`; an error once the budget is spent.
    fn step(&mut self, n: u64) -> Result<(), RpcError> {
        if self.left == 0 {
            return Err(RpcError::server(format!(
                "history scan stopped at block {n}: more than {MAX_SCAN_BLOCKS} blocks to read; the range is too large"
            )));
        }
        self.left -= 1;
        Ok(())
    }
}

/// `ots_getTransactionBySenderAndNonce(addr, nonce)`: the hash, or null.
fn tx_by_sender_nonce(c: &Ctx, p: &Params) -> R {
    let who = p.address(0)?;
    let nonce = sender_nonce_param(p, 1)?;
    Ok(mined_by_sender_nonce(c, who, nonce)?.map_or(Value::Null, h256))
}

/// A nonce argument: a JSON number or a hex quantity.
pub(crate) fn sender_nonce_param(p: &Params, i: usize) -> Result<u64, RpcError> {
    match p.opt(i) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("invalid nonce")),
        Some(_) => p.number_or_latest(i),
        None => Err(RpcError::invalid_params("missing nonce")),
    }
}

/// The lowest block whose post-state satisfies `pred`, for a `pred` that stays true once true
/// (an account nonce above a value, an account with code): a binary search, O(log head) state
/// reads (Erigon and reth do the same). `None` when the head state does not satisfy it. A probe
/// whose state is out of the retained window counts as false; when the answer then sits at the
/// window floor the missing state of the block before it is the error.
fn first_block(c: &Ctx, pred: impl Fn(&dyn StateRead) -> bool) -> Result<Option<u64>, RpcError> {
    check_cancel(c)?;
    let (head, head_hash) = c.be.chain.head();
    if !c.be.state.query(head_hash, &pred)? {
        return Ok(None);
    }
    let probe = |n: u64| {
        c.be.chain
            .hash_by_number(n)
            .map(|h| c.be.state.query(h, &pred))
    };
    let (mut lo, mut hi) = (0, head);
    while lo < hi {
        check_cancel(c)?;
        let mid = lo + (hi - lo) / 2;
        if matches!(probe(mid), Some(Ok(true))) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    if lo > 0 {
        probe(lo - 1).transpose()?;
    }
    Ok(Some(lo))
}

/// The hash of the canonical transaction from `who` with `nonce`: the block is the first one
/// after which the nonce of `who` is above `nonce`.
pub(crate) fn mined_by_sender_nonce(
    c: &Ctx,
    who: Address,
    nonce: u64,
) -> Result<Option<B256>, RpcError> {
    let Some(n) = first_block(c, |s| s.account(who).is_some_and(|a| a.nonce > nonce))? else {
        return Ok(None);
    };
    let chain_id = c.be.chain.spec().chain_id;
    c.be.chain.history(Class::Body, n)?;
    let b =
        c.be.chain
            .hash_by_number(n)
            .and_then(|h| c.be.chain.block(h));
    Ok(b.and_then(|b| {
        b.txs.iter().find_map(|raw| {
            let t = tx::decode_stored(raw, chain_id, None).ok()?;
            (t.from == who && t.nonce == nonce).then(|| xone_executor::tx::tx_hash(raw))
        })
    }))
}

/// `ots_getContractCreator(addr)`: `{hash, creator}` of the creating transaction, or null.
fn contract_creator(c: &Ctx, p: &Params) -> R {
    Ok(match creator_tx(c, p.address(0)?)? {
        Some((_, _, h, creator)) => json!({"hash": h256(h), "creator": addr(creator)}),
        None => Value::Null,
    })
}

/// The first `CREATE` / `CREATE2` frame that made `who`, depth first.
fn creating_frame(f: &crate::api::CallFrame, who: Address) -> Option<Address> {
    let kind = f.kind.to_ascii_uppercase();
    if (kind == "CREATE" || kind == "CREATE2") && f.to == Some(who) {
        return Some(f.from);
    }
    f.calls.iter().find_map(|ch| creating_frame(ch, who))
}

/// The block number, the raw transaction, its hash and the creating address (the sender of a
/// top-level creation, else the factory that ran `CREATE` / `CREATE2`) of `who`. The creation
/// block is the first one with code at `who`; that block is traced for the frame.
// ponytail: a contract destroyed and re-created reports the first incarnation; Erigon reports the latest.
pub(crate) fn creator_tx(
    c: &Ctx,
    who: Address,
) -> Result<Option<(u64, Bytes, B256, Address)>, RpcError> {
    let has_code = |s: &dyn StateRead| {
        s.account(who)
            .is_some_and(|a| a.code_hash != KECCAK256_EMPTY)
    };
    let Some(n) = first_block(c, has_code)? else {
        return Ok(None);
    };
    let Some(bh) = c.be.chain.hash_by_number(n).filter(|_| n > 0) else {
        return Ok(None); // genesis allocation: no creating transaction
    };
    c.be.chain.history(Class::Body, n)?;
    c.be.chain.history(Class::State, n - 1)?;
    let Some(b) = c.be.chain.block(bh) else {
        return Ok(None);
    };
    let traces = c.be.state.trace(bh, None, &CALLS, c.cancel)?;
    for (raw, out) in b.txs.iter().zip(traces) {
        if let crate::api::TraceOut::Call(f) = out {
            if let Some(creator) = creating_frame(&f, who) {
                return Ok(Some((
                    n,
                    raw.clone(),
                    xone_executor::tx::tx_hash(raw),
                    creator,
                )));
            }
        }
    }
    Ok(None)
}

/// Every address that search matches in a block: transaction senders and targets and log
/// emitters. The `--ots.index` writer uses this, so the index and the scan agree.
// Call-frame addresses (internal calls) are added by the `--ots.index.frames` writer, which traces.
pub fn touched(
    txs: &[Bytes],
    receipts: &[Bytes],
    chain_id: u64,
) -> std::collections::BTreeSet<Address> {
    let mut out = std::collections::BTreeSet::new();
    for raw in txs {
        if let Ok(t) = tx::decode_stored(raw, chain_id, None) {
            out.insert(t.from);
            out.extend(t.to);
        }
    }
    if let Ok(rs) = decode_receipts(receipts) {
        out.extend(rs.iter().flat_map(|r| r.logs.iter().map(|l| l.address)));
    }
    out
}

/// `ots_searchTransactionsBefore` / `After`: a page of transactions that touch `addr`.
fn search(c: &Ctx, p: &Params, before: bool) -> R {
    let who = p.address(0)?;
    let start = p.number_or_latest(1)?;
    let size = num(p, 2)?;
    if size == 0 || size > MAX_PAGE {
        return Err(RpcError::invalid_params("page size must be 1 to 1000"));
    }
    let (head, _) = c.be.chain.head();
    let chain_id = c.be.chain.spec().chain_id;
    let mut txs = Vec::new();
    let mut receipts_out = Vec::new();
    let mut first_page = false;
    let mut last_page = false;
    let mut scan = Scan::new(MAX_SCAN_BLOCKS);
    if let Some(blocks) = c.be.chain.ots_index_blocks(who, start, before, size, head) {
        // the blocks come from the index: read only those, same page rules as the walk below
        let mut full = false;
        for n in blocks.into_iter().filter(|n| *n <= head) {
            let frames = c.be.chain.ots_index_frame_txs(who, n)?;
            if append_touching(
                c,
                n,
                who,
                chain_id,
                size,
                &mut txs,
                &mut receipts_out,
                before,
                &frames,
            )? {
                full = true;
                break;
            }
        }
        if before {
            txs.reverse();
            receipts_out.reverse();
            first_page = !full;
            last_page = txs.len() < size;
        } else {
            last_page = !full;
            first_page = txs.len() < size;
        }
        return Ok(
            json!({"txs": txs, "receipts": receipts_out, "firstPage": first_page, "lastPage": last_page}),
        );
    }
    if before {
        if start == 0 {
            first_page = true;
            last_page = true;
            return Ok(
                json!({"txs": txs, "receipts": receipts_out, "firstPage": first_page, "lastPage": last_page}),
            );
        }
        let mut n = start.saturating_sub(1).min(head);
        loop {
            scan.step(n)?;
            if append_touching(
                c,
                n,
                who,
                chain_id,
                size,
                &mut txs,
                &mut receipts_out,
                true,
                &[],
            )? {
                break;
            }
            if n == 0 {
                first_page = true;
                break;
            }
            n -= 1;
        }
        txs.reverse();
        receipts_out.reverse();
        last_page = txs.len() < size;
    } else {
        let mut n = start.saturating_add(1);
        if n > head {
            first_page = true;
            last_page = true;
            return Ok(
                json!({"txs": txs, "receipts": receipts_out, "firstPage": first_page, "lastPage": last_page}),
            );
        }
        while n <= head {
            scan.step(n)?;
            if append_touching(
                c,
                n,
                who,
                chain_id,
                size,
                &mut txs,
                &mut receipts_out,
                false,
                &[],
            )? {
                break;
            }
            if n == head {
                last_page = true;
                break;
            }
            n += 1;
        }
        first_page = txs.len() < size;
    }
    Ok(json!({
        "txs": txs,
        "receipts": receipts_out,
        "firstPage": first_page,
        "lastPage": last_page,
    }))
}

#[allow(
    clippy::too_many_arguments,
    reason = "one private helper of the address-touching walk; a parameter struct would only rename them"
)]
fn append_touching(
    c: &Ctx,
    n: u64,
    who: Address,
    chain_id: u64,
    size: usize,
    txs: &mut Vec<Value>,
    receipts_out: &mut Vec<Value>,
    prepend_block: bool,
    frame_txs: &[usize],
) -> Result<bool, RpcError> {
    check_cancel(c)?;
    // a pruned body or unreadable receipts is an error, not a block without matches: the page
    // flags would claim a complete walk, and a log-only match would be lost
    c.be.chain.history(Class::Body, n)?;
    let Some(h) = c.be.chain.hash_by_number(n) else {
        return Ok(false);
    };
    let Some(b) = c.be.chain.block(h) else {
        return Ok(false);
    };
    let (rcs, _) = receipts(c, &b)?;
    let mut hits: Vec<(Value, Value)> = Vec::new();
    for (i, raw) in b.txs.iter().enumerate() {
        let Ok(t) = tx::decode_stored(raw, chain_id, None) else {
            continue;
        };
        let in_logs = rcs.get(i).is_some_and(|r| {
            r.get("logs").and_then(Value::as_array).is_some_and(|ls| {
                ls.iter()
                    .any(|l| l.get("address").and_then(Value::as_str) == Some(&format!("{who:#x}")))
            })
        });
        if t.from != who && t.to != Some(who) && !in_logs && !frame_txs.contains(&i) {
            continue;
        }
        let loc = Loc {
            block: b.hash,
            number: b.header.number,
            time: b.header.timestamp,
            index: u64::try_from(i).unwrap_or(u64::MAX),
            base_fee: b.header.base_fee,
            blob_base_fee: crate::json::loc_blob_fee(
                c.be.chain.spec(),
                b.header.timestamp,
                b.header.excess_blob_gas,
            ),
        };
        let txj = tx_json(raw, chain_id, Some(&loc))?;
        let rc = rcs.get(i).cloned().unwrap_or(Value::Null);
        hits.push((txj, rc));
    }
    if prepend_block {
        hits.reverse();
    }
    Ok(push_whole_block(hits, txs, receipts_out, size))
}

/// Adds every hit of one block, then reports whether the page is full. A page is never cut inside
/// a block: the next page starts at the next block, so a cut would skip the rest of this one.
/// A page can therefore hold more than `size` entries, as in Erigon.
fn push_whole_block(
    hits: Vec<(Value, Value)>,
    txs: &mut Vec<Value>,
    receipts_out: &mut Vec<Value>,
    size: usize,
) -> bool {
    for (txj, rc) in hits {
        txs.push(txj);
        receipts_out.push(rc);
    }
    txs.len() >= size
}

fn search_before(c: &Ctx, p: &Params) -> R {
    search(c, p, true)
}
fn search_after(c: &Ctx, p: &Params) -> R {
    search(c, p, false)
}

#[cfg(test)]
mod tests {
    use super::{page_range, push_whole_block, Scan, MAX_SCAN_BLOCKS};
    use serde_json::{json, Value};

    /// three hits in one block with page size 2 all go on the page.
    #[test]
    fn a_page_holds_the_whole_last_block() {
        let hits: Vec<(Value, Value)> = (0..3).map(|i| (json!(i), json!(i))).collect();
        let (mut txs, mut rcs) = (Vec::new(), Vec::new());
        assert!(push_whole_block(hits, &mut txs, &mut rcs, 2));
        assert_eq!(txs, vec![json!(0), json!(1), json!(2)]);
        assert_eq!(rcs.len(), 3);
        let (mut txs, mut rcs) = (Vec::new(), Vec::new());
        assert!(!push_whole_block(
            vec![(json!(0), json!(0))],
            &mut txs,
            &mut rcs,
            2
        ));
    }

    /// Follow-up to the cancel check: a walk stops with a range error after its block budget.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_scan_stops_at_its_block_budget() {
        let mut scan = Scan::new(3);
        for n in [9, 8, 7] {
            assert!(scan.step(n).is_ok());
        }
        let e = scan.step(6).unwrap_err();
        assert!(e.message.contains("stopped at block 6"), "{}", e.message);
        assert!(e.message.contains("too large"), "{}", e.message);
        let mut full = Scan::new(MAX_SCAN_BLOCKS);
        assert!((0..MAX_SCAN_BLOCKS).all(|n| full.step(n).is_ok()));
        assert!(full.step(MAX_SCAN_BLOCKS).is_err());
    }

    #[test]
    fn pages_count_from_the_end() {
        assert_eq!(page_range(25, 0, 10), (15, 25));
        assert_eq!(page_range(25, 1, 10), (5, 15));
        assert_eq!(page_range(25, 2, 10), (0, 5));
        assert_eq!(page_range(25, 3, 10), (0, 0));
        assert_eq!(page_range(0, 0, 10), (0, 0));
    }
}
