//! The Parity / OpenEthereum `trace_*` namespace (Erigon `rpc/jsonrpc/trace_*.go`, Nethermind
//! `TraceRpcModule`): `trace_block`, `trace_transaction` and `trace_get`, the flat call traces
//! ([`crate::flat`], geth `flatCallTracer` with Parity error names) of transactions re-executed
//! on the state of their block's parent. Class C3, like `debug_trace*`.

use crate::{
    api::{PreAccount, TraceOut, Tracer},
    debug::active_precompiles,
    eth::{block_of, chain_changed, range_limit},
    flat::{flat, Where},
    json::{addr, h256, hex, qu},
    server::{Cost, Ctx, Registry},
    types::{parse_address, resolve_tag, BlockRef, Params, RpcError, R},
};
use alloy_primitives::{Address, B256};
use serde_json::{json, Map, Value};
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    r.add("trace_block", Cost::C3, trace_block);
    r.add("trace_transaction", Cost::C3, trace_transaction);
    r.add("trace_get", Cost::C3, trace_get);
    r.add("trace_filter", Cost::C3, trace_filter);
    r.add("trace_replayTransaction", Cost::C3, replay_transaction);
    r.add("trace_replayBlockTransactions", Cost::C3, replay_block);
    r.add("trace_call", Cost::C3, trace_call);
    r.add("trace_callMany", Cost::C3, trace_call_many);
    // Nethermind: the `eth_simulateV1` blocks with OpenEthereum traces in place of `calls`
    r.add("trace_simulateV1", Cost::C3, simulate_v1);
    r.add("trace_rawTransaction", Cost::C3, raw_transaction);
    // Reth: per-opcode counts and gas; null for an unknown transaction or block
    r.add("trace_transactionOpcodeGas", Cost::C3, |c, p| {
        let h = p.hash(0)?;
        let Some((bh, i)) = c.be.chain.tx_location(h) else {
            return Ok(Value::Null);
        };
        let Some(b) = block_of(c, BlockRef::Hash(bh))? else {
            return Ok(Value::Null);
        };
        let i = usize::try_from(i).unwrap_or(usize::MAX);
        Ok(crate::debug::opcode_gas(c, &b, Some(i))?
            .pop()
            .unwrap_or(Value::Null))
    });
    r.add("trace_blockOpcodeGas", Cost::C3, |c, p| {
        let Some(b) = block_of(c, p.block_ref_or_latest(0)?)? else {
            return Ok(Value::Null);
        };
        let txs = crate::debug::opcode_gas(c, &b, None)?;
        Ok(json!({"blockHash": h256(b.hash), "blockNumber": b.header.number, "transactions": txs}))
    });
}

const CALLS: Tracer = Tracer::Call {
    only_top_call: false,
    with_log: false,
};

/// The flat traces of transaction `index` (every transaction when `None`) of block `hash`.
fn traces(
    c: &Ctx,
    hash: B256,
    number: u64,
    txs: &[alloy_primitives::Bytes],
    index: Option<usize>,
) -> Result<Vec<Value>, RpcError> {
    if let Some(stored) = c.be.chain.stored_flat_traces(hash, index) {
        return Ok(stored);
    }
    c.be.chain.history(Class::State, number.saturating_sub(1))?;
    let pre = active_precompiles(c, number)?;
    let out = c.be.state.trace(hash, index, &CALLS, c.cancel)?;
    let first = index.unwrap_or(0);
    let mut all = Vec::new();
    for (k, o) in out.iter().enumerate() {
        let i = first + k;
        let TraceOut::Call(f) = o else {
            return Err(RpcError::internal("a call trace was expected"));
        };
        let w = Where {
            block_hash: Some(hash),
            block_number: number,
            tx_hash: txs.get(i).map(|t| xone_executor::tx::tx_hash(t)),
            tx_index: u64::try_from(i).unwrap_or(u64::MAX),
        };
        all.extend(flat(f, Some(&pre), true, &w));
    }
    Ok(all)
}

/// `trace_block(block)`: every transaction's flat traces; `null` for an unknown block.
fn trace_block(c: &Ctx, p: &Params) -> R {
    let r = match p.opt(0).and_then(Value::as_str) {
        Some(s) if s.starts_with("0x") && s.len() == 66 => BlockRef::Hash(p.hash(0)?),
        _ => BlockRef::Number(p.number_or_latest(0)?),
    };
    let Some(b) = block_of(c, r)? else {
        return Ok(Value::Null);
    };
    let mut all = traces(c, b.hash, b.header.number, &b.txs, None)?;
    all.extend(reward_traces(c.be.chain.spec(), &b));
    Ok(Value::Array(all))
}

/// Erigon `newRewardTrace`: one `reward` trace per block or uncle beneficiary.
fn reward_traces(spec: &xone_chainspec::ChainSpec, b: &crate::api::BlockView) -> Vec<Value> {
    xone_executor::ethereum_block_rewards(spec, &b.header, &b.uncles)
        .into_iter()
        .map(|(who, kind, amount)| {
            json!({
                "action": {
                    "author": addr(who),
                    "rewardType": match kind {
                        xone_executor::RewardKind::Block => "block",
                        xone_executor::RewardKind::Uncle => "uncle",
                    },
                    "value": qu(amount),
                },
                "blockHash": h256(b.hash),
                "blockNumber": b.header.number,
                "result": null,
                "subtraces": 0,
                "traceAddress": [],
                "type": "reward",
            })
        })
        .collect()
}

/// The block and the index of transaction `h`.
fn located(c: &Ctx, h: B256) -> Result<Option<(crate::api::BlockView, usize)>, RpcError> {
    let Some((bh, i)) = c.be.chain.tx_location(h) else {
        return Ok(None);
    };
    let b =
        c.be.chain
            .block(bh)
            .ok_or_else(|| RpcError::server("block not found"))?;
    Ok(Some((b, usize::try_from(i).unwrap_or(usize::MAX))))
}

/// `trace_transaction(hash)`: the flat traces of one transaction; `null` when unknown.
fn trace_transaction(c: &Ctx, p: &Params) -> R {
    let Some((b, i)) = located(c, p.hash(0)?)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Array(traces(
        c,
        b.hash,
        b.header.number,
        &b.txs,
        Some(i),
    )?))
}

/// `trace_get(hash, indices)`: the trace of the transaction at `traceAddress` `indices` (hex
/// quantities); `null` when there is none.
fn trace_get(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    let want: Vec<u64> = match p.opt(1) {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.strip_prefix("0x"))
                    .and_then(crate::types::hex_u64)
                    .ok_or_else(|| RpcError::invalid_params("invalid trace index"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(RpcError::invalid_params("missing trace indices")),
    };
    let Some((b, i)) = located(c, h)? else {
        return Ok(Value::Null);
    };
    let all = traces(c, b.hash, b.header.number, &b.txs, Some(i))?;
    let at = serde_json::json!(want);
    Ok(all
        .into_iter()
        .find(|t| t.get("traceAddress") == Some(&at))
        .unwrap_or(Value::Null))
}

/// The address a trace is `from`: the caller or creator, the contract that self-destructs.
fn trace_from(t: &Value) -> Option<&str> {
    let a = t.get("action")?;
    a.get("from").or_else(|| a.get("address"))?.as_str()
}

/// The address a trace is `to`: the callee, the created contract, the refund address.
fn trace_to(t: &Value) -> Option<&str> {
    t.get("action")
        .and_then(|a| {
            a.get("to")
                .or_else(|| a.get("refundAddress"))
                .or_else(|| a.get("author"))
        })
        .or_else(|| t.get("result").and_then(|r| r.get("address")))?
        .as_str()
}

/// Parity `trace_filter` address match: with neither set every trace matches; with one the trace
/// must match it; with both, `union` takes either and the default `intersection` both.
fn filter_matches(t: &Value, from: &[Address], to: &[Address], union: bool) -> bool {
    let has = |set: &[Address], a: Option<&str>| {
        a.is_some_and(|a| {
            set.iter()
                .any(|x| a.eq_ignore_ascii_case(&format!("{x:#x}")))
        })
    };
    match (from.is_empty(), to.is_empty()) {
        (true, true) => true,
        (false, true) => has(from, trace_from(t)),
        (true, false) => has(to, trace_to(t)),
        (false, false) if union => has(from, trace_from(t)) || has(to, trace_to(t)),
        (false, false) => has(from, trace_from(t)) && has(to, trace_to(t)),
    }
}

fn addresses(o: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<Address>, RpcError> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| RpcError::invalid_params(format!("invalid {key}")))
                    .and_then(parse_address)
            })
            .collect(),
        Some(_) => Err(RpcError::invalid_params(format!("invalid {key}"))),
    }
}

fn count_of(o: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u64>, RpcError> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| RpcError::invalid_params(format!("invalid {key}"))),
        Some(Value::String(s)) => s
            .strip_prefix("0x")
            .and_then(crate::types::hex_u64)
            .map(Some)
            .ok_or_else(|| RpcError::invalid_params(format!("invalid {key}"))),
        Some(_) => Err(RpcError::invalid_params(format!("invalid {key}"))),
    }
}

/// `trace_filter({fromBlock, toBlock, fromAddress, toAddress, mode, after, count})`: the flat traces
/// of the blocks in the range that match the address sets, skipping `after` and stopping at
/// `count`. The range is bounded like `eth_getLogs` (`logs_blocks`). With an address set and
/// `--ots.index.frames` only the blocks the index gives re-execute; every block is still
/// read for its reward traces, which need only the header. Without the index every block
/// re-executes.
fn trace_filter(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    // the range is read in one pinned chain view, as eth_getLogs: a reorg or prune mid-scan
    // is an error, never traces of two branches in one reply
    let tip = c.be.chain.chain_view(None);
    let head = tip.head.0;
    let bound = |k: &str| match o.get(k) {
        None | Some(Value::Null) => Ok(head),
        Some(Value::String(s)) => resolve_tag(
            s,
            head,
            c.be.chain.finalized(),
            c.be.chain.safe(),
            c.be.chain.earliest(),
        ),
        Some(_) => Err(RpcError::invalid_params(format!("invalid {k}"))),
    };
    let (from, to) = (bound("fromBlock")?, bound("toBlock")?);
    if from > to {
        return Err(RpcError::invalid_params("invalid block range"));
    }
    if c.limits.logs_blocks != 0 && to - from > c.limits.logs_blocks {
        return Err(range_limit(c.limits.logs_blocks));
    }
    let (from_set, to_set) = (addresses(o, "fromAddress")?, addresses(o, "toAddress")?);
    let union = match o.get("mode").and_then(Value::as_str) {
        None | Some("intersection") => false,
        Some("union") => true,
        Some(_) => return Err(RpcError::invalid_params("invalid mode")),
    };
    // the hashes are pinned before the index read and every read below is by hash, so a head commit mid-scan
    // changes nothing; only a reorg of a scanned number does (checked per block)
    let view = c.be.chain.chain_view(Some((from, to.min(head))));
    // the index gives a superset of the blocks with a matching trace; the filter below decides
    let indexed = if from_set.is_empty() && to_set.is_empty() {
        None
    } else {
        let who: Vec<Address> = from_set.iter().chain(&to_set).copied().collect();
        c.be.chain
            .trace_index_blocks(&who, from, to.min(head), head)
    };
    let mut skip = count_of(o, "after")?.unwrap_or(0);
    let mut room = count_of(o, "count")?;
    let mut out = Vec::new();
    // the reply is bounded while it is built, not after
    let mut bytes = 0usize;
    let mut hashes = view.hashes.into_iter();
    for n in from..=to.min(head) {
        if room == Some(0) {
            break;
        }
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        // a hole in the canonical range is an error, not a gap in a complete-looking reply
        c.be.chain.history(Class::Body, n)?;
        let (_, pinned) = hashes
            .next()
            .filter(|(m, _)| *m == n)
            .ok_or_else(|| RpcError::server(format!("block {n} not found")))?;
        let b =
            c.be.chain
                .block(pinned)
                .ok_or_else(|| RpcError::server(format!("block {n} not found")))?;
        let mut block_traces = match &indexed {
            Some(set) if !set.contains(&n) => Vec::new(),
            _ => traces(c, b.hash, n, &b.txs, None)?,
        };
        if c.be.chain.hash_by_number(n) != Some(pinned) {
            return Err(chain_changed());
        }
        block_traces.extend(reward_traces(c.be.chain.spec(), &b));
        for t in block_traces {
            if !filter_matches(&t, &from_set, &to_set, union) {
                continue;
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            bytes = bytes.saturating_add(t.to_string().len() + 1);
            if bytes > c.limits.response_bytes {
                return Err(RpcError::new(-32003, "response too large"));
            }
            if c.limits.logs_results != 0 && out.len() >= c.limits.logs_results {
                return Err(RpcError::invalid_params(format!(
                    "query returned more than {} results",
                    c.limits.logs_results
                )));
            }
            out.push(t);
            if let Some(r) = room.as_mut() {
                *r -= 1;
                if *r == 0 {
                    break;
                }
            }
        }
    }
    Ok(Value::Array(out))
}

const PRESTATE: Tracer = Tracer::Prestate(xone_executor::trace::PrestateConfig {
    diff_mode: true,
    disable_code: false,
    disable_storage: false,
    include_empty: false,
});

/// `trace`, `stateDiff` and `vmTrace` from a `traceType` list.
fn wanted(p: &Params, i: usize) -> Result<(bool, bool, bool), RpcError> {
    wanted_of(p.opt(i))
}

pub(crate) fn wanted_of(v: Option<&Value>) -> Result<(bool, bool, bool), RpcError> {
    let Some(Value::Array(v)) = v else {
        return Err(RpcError::invalid_params("trace types must be an array"));
    };
    let mut trace = false;
    let mut diff = false;
    let mut vm = false;
    for t in v {
        match t.as_str() {
            Some("trace") => trace = true,
            Some("stateDiff") => diff = true,
            Some("vmTrace") => vm = true,
            Some(s) => return Err(RpcError::invalid_params(format!("unknown trace type {s}"))),
            None => return Err(RpcError::invalid_params("trace type must be a string")),
        }
    }
    Ok((trace, diff, vm))
}

const VM: Tracer = Tracer::Struct {
    enable_memory: true,
    disable_stack: false,
    disable_storage: false,
    enable_return_data: false,
    limit: 0,
};

/// Parity / OpenEthereum `vmTrace` from a struct-logger result.
fn vm_trace_json(r: &xone_executor::trace::StructResult) -> Value {
    let ops = nest_ops(&r.logs, 1).0;
    json!({"code": "0x", "ops": ops})
}

fn nest_ops(logs: &[xone_executor::trace::StructLog], depth: u64) -> (Vec<Value>, usize) {
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < logs.len() {
        let l = &logs[i];
        if l.depth != depth {
            break;
        }
        i += 1;
        let sub = if i < logs.len() && logs[i].depth > depth {
            let (sub_ops, n) = nest_ops(&logs[i..], depth + 1);
            i += n;
            Some(json!({"code": "0x", "ops": sub_ops}))
        } else {
            None
        };
        // A log is a pre-state: what the op did shows in the next step of the same frame.
        let next = logs.get(i).filter(|n| n.depth == depth);
        ops.push(vm_op(l, next, sub));
    }
    (ops, i)
}

fn vm_op(
    l: &xone_executor::trace::StructLog,
    next: Option<&xone_executor::trace::StructLog>,
    sub: Option<Value>,
) -> Value {
    // Parity leaves `ex` null for an op that failed.
    if l.error.is_some() {
        return json!({"pc": l.pc, "cost": l.required_cost, "ex": Value::Null, "sub": sub});
    }
    let used = next.map_or_else(|| l.gas.saturating_sub(l.gas_cost), |n| n.gas);
    let pushes = usize::from(xone_executor::trace::op_stack_io(l.op).1);
    let push: Vec<Value> = match next.and_then(|n| n.stack.as_ref()) {
        Some(st) => st[st.len().saturating_sub(pushes)..]
            .iter()
            .map(|v| qu(*v))
            .collect(),
        None => Vec::new(),
    };
    let mem = match (&l.memory, next.and_then(|n| n.memory.as_ref())) {
        (Some(old), Some(cur)) if cur.as_ref() != old.as_ref() => {
            let mut off = 0usize;
            let max = cur.len().min(old.len());
            while off < max && cur[off] == old[off] {
                off += 1;
            }
            Some(json!({"off": off, "data": hex(&cur[off..])}))
        }
        _ => None,
    };
    // Only SSTORE has a store: key is the stack top, value the one below it.
    let store = match l.stack.as_deref() {
        Some([.., v, k]) if l.op == 0x55 => {
            Some(json!({"key": h256(B256::from(*k)), "val": h256(B256::from(*v))}))
        }
        _ => None,
    };
    let ex = json!({"used": used, "push": push, "mem": mem, "store": store});
    json!({"pc": l.pc, "cost": l.gas_cost, "ex": ex, "sub": sub})
}

#[allow(
    clippy::too_many_arguments,
    reason = "the call, its block, the tracer options and the output sinks of one trace; a struct would be a redesign of the trace helpers"
)]
fn replay_tx(
    c: &Ctx,
    hash: B256,
    number: u64,
    txs: &[alloy_primitives::Bytes],
    index: usize,
    want_trace: bool,
    want_diff: bool,
    want_vm: bool,
) -> Result<Value, RpcError> {
    let mut out = Map::new();
    if want_vm {
        let frames = c.be.state.trace(hash, Some(index), &VM, c.cancel)?;
        out.insert(
            "vmTrace".into(),
            match frames.into_iter().next() {
                Some(TraceOut::Struct(r)) => vm_trace_json(&r),
                _ => Value::Null,
            },
        );
    } else {
        out.insert("vmTrace".into(), Value::Null);
    }
    if want_trace {
        out.insert(
            "trace".into(),
            Value::Array(traces(c, hash, number, txs, Some(index))?),
        );
    } else {
        out.insert("trace".into(), json!([]));
    }
    let frames = c.be.state.trace(hash, Some(index), &CALLS, c.cancel)?;
    let output = match frames.first() {
        Some(TraceOut::Call(f)) => f.output.as_ref().map_or(Value::Null, |b| hex(b)),
        _ => Value::Null,
    };
    out.insert("output".into(), output);
    if want_diff {
        let frames = c.be.state.trace(hash, Some(index), &PRESTATE, c.cancel)?;
        out.insert(
            "stateDiff".into(),
            match frames.into_iter().next() {
                Some(TraceOut::Prestate { pre, post }) => state_diff_json(&pre, post.as_ref()),
                _ => Value::Null,
            },
        );
    } else {
        out.insert("stateDiff".into(), Value::Null);
    }
    Ok(Value::Object(out))
}

fn replay_transaction(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    let (want_trace, want_diff, want_vm) = wanted(p, 1)?;
    let Some((b, i)) = located(c, h)? else {
        return Ok(Value::Null);
    };
    replay_tx(
        c,
        b.hash,
        b.header.number,
        &b.txs,
        i,
        want_trace,
        want_diff,
        want_vm,
    )
}

fn replay_block(c: &Ctx, p: &Params) -> R {
    let r = match p.opt(0).and_then(Value::as_str) {
        Some(s) if s.starts_with("0x") && s.len() == 66 => BlockRef::Hash(p.hash(0)?),
        _ => BlockRef::Number(p.number_or_latest(0)?),
    };
    let (want_trace, want_diff, want_vm) = wanted(p, 1)?;
    let Some(b) = block_of(c, r)? else {
        return Ok(Value::Null);
    };
    // One run per trace kind for the whole block, not one run per transaction.
    let cancelled = || {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            Err(RpcError::server("request cancelled"))
        } else {
            Ok(())
        }
    };
    let (hash, number) = (b.hash, b.header.number);
    let calls = c.be.state.trace(hash, None, &CALLS, c.cancel)?;
    let vm = if want_vm {
        cancelled()?;
        c.be.state.trace(hash, None, &VM, c.cancel)?
    } else {
        Vec::new()
    };
    let diff = if want_diff {
        cancelled()?;
        c.be.state.trace(hash, None, &PRESTATE, c.cancel)?
    } else {
        Vec::new()
    };
    let pre = if want_trace && c.be.chain.stored_flat_traces(hash, None).is_none() {
        c.be.chain.history(Class::State, number.saturating_sub(1))?;
        Some(active_precompiles(c, number)?)
    } else {
        None
    };
    let mut out = Vec::with_capacity(b.txs.len());
    for (i, tx) in b.txs.iter().enumerate() {
        let mut v = Map::new();
        v.insert(
            "vmTrace".into(),
            match vm.get(i) {
                Some(TraceOut::Struct(r)) => vm_trace_json(r),
                _ => Value::Null,
            },
        );
        let frame = match calls.get(i) {
            Some(TraceOut::Call(f)) => Some(f),
            _ => None,
        };
        v.insert(
            "trace".into(),
            if !want_trace {
                json!([])
            } else if let Some(stored) = c.be.chain.stored_flat_traces(hash, Some(i)) {
                Value::Array(stored)
            } else {
                let Some(f) = frame else {
                    return Err(RpcError::internal("a call trace was expected"));
                };
                let w = Where {
                    block_hash: Some(hash),
                    block_number: number,
                    tx_hash: Some(xone_executor::tx::tx_hash(tx)),
                    tx_index: u64::try_from(i).unwrap_or(u64::MAX),
                };
                Value::Array(flat(f, pre.as_ref(), true, &w))
            },
        );
        v.insert(
            "output".into(),
            // alloy `TraceResults.output` is required bytes
            frame
                .and_then(|f| f.output.as_ref())
                .map_or_else(|| hex(&[]), |b| hex(b)),
        );
        v.insert(
            "stateDiff".into(),
            match diff.get(i) {
                Some(TraceOut::Prestate { pre, post }) => state_diff_json(pre, post.as_ref()),
                _ => Value::Null,
            },
        );
        // Erigon `ReplayBlockTransactions` sets `transactionHash`; Blockscout and Subsquid need it.
        v.insert(
            "transactionHash".into(),
            h256(xone_executor::tx::tx_hash(tx)),
        );
        out.push(Value::Object(v));
    }
    Ok(Value::Array(out))
}

fn trace_call(c: &Ctx, p: &Params) -> R {
    let mut req = crate::call_args::parse(
        p.obj(0)?,
        c.limits.call_gas_cap,
        c.be.chain.spec().chain_id,
        c.be.chain.spec().ethereum_rules,
    )?;
    let (want_trace, want_diff, want_vm) = wanted(p, 1)?;
    let r = p.block_ref_or_latest(2)?;
    // Optional state and block overrides, same objects as debug_traceCall / eth_call.
    req.overrides.accounts =
        crate::overrides::state(p.opt(3), 3, c.be.chain.spec().ethereum_rules)?;
    req.overrides.block = crate::overrides::block(p.opt(4), 4)?;
    let Some(h) = crate::eth::header_of(c, r)? else {
        return Err(RpcError::server("unknown block"));
    };
    let mut out = Map::new();
    if want_vm {
        out.insert(
            "vmTrace".into(),
            match c.be.state.trace_call(h.hash(), &req, &VM, c.cancel)? {
                TraceOut::Struct(r) => vm_trace_json(&r),
                _ => Value::Null,
            },
        );
    } else {
        out.insert("vmTrace".into(), Value::Null);
    }
    match c.be.state.trace_call(h.hash(), &req, &CALLS, c.cancel)? {
        TraceOut::Call(f) => {
            out.insert(
                "output".into(),
                f.output.as_ref().map_or(Value::Null, |b| hex(b)),
            );
            if want_trace {
                let pre = active_precompiles(c, h.number)?;
                out.insert(
                    "trace".into(),
                    Value::Array(flat(&f, Some(&pre), true, &Where::default())),
                );
            } else {
                out.insert("trace".into(), json!([]));
            }
        }
        _ => {
            out.insert("output".into(), Value::Null);
            out.insert("trace".into(), json!([]));
        }
    }
    if want_diff {
        let diff = match c.be.state.trace_call(h.hash(), &req, &PRESTATE, c.cancel)? {
            TraceOut::Prestate { pre, post } => state_diff_json(&pre, post.as_ref()),
            _ => Value::Null,
        };
        out.insert("stateDiff".into(), diff);
    } else {
        out.insert("stateDiff".into(), Value::Null);
    }
    Ok(Value::Object(out))
}

/// `trace_callMany([[call, traceTypes], ...], block)` (OpenEthereum): the calls run in
/// order on one throw-away state, each on the effects of the ones before it; one
/// `{output, trace, stateDiff, vmTrace}` per call.
fn trace_call_many(c: &Ctx, p: &Params) -> R {
    let Some(Value::Array(list)) = p.opt(0) else {
        return Err(RpcError::invalid_params(
            "expected an array of [call, traceTypes]",
        ));
    };
    let mut items = Vec::with_capacity(list.len());
    let mut kinds = Vec::with_capacity(list.len());
    for (i, el) in list.iter().enumerate() {
        let pair = el.as_array().filter(|a| a.len() == 2).ok_or_else(|| {
            RpcError::invalid_params(format!("item {i}: expected [call, traceTypes]"))
        })?;
        let map = pair[0]
            .as_object()
            .ok_or_else(|| RpcError::invalid_params(format!("item {i}: call must be an object")))?;
        let req = crate::call_args::parse(
            map,
            c.limits.call_gas_cap,
            c.be.chain.spec().chain_id,
            c.be.chain.spec().ethereum_rules,
        )?;
        items.push(xone_executor::simulate::SeqItem::Call(Box::new(
            crate::exec::call_msg(&req),
        )));
        kinds.push(wanted_of(pair.get(1))?);
    }
    let r = p.block_ref_or_latest(1)?;
    sequence_traces(c, r, items, &kinds)
}

/// `trace_rawTransaction(rawTx, traceTypes)` (OpenEthereum): a signed transaction traced
/// on the latest state as `trace_call` traces a call, without sending it.
fn raw_transaction(c: &Ctx, p: &Params) -> R {
    let s = p
        .opt(0)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("rawTx must be hex"))?;
    let raw = crate::types::parse_bytes(s)
        .map_err(|e| RpcError::invalid_params(format!("rawTx: {}", e.message)))?;
    let kinds = [wanted(p, 1)?];
    let items = vec![xone_executor::simulate::SeqItem::RawTx(raw.into())];
    let mut out = sequence_traces(c, p.block_ref_or_latest(2)?, items, &kinds)?;
    match &mut out {
        Value::Array(a) if a.len() == 1 => Ok(a.remove(0)),
        _ => Err(RpcError::internal("one trace expected")),
    }
}

/// The OpenEthereum result objects of a sequence: one run per tracer kind any item asked for.
fn sequence_traces(
    c: &Ctx,
    r: crate::types::BlockRef,
    items: Vec<xone_executor::simulate::SeqItem>,
    kinds: &[(bool, bool, bool)],
) -> R {
    let Some(h) = crate::eth::header_of(c, r)? else {
        return Err(RpcError::server("unknown block"));
    };
    let run = |t: &Tracer| -> Result<Vec<TraceOut>, RpcError> {
        let mut out = Vec::with_capacity(items.len());
        c.be.state
            .trace_sequence(h.hash(), items.clone(), t, c.cancel, &mut |o| {
                out.push(o);
                true
            })?;
        if out.len() != items.len() {
            return Err(RpcError::internal("trace count differs from the calls"));
        }
        Ok(out)
    };
    traces_by(c, h.number, kinds, &run)
}

/// The OpenEthereum result objects of `kinds.len()` items that `run` traces with one tracer.
pub(crate) fn traces_by(
    c: &Ctx,
    number: u64,
    kinds: &[(bool, bool, bool)],
    run: &dyn Fn(&Tracer) -> Result<Vec<TraceOut>, RpcError>,
) -> R {
    let calls = run(&CALLS)?;
    let vms = if kinds.iter().any(|k| k.2) {
        Some(run(&VM)?)
    } else {
        None
    };
    let diffs = if kinds.iter().any(|k| k.1) {
        Some(run(&PRESTATE)?)
    } else {
        None
    };
    let pre = active_precompiles(c, number)?;
    let mut res = Vec::with_capacity(kinds.len());
    for (i, (want_trace, want_diff, want_vm)) in kinds.iter().copied().enumerate() {
        let mut out = Map::new();
        match &calls[i] {
            TraceOut::Call(f) => {
                out.insert(
                    "output".into(),
                    f.output.as_ref().map_or(Value::Null, |b| hex(b)),
                );
                out.insert(
                    "trace".into(),
                    if want_trace {
                        Value::Array(flat(f, Some(&pre), true, &Where::default()))
                    } else {
                        json!([])
                    },
                );
            }
            _ => {
                out.insert("output".into(), Value::Null);
                out.insert("trace".into(), json!([]));
            }
        }
        let diff = match (want_diff, diffs.as_ref().map(|d| &d[i])) {
            (true, Some(TraceOut::Prestate { pre, post })) => state_diff_json(pre, post.as_ref()),
            _ => Value::Null,
        };
        out.insert("stateDiff".into(), diff);
        let vm = match (want_vm, vms.as_ref().map(|v| &v[i])) {
            (true, Some(TraceOut::Struct(r))) => vm_trace_json(r),
            _ => Value::Null,
        };
        out.insert("vmTrace".into(), vm);
        res.push(Value::Object(out));
    }
    Ok(Value::Array(res))
}

/// OpenEthereum `StateDiff` (as reth and erigon serve it, and alloy and cryo decode it) from the
/// prestate tracer's diff mode: an account only in `pre` was deleted (`"-"`), one only in `post`
/// was created (`"+"`), and for one in both a field `post` leaves out kept its `pre` value. Each
/// field is `"="`, `{"+": v}`, `{"-": v}` or `{"*": {"from", "to"}}`; nonces are hex quantities.
fn state_diff_json(
    pre: &std::collections::BTreeMap<Address, PreAccount>,
    post: Option<&std::collections::BTreeMap<Address, PreAccount>>,
) -> Value {
    let mut out = Map::new();
    let Some(post) = post else {
        return Value::Object(out);
    };
    let zero = B256::ZERO;
    let mut addrs: Vec<Address> = pre.keys().chain(post.keys()).copied().collect();
    addrs.sort();
    addrs.dedup();
    for a in addrs {
        let (before, after) = (pre.get(&a), post.get(&a));
        // the tracer leaves a zero balance out
        let bal = |p: &PreAccount| qu(p.balance.unwrap_or(alloy_primitives::U256::ZERO));
        let non = |p: &PreAccount| json!(format!("{:#x}", p.nonce.unwrap_or(0)));
        let code = |p: &PreAccount| hex(p.code.as_deref().map_or(&[][..], |b| b.as_ref()));
        let mut storage = Map::new();
        let acc = match (before, after) {
            (Some(b), None) => {
                for (k, v) in &b.storage {
                    if let Value::String(k) = h256(*k) {
                        storage.insert(k, json!({"-": h256(*v)}));
                    }
                }
                json!({"balance": {"-": bal(b)}, "nonce": {"-": non(b)}, "code": {"-": code(b)}})
            }
            (None, Some(q)) => {
                for (k, v) in &q.storage {
                    if let Value::String(k) = h256(*k) {
                        storage.insert(k, json!({"+": h256(*v)}));
                    }
                }
                json!({"balance": {"+": bal(q)}, "nonce": {"+": non(q)}, "code": {"+": code(q)}})
            }
            (Some(b), Some(q)) => {
                let now = PreAccount {
                    code_hash: q.code_hash.or(b.code_hash),
                    balance: q.balance.or(b.balance),
                    nonce: q.nonce.or(b.nonce),
                    code: q.code.clone().or_else(|| b.code.clone()),
                    storage: Default::default(),
                };
                let mut slots: Vec<B256> =
                    b.storage.keys().chain(q.storage.keys()).copied().collect();
                slots.sort();
                slots.dedup();
                for k in slots {
                    let from = b.storage.get(&k).copied().unwrap_or(zero);
                    let to = q.storage.get(&k).copied().unwrap_or(zero);
                    if from != to {
                        if let Value::String(k) = h256(k) {
                            storage.insert(k, changed(h256(from), h256(to)));
                        }
                    }
                }
                json!({
                    "balance": changed(bal(b), bal(&now)),
                    "nonce": changed(non(b), non(&now)),
                    "code": changed(code(b), code(&now)),
                })
            }
            (None, None) => continue,
        };
        let Value::Object(mut acc) = acc else {
            continue;
        };
        acc.insert("storage".into(), Value::Object(storage));
        if let Value::String(k) = addr(a) {
            out.insert(k, Value::Object(acc));
        }
    }
    Value::Object(out)
}

fn changed(from: Value, to: Value) -> Value {
    if from == to {
        json!("=")
    } else {
        json!({"*": {"from": from, "to": to}})
    }
}

/// Nethermind's trace types are case-insensitive and default to `["trace"]`.
fn sim_kinds(v: Option<&Value>) -> Result<(bool, bool, bool), RpcError> {
    match v {
        None | Some(Value::Null) => Ok((true, false, false)),
        Some(Value::Array(a)) => {
            let norm: Vec<Value> = a
                .iter()
                .map(
                    |t| match t.as_str().map(str::to_ascii_lowercase).as_deref() {
                        Some("trace") => Value::from("trace"),
                        Some("statediff") => Value::from("stateDiff"),
                        Some("vmtrace") => Value::from("vmTrace"),
                        _ => t.clone(),
                    },
                )
                .collect();
            wanted_of(Some(&Value::Array(norm)))
        }
        Some(other) => wanted_of(Some(other)),
    }
}

fn simulate_v1(c: &Ctx, p: &Params) -> R {
    let kind = sim_kinds(p.opt(2))?;
    let input = crate::simulate::traced_input(c, p)?;
    let (hash, number) = (input.hash, input.number);
    let blocks = input.sim.clone();
    let n: usize = blocks.iter().map(|b| b.calls.len()).sum();
    let kinds = vec![kind; n];
    let run = |t: &Tracer| -> Result<Vec<TraceOut>, RpcError> {
        let out =
            c.be.state
                .simulate_traced(hash, blocks.clone(), t, c.cancel)?;
        if out.len() != n {
            return Err(RpcError::internal("trace count differs from the calls"));
        }
        Ok(out)
    };
    let Value::Array(traces) = traces_by(c, number, &kinds, &run)? else {
        return Err(RpcError::internal("trace results are not a list"));
    };
    crate::simulate::with_traces(input, traces)
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    use serde_json::json;

    #[test]
    fn simulate_trace_types_default_and_ignore_case() {
        assert_eq!(super::sim_kinds(None).unwrap(), (true, false, false));
        let v = serde_json::json!(["Trace", "STATEDIFF", "vmTrace"]);
        assert_eq!(super::sim_kinds(Some(&v)).unwrap(), (true, true, true));
        assert!(super::sim_kinds(Some(&serde_json::json!(["bogus"]))).is_err());
    }

    fn a(n: u8) -> Address {
        Address::with_last_byte(n)
    }

    #[test]
    fn address_sets_match_as_parity_does() {
        let call =
            json!({"action": {"from": format!("{:#x}", a(1)), "to": format!("{:#x}", a(2))}});
        let create = json!({"action": {"from": format!("{:#x}", a(1))}, "result": {"address": format!("{:#x}", a(3))}});
        let suicide = json!({"action": {"address": format!("{:#x}", a(4)), "refundAddress": format!("{:#x}", a(5))}});
        // no set: everything
        assert!(filter_matches(&call, &[], &[], false));
        // one set: that side
        assert!(filter_matches(&call, &[a(1)], &[], false));
        assert!(!filter_matches(&call, &[a(2)], &[], false));
        assert!(filter_matches(&create, &[], &[a(3)], false));
        assert!(filter_matches(&suicide, &[a(4)], &[a(5)], false));
        // both: intersection by default, either with union
        assert!(filter_matches(&call, &[a(1)], &[a(2)], false));
        assert!(!filter_matches(&call, &[a(1)], &[a(9)], false));
        assert!(filter_matches(&call, &[a(1)], &[a(9)], true));
        assert!(!filter_matches(&call, &[a(8)], &[a(9)], true));
    }

    fn view(
        n: u64,
        miner: Address,
        uncles: &[(u64, Address)],
        difficulty: u64,
    ) -> crate::api::BlockView {
        let h = |n, coinbase| xone_primitives::Header {
            number: n,
            coinbase,
            difficulty: alloy_primitives::U256::from(difficulty),
            ..Default::default()
        };
        let header = h(n, miner);
        crate::api::BlockView {
            hash: header.hash(),
            header,
            txs: vec![],
            uncles: uncles.iter().map(|(n, c)| h(*n, *c)).collect(),
            raw: Default::default(),
            td: None,
            withdrawals: None,
        }
    }

    fn eth(byz: u64, constantinople: u64) -> xone_chainspec::ChainSpec {
        let mut s = xone_chainspec::mainnet().with_ethereum_rules();
        s.byzantium = xone_chainspec::ForkBlock::At(byz);
        s.constantinople = xone_chainspec::ForkBlock::At(constantinople);
        s
    }

    /// Hand-checked: block 1,000,000 (5 ETH) with one ommer one block back (7/8 of 5 ETH),
    /// so the miner gets 5 + 5/32 ETH; the trace has Erigon's shape.
    #[test]
    fn reward_traces_homestead_block_with_ommer() {
        let b = view(1_000_000, a(1), &[(999_999, a(2))], 1);
        let t = reward_traces(&eth(4_370_000, 7_280_000), &b);
        let hash = format!("{:#x}", b.hash);
        let want = |who: u8, kind: &str, value: &str| {
            json!({"action": {"author": format!("{:#x}", a(who)), "rewardType": kind, "value": value},
                "blockHash": hash, "blockNumber": 1_000_000, "result": null, "subtraces": 0,
                "traceAddress": [], "type": "reward"})
        };
        assert_eq!(
            t,
            vec![
                want(1, "block", "0x478eae0e571ba000"),
                want(2, "uncle", "0x3cb71f51fc558000")
            ]
        );
        // trace_filter: a reward matches toAddress (and not fromAddress) on its author
        assert!(filter_matches(&t[1], &[], &[a(2)], false));
        assert!(!filter_matches(&t[1], &[a(2)], &[], false));
    }

    /// Constantinople pays 2 ETH; the ommer two blocks back gets 6/8.
    #[test]
    fn reward_traces_constantinople_ommer_distance() {
        let b = view(8_000_000, a(1), &[(7_999_998, a(2))], 1);
        let t = reward_traces(&eth(4_370_000, 7_280_000), &b);
        assert_eq!(t[0]["action"]["value"], "0x1c9f78d2893e4000");
        assert_eq!(t[1]["action"]["value"], "0x14d1120d7b160000");
    }

    /// No reward after the merge (difficulty 0) and none on XDPoS chains.
    #[test]
    fn no_reward_traces_post_merge_or_xdpos() {
        let spec = eth(4_370_000, 7_280_000);
        assert!(reward_traces(&spec, &view(16_000_000, a(1), &[], 0)).is_empty());
        let xdc = xone_chainspec::mainnet();
        assert!(reward_traces(&xdc, &view(1_000_000, a(1), &[(999_999, a(2))], 1)).is_empty());
    }

    /// vmTrace `ex.store` is the slot the SSTORE wrote (from its stack), and SLOAD has none.
    #[test]
    fn xor_hunt_vm_trace_store_is_the_written_slot() {
        use alloy_primitives::U256;
        use std::collections::BTreeMap;
        let k = |b: u8| B256::with_last_byte(b);
        let st = |m: &[(u8, u8)]| {
            Some(
                m.iter()
                    .map(|(a, b)| (k(*a), k(*b)))
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        let r = xone_executor::trace::StructResult {
            gas: 0,
            failed: false,
            return_value: Default::default(),
            logs: vec![
                vm_log(0, 0x60, 100, 3, vec![], None),
                xone_executor::trace::StructLog {
                    storage: st(&[(0, 0x2a)]),
                    ..vm_log(2, 0x54, 97, 3, vec![U256::ZERO], None)
                },
                vm_log(3, 0x50, 94, 2, vec![U256::from(0x2a)], None),
                vm_log(4, 0x60, 92, 3, vec![], None),
                vm_log(6, 0x60, 89, 3, vec![U256::from(7)], None),
                xone_executor::trace::StructLog {
                    storage: st(&[(0, 0x2a), (5, 7)]),
                    ..vm_log(8, 0x55, 86, 20000, vec![U256::from(7), U256::from(5)], None)
                },
                vm_log(9, 0x00, 66, 0, vec![], None),
            ],
        };
        let v = vm_trace_json(&r);
        assert!(v["ops"][1]["ex"]["store"].is_null(), "{v}");
        assert_eq!(
            v["ops"][5]["ex"]["store"],
            json!({"key": format!("{:#x}", k(5)), "val": format!("{:#x}", k(7))}),
            "{v}"
        );
    }

    fn vm_log(
        pc: u64,
        op: u8,
        gas: u64,
        gas_cost: u64,
        stack: Vec<alloy_primitives::U256>,
        error: Option<&str>,
    ) -> xone_executor::trace::StructLog {
        xone_executor::trace::StructLog {
            pc,
            op,
            gas,
            gas_cost,
            depth: 1,
            stack: Some(stack),
            error: error.map(str::to_owned),
            required_cost: if error.is_some() { 8 } else { 0 },
            ..Default::default()
        }
    }

    /// A failing step, as the logger records it (`gas_cost <= gas`), has a null vmTrace `ex`.
    #[test]
    fn vm_trace_failing_step_has_null_ex() {
        use alloy_primitives::U256;
        let r = xone_executor::trace::StructResult {
            gas: 30,
            failed: true,
            return_value: Default::default(),
            logs: vec![
                vm_log(0, 0x60, 30, 3, vec![], None),
                vm_log(2, 0x60, 27, 3, vec![U256::from(1)], None),
                vm_log(
                    4,
                    0x55,
                    24,
                    0,
                    vec![U256::from(1), U256::ZERO],
                    Some("out of gas"),
                ),
            ],
        };
        let v = vm_trace_json(&r);
        assert!(v["ops"][2]["ex"].is_null(), "{v}");
        assert!(v["ops"][1]["ex"].is_object(), "{v}");
        assert_eq!(v["ops"][2]["cost"], 8, "{v}");
    }

    /// vmTrace `ex.push` and `ex.used` of an op are read after the op runs.
    #[test]
    fn vm_trace_push_and_used_come_from_after_the_op() {
        use alloy_primitives::U256;
        let r = xone_executor::trace::StructResult {
            gas: 6,
            failed: false,
            return_value: Default::default(),
            logs: vec![
                vm_log(0, 0x60, 100, 3, vec![], None),
                vm_log(2, 0x60, 97, 3, vec![U256::from(0x2a)], None),
                vm_log(4, 0x00, 94, 0, vec![U256::from(0x2a), U256::from(1)], None),
            ],
        };
        let v = vm_trace_json(&r);
        assert_eq!(v["ops"][0]["ex"]["push"], json!(["0x2a"]), "{v}");
        assert_eq!(v["ops"][1]["ex"]["push"], json!(["0x1"]), "{v}");
        assert_eq!(v["ops"][2]["ex"]["push"], json!([]), "{v}");
        assert_eq!(v["ops"][0]["ex"]["used"], 97, "{v}");
    }
}
