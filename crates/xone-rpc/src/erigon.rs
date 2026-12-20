//! Erigon `erigon_*` extension methods that explorers and indexers call and that are a thin view
//! of data this node holds: `erigon_getHeaderByNumber`, `erigon_getHeaderByHash`,
//! `erigon_getLogsByHash`, `erigon_forks` and `erigon_blockNumber`. Shapes follow the Erigon
//! documentation (<https://docs.erigon.tech/interacting-with-erigon/erigon>) and reth's alias of
//! `erigon_getHeaderByNumber` (`crates/rpc/rpc-api/src/otterscan.rs`).
//! Served only when the API list names `erigon`. Also (Erigon `rpc/jsonrpc`):
//! `erigon_getBlockByTimestamp` (the highest block at or before the time, as Erigon's search),
//! `erigon_getLogs` (as `eth_getLogs`), `erigon_getLatestLogs` (newest first, by log or block
//! count), `erigon_getBlockReceiptsByBlockHash`, `erigon_getBalanceChangesInBlock` and
//! `erigon_nodeInfo` (`[admin_nodeInfo]`).

use crate::{
    eth::{header_by_hash, header_by_number, loc},
    json::{addr, h256, log_json, q, wide_q},
    server::{Cost, Ctx, Registry},
    types::{BlockRef, Params, RpcError, R},
};
use alloy_primitives::keccak256;
use serde_json::{json, Map, Value};
use xone_chainspec::ForkBlock;
use xone_primitives::WideBalance;
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    r.add("erigon_getHeaderByNumber", Cost::C1, header_by_number);
    r.add("erigon_getHeaderByHash", Cost::C1, header_by_hash);
    r.add("erigon_getLogsByHash", Cost::C2, logs_by_hash);
    r.add("erigon_forks", Cost::C0, forks);
    r.add("erigon_blockNumber", Cost::C0, |_, p| {
        Ok(json!(q(p.number_or_latest(0)?)))
    });
    r.add("erigon_getBlockByTimestamp", Cost::C2, block_by_timestamp);
    r.add("erigon_getLogs", Cost::C2, crate::eth::get_logs);
    r.add("erigon_getLatestLogs", Cost::C3, latest_logs);
    r.add("erigon_getBlockReceiptsByBlockHash", Cost::C2, |c, p| {
        p.hash(0)?;
        crate::eth::block_receipts(c, p)
    });
    r.add(
        "erigon_getBalanceChangesInBlock",
        Cost::C2,
        balance_changes_in_block,
    );
    r.add("erigon_nodeInfo", Cost::C0, |c, _| {
        Ok(json!([crate::admin::node_info_json(&c.be.net.node_info())]))
    });
}

/// The post-block balance of every account whose balance changed in the block (a deleted account
/// has balance 0).
fn balance_changes_in_block(c: &Ctx, p: &Params) -> R {
    let (n, hash) = crate::eth::state_block(c, p, 0)?;
    let (_, diff) = crate::xdc::balance_diff(c, n, hash)?;
    let mut out = Map::new();
    for (a, _, after) in diff {
        let after = after.unwrap_or_else(WideBalance::default);
        out.insert(key(a), wide_q(&after));
    }
    Ok(Value::Object(out))
}

/// A timestamp as a number or a hex quantity (Erigon `rpc.Timestamp`).
fn timestamp_arg(p: &Params, i: usize) -> Result<u64, RpcError> {
    match p.opt(i) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("invalid timestamp")),
        Some(Value::String(s)) => crate::types::parse_quantity(s),
        _ => Err(RpcError::invalid_params(
            "missing value for required argument 0",
        )),
    }
}

/// Erigon `GetBlockByTimestamp(ts, fullTx)`: the head when its time is at or before `ts`, block 0
/// when genesis is at or after it, else the highest block whose time is at or before `ts`.
fn block_by_timestamp(c: &Ctx, p: &Params) -> R {
    let ts = timestamp_arg(p, 0)?;
    let time_of = |n: u64| -> Result<u64, RpcError> {
        crate::eth::header_of(c, BlockRef::Number(n))?
            .map(|h| h.timestamp)
            .ok_or_else(|| RpcError::server(format!("no header found with header number: {n}")))
    };
    let head = c.be.chain.head().0;
    let n = if time_of(head)? <= ts {
        head
    } else if time_of(0)? >= ts {
        0
    } else {
        // the first block with time >= ts, then step back while above ts
        let (mut lo, mut hi) = (0u64, head);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if time_of(mid)? >= ts {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let mut n = lo;
        while n > 0 && time_of(n)? > ts {
            n -= 1;
        }
        n
    };
    let v = [json!(q(n)), json!(p.bool_or(1, false)?)];
    let pp = Params { v: &v, ..*p };
    crate::eth::block_by(c, &pp, true)
}

/// The window one `erigon_getLatestLogs` step reads, newest first.
const LATEST_LOGS_WINDOW: u64 = 1_000;

/// Erigon `GetLatestLogs(filter, {logCount, blockCount, ignoreTopicsOrder})`: matching logs from the
/// newest block of the range backwards, until `logCount` logs or `blockCount` blocks with logs
/// (default: one block). With `ignoreTopicsOrder` a log matches when it carries any listed topic.
fn latest_logs(c: &Ctx, p: &Params) -> R {
    let crit = p.obj(0)?.clone();
    let opts = p
        .opt(1)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(serde_json::Map::new);
    let num = |k: &str| opts.get(k).and_then(Value::as_u64).filter(|n| *n > 0);
    let (log_count, block_count) = match (num("logCount"), num("blockCount")) {
        (Some(_), Some(_)) => {
            return Err(RpcError::server("logs count & block count are ambigious"))
        }
        (l, None) if l.is_some() => (l, None),
        (None, b) if b.is_some() => (None, b),
        _ => (None, Some(1)),
    };
    let any_topic = opts.get("ignoreTopicsOrder").and_then(Value::as_bool) == Some(true);
    let wanted: Vec<Value> = if any_topic {
        crit.get("topics")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|t| match t {
                Value::Array(a) => a.clone(),
                Value::Null => vec![],
                v => vec![v.clone()],
            })
            .collect()
    } else {
        vec![]
    };
    // Erigon `logRangeLatestOnly`: an unset fromBlock is block 0, an unset toBlock the head
    let resolve = |k: &str, def: u64| -> Result<u64, RpcError> {
        match crit.get(k) {
            None | Some(Value::Null) => Ok(def),
            Some(Value::String(s)) => {
                let v = [json!(s)];
                Params { v: &v, ..*p }.number_or_latest(0)
            }
            Some(_) => Err(RpcError::invalid_params(format!("invalid {k}"))),
        }
    };
    let (begin, end) = if crit.get("blockHash").is_some_and(|v| !v.is_null()) {
        (None, None)
    } else {
        (
            Some(resolve("fromBlock", 0)?),
            Some(resolve("toBlock", p.head)?),
        )
    };
    if let (Some(b), Some(e)) = (begin, end) {
        if e < b {
            return Err(RpcError::invalid_params(format!(
                "invalid block range: end ({e}) < begin ({b})"
            )));
        }
    }
    let mut out: Vec<Value> = Vec::new();
    let mut blocks_seen = 0u64;
    let mut last_block: Option<String> = None;
    let mut window_end = end;
    loop {
        let mut f = crit.clone();
        if any_topic {
            f.remove("topics");
        }
        if let (Some(b), Some(e)) = (begin, window_end) {
            let lo = e.saturating_sub(LATEST_LOGS_WINDOW - 1).max(b);
            f.insert("fromBlock".into(), json!(q(lo)));
            f.insert("toBlock".into(), json!(q(e)));
            window_end = (lo > b).then(|| lo - 1);
        }
        let v = [Value::Object(f)];
        let mut logs = crate::eth::get_logs(c, &Params { v: &v, ..*p })?;
        // `eth_getLogs` streams its list into the raw result buffer: take it back
        let raw = c
            .raw_result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(bytes) = raw {
            logs = serde_json::from_slice(&bytes).map_err(|e| RpcError::internal(e.to_string()))?;
        }
        let mut list = match logs {
            Value::Array(l) => l,
            _ => vec![],
        };
        // newest transaction first; a transaction's logs keep their order (Erigon `order.Desc`)
        list.sort_by(|a, b| {
            let k = |x: &Value, f: &str| {
                x[f].as_str()
                    .and_then(|s| crate::types::parse_quantity(s).ok())
                    .unwrap_or(0)
            };
            (
                k(b, "blockNumber"),
                k(b, "transactionIndex"),
                k(a, "logIndex"),
            )
                .cmp(&(
                    k(a, "blockNumber"),
                    k(a, "transactionIndex"),
                    k(b, "logIndex"),
                ))
        });
        for l in list {
            if any_topic
                && !wanted.is_empty()
                && !l["topics"]
                    .as_array()
                    .is_some_and(|t| t.iter().any(|x| wanted.contains(x)))
            {
                continue;
            }
            let bn = l["blockNumber"].as_str().map(str::to_owned);
            if bn != last_block {
                if block_count.is_some_and(|n| blocks_seen >= n) {
                    return Ok(Value::Array(out));
                }
                blocks_seen += 1;
                last_block = bn;
            }
            out.push(l);
            if log_count.is_some_and(|n| u64::try_from(out.len()).is_ok_and(|l| l >= n)) {
                return Ok(Value::Array(out));
            }
        }
        if window_end.is_none() {
            return Ok(Value::Array(out));
        }
    }
}

/// One array of logs per transaction of the block, each log as `eth_getLogs` writes it.
fn logs_by_hash(c: &Ctx, p: &Params) -> R {
    let hash = p.hash(0)?;
    let b = crate::eth::block_of(c, BlockRef::Hash(hash))?
        .ok_or_else(|| RpcError::server("block not found"))?;
    if b.txs.is_empty() {
        return Ok(json!([]));
    }
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let rc = c.receipts_of(b.hash, || RpcError::server("receipts not found"))?;
    if rc.len() != b.txs.len() {
        return Err(RpcError::server("receipts not found"));
    }
    let mut first = 0u64;
    let mut out = Vec::with_capacity(rc.len());
    for (i, r) in rc.iter().enumerate() {
        let l = loc(c.be.chain.spec(), &b, i);
        let tx = keccak256(&b.txs[i]);
        let logs: Vec<Value> = r
            .logs
            .iter()
            .enumerate()
            .map(|(j, lg)| {
                let n = first.saturating_add(u64::try_from(j).unwrap_or(u64::MAX));
                let at = crate::json::log_index(
                    c.be.chain.spec(),
                    l.time,
                    n,
                    u64::try_from(j).unwrap_or(u64::MAX),
                );
                log_json(lg, &l, tx, l.index, at, false)
            })
            .collect();
        first = first.saturating_add(u64::try_from(logs.len()).unwrap_or(u64::MAX));
        out.push(Value::Array(logs));
    }
    Ok(Value::Array(out))
}

/// `{genesis, heightForks, timeForks}`: the genesis hash and the sorted fork activations after
/// genesis. A public Ethereum chain reports its fork schedule (the one of the eth/69 handshake); an XDC
/// table reports its non-zero block-gated forks and no time forks.
fn forks(c: &Ctx, _p: &Params) -> R {
    let spec = c.be.chain.spec();
    let (height, time) = if spec.ethereum_rules {
        (
            spec.fork_schedule.block_forks.clone(),
            spec.fork_schedule.time_forks.clone(),
        )
    } else {
        let mut h: Vec<u64> = spec
            .fork_rows()
            .into_iter()
            .filter_map(|(_, f)| match f {
                ForkBlock::At(n) if n > 0 => Some(n),
                _ => None,
            })
            .collect();
        h.sort_unstable();
        h.dedup();
        (h, Vec::new())
    };
    Ok(json!({
        "genesis": h256(spec.genesis_hash),
        "heightForks": height,
        "timeForks": time,
    }))
}

/// The lowercase `0x` key of an address in a JSON object (also used by `reth`).
pub(crate) fn key(a: alloy_primitives::Address) -> String {
    addr(a).as_str().map_or_else(String::new, str::to_owned)
}
