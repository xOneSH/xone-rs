//! `debug_` methods of geth, Nethermind, Reth and Besu that the core `debug` module does not serve:
//! the trace entry points by file, block and index, the Go-runtime methods (answered for a
//! Rust process: there is no garbage collector, so they report zero work and change nothing),
//! `debug_stacks` from the process's threads, the ethash seed hash, and Besu's batched submission.

use crate::{
    json::h256,
    server::{Cost, Ctx, Registry},
    types::{BlockRef, Params, RpcError, R},
};
use alloy_primitives::{keccak256, B256};
use serde_json::{json, Value};

/// ethash `epochLength`.
const EPOCH_LENGTH: u64 = 30_000;
/// The most transactions one `debug_batchSendRawTransaction` takes.
pub const MAX_BATCH_TXS: usize = 1_000;

pub fn register(r: &mut Registry) {
    // geth: the discv4 buckets; a node is an enode URL (this node keeps no peer ENRs),
    // `lastPong` the Unix ms of the pong that proved it and `failedChecks` the revalidation pings
    // unanswered since, where geth gives table times and successful checks
    r.add("debug_discoveryV4Table", Cost::C1, |c, _| {
        c.be.net.discovery_v4_table()
    });
    // Besu: the node's `/metrics` series as JSON
    r.add("debug_metrics", Cost::C1, |c, _| {
        c.be.net
            .metrics_text()
            .map(|t| metrics_json(&t))
            .ok_or_else(|| RpcError::server("metrics are not served by this node"))
    });
    r.add("debug_traceBlockFromFile", Cost::C3, trace_block_from_file);
    r.add("debug_traceTransactionByBlockAndIndex", Cost::C3, |c, p| {
        trace_by_index(c, p, p.block_ref(0)?)
    });
    r.add(
        "debug_traceTransactionByBlockhashAndIndex",
        Cost::C3,
        |c, p| trace_by_index(c, p, BlockRef::Hash(p.hash(0)?)),
    );
    r.add("debug_traceTransactionInBlockByHash", Cost::C3, |c, p| {
        trace_in_raw_block(c, p, false)
    });
    r.add("debug_traceTransactionInBlockByIndex", Cost::C3, |c, p| {
        trace_in_raw_block(c, p, true)
    });
    // geth `DebugAPI.ClearTxpool`: every pooled transaction is dropped
    r.add("debug_clearTxpool", Cost::C1, |c, _| {
        c.be.pool.clear(None).map_err(RpcError::server)?;
        Ok(Value::Null)
    });
    // MDBX reuses freed pages in place: there is no level compaction to run
    r.add("debug_chaindbCompact", Cost::C0, |_, _| Ok(Value::Null));
    r.add("debug_freeOSMemory", Cost::C0, |_, _| Ok(Value::Null));
    r.add("debug_gcStats", Cost::C0, |_, _| Ok(gc_stats()));
    // geth returns the previous setting; with no collector it is "off" (-1) and stays so
    r.add("debug_setGCPercent", Cost::C0, |_, p| {
        int_arg(p, 0)?;
        Ok(json!(-1))
    });
    // geth `SetMemoryLimit` returns the previous limit; Go's "no limit" is `math.MaxInt64`
    r.add("debug_setMemoryLimit", Cost::C0, |_, p| {
        int_arg(p, 0)?;
        Ok(json!(i64::MAX))
    });
    r.add("debug_stacks", Cost::C1, |_, p| {
        Ok(json!(stacks(p.opt(0).and_then(Value::as_str))))
    });
    r.add("debug_seedHash", Cost::C0, |_, p| {
        Ok(h256(seed_hash(index_arg(p, 0)?)))
    });
    // Nethermind `debug_resetHead(hash)`: `debug_setHead` to the number of a known block
    r.add("debug_resetHead", Cost::C0, reset_head);
    r.add("debug_batchSendRawTransaction", Cost::C2, batch_send);
    r.add("debug_accountInfoAt", Cost::C2, account_info_at);
    r.add("debug_getSyncStage", Cost::C0, sync_stage);
    // geth CPU profiles: served by a `profiling` build of the node (it replaces these three)
    for m in [
        "debug_cpuProfile",
        "debug_startCPUProfile",
        "debug_stopCPUProfile",
    ] {
        r.add(m, Cost::C0, |_, _| {
            Err(RpcError::server(
                "CPU profiling needs a node built with the `profiling` feature",
            ))
        });
    }
    // Go runtime profiles and execution traces have no Rust counterpart in this process
    for m in [
        "debug_blockProfile",
        "debug_mutexProfile",
        "debug_writeBlockProfile",
        "debug_writeMutexProfile",
        "debug_writeMemProfile",
        "debug_goTrace",
        "debug_startGoTrace",
        "debug_stopGoTrace",
    ] {
        r.add(m, Cost::C0, |_, _| {
            Err(RpcError::server(
                "not supported: a Go runtime profile; this node is not a Go process (CPU profiles: debug_cpuProfile)",
            ))
        });
    }
    // the Go sampling-rate knobs: nothing to set, geth answers null
    r.add("debug_setBlockProfileRate", Cost::C0, |_, p| {
        int_arg(p, 0)?;
        Ok(Value::Null)
    });
    r.add("debug_setMutexProfileFraction", Cost::C0, |_, p| {
        int_arg(p, 0)?;
        Ok(Value::Null)
    });
}

/// Reth `debug_accountInfoAt(block, txIndex, address)`: `{balance, nonce, code}` after the
/// transaction (as `debug_accountAt`), or null.
fn account_info_at(c: &Ctx, p: &Params) -> R {
    let block = crate::eth::block_of(c, p.block_ref(0)?)?
        .ok_or_else(|| RpcError::server("block not found"))?
        .hash;
    let tx_index = index_arg(p, 1)?;
    let address = p.address(2)?;
    let Some((acc, code)) = c.be.state.account_after_tx(block, tx_index, address)? else {
        return Ok(Value::Null);
    };
    let code = match code {
        Some(code) => code.to_vec(),
        None if acc.code_hash == keccak256([]) => vec![],
        None => {
            c.be.state
                .code(acc.code_hash)
                .map(|b| b.to_vec())
                .ok_or_else(|| RpcError::server("code not found"))?
        }
    };
    Ok(json!({
        "balance": crate::json::wide_q(&acc.balance),
        "nonce": crate::json::q(acc.nonce),
        "code": crate::json::hex(&code),
    }))
}

/// Nethermind `debug_getSyncStage`: `{currentStage, stages}` in Nethermind's stage names.
fn sync_stage(c: &Ctx, _: &Params) -> R {
    let current = match (c.be.chain.syncing(), c.be.net.peer_count()) {
        (Some(_), _) => "FullSync",
        (None, 0) => "WaitingForConnection",
        (None, _) => "WaitingForBlock",
    };
    Ok(json!({
        "currentStage": current,
        "stages": [
            {"stage": "FullSync", "description": "Downloading and executing blocks"},
            {"stage": "WaitingForBlock", "description": "In sync, waiting for the next block"},
            {"stage": "WaitingForConnection", "description": "No peers"},
        ],
    }))
}

fn int_arg(p: &Params, i: usize) -> Result<i64, RpcError> {
    p.opt(i)
        .and_then(Value::as_i64)
        .ok_or_else(|| RpcError::invalid_params(format!("invalid argument {i}: expected number")))
}

/// An index or block number as a JSON number or a hex quantity (Nethermind takes both).
fn index_arg(p: &Params, i: usize) -> Result<u64, RpcError> {
    match p.opt(i) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params(format!("invalid argument {i}"))),
        Some(Value::String(s)) => crate::types::parse_quantity(s),
        _ => Err(RpcError::invalid_params(format!(
            "missing value for required argument {i}"
        ))),
    }
}

/// `params` with its first `skip` arguments replaced by `head`.
fn with_args(head: Vec<Value>, p: &Params, skip: usize) -> Vec<Value> {
    head.into_iter()
        .chain(p.v.iter().skip(skip).cloned())
        .collect()
}

fn reparam<'a>(v: &'a [Value], p: &Params<'a>) -> Params<'a> {
    Params {
        v,
        head: p.head,
        head_hash: p.head_hash,
        finalized: p.finalized,
        safe: p.safe,
        earliest: p.earliest,
    }
}

/// geth `TraceBlockFromFile(file, config)`: the block RLP is read from a file on the node's host
/// (geth: `could not read file`), then traced as `debug_traceBlock`.
fn trace_block_from_file(c: &Ctx, p: &Params) -> R {
    let path = p.str(0)?;
    let blob =
        std::fs::read(path).map_err(|e| RpcError::server(format!("could not read file: {e}")))?;
    let v = with_args(vec![json!(crate::json::hex(&blob))], p, 1);
    crate::debug::trace_block_raw(c, &reparam(&v, p))
}

/// Nethermind `debug_traceTransactionByBlock(hash)AndIndex(block, index, options)`.
fn trace_by_index(c: &Ctx, p: &Params, r: BlockRef) -> R {
    let i = index_arg(p, 1)?;
    let b = crate::eth::block_of(c, r)?.ok_or_else(|| RpcError::server("block not found"))?;
    let raw = usize::try_from(i)
        .ok()
        .and_then(|i| b.txs.get(i))
        .ok_or_else(|| RpcError::server("transaction not found"))?;
    let v = with_args(vec![h256(xone_executor::tx::tx_hash(raw))], p, 2);
    crate::debug::trace_tx(c, &reparam(&v, p))
}

/// Nethermind `debug_traceTransactionInBlockByHash/ByIndex(blockRlp, tx, options)`: the block need
/// not be in the chain; it is traced as `debug_traceBlock` and the one transaction's trace returned.
fn trace_in_raw_block(c: &Ctx, p: &Params, by_index: bool) -> R {
    let v = with_args(vec![json!(p.str(0)?)], p, 2);
    let mut all = crate::debug::trace_block_raw(c, &reparam(&v[..v.len().min(2)], p))?;
    // the block trace is streamed into the raw result buffer: take it back and pick one entry
    let raw = c
        .raw_result
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(bytes) = raw {
        all = serde_json::from_slice(&bytes).map_err(|e| RpcError::internal(e.to_string()))?;
    }
    let Value::Array(list) = all else {
        return Err(RpcError::internal("block trace is not a list"));
    };
    let found = if by_index {
        let i = usize::try_from(index_arg(p, 1)?).unwrap_or(usize::MAX);
        list.get(i).cloned()
    } else {
        let want = h256(p.hash(1)?);
        list.into_iter().find(|t| t["txHash"] == want)
    };
    found
        .map(|t| t.get("result").cloned().unwrap_or(t))
        .ok_or_else(|| RpcError::server("transaction not found in block"))
}

/// geth `debug.GCStats` for a process without a collector.
fn gc_stats() -> Value {
    json!({
        "LastGC": "0001-01-01T00:00:00Z",
        "NumGC": 0,
        "PauseTotal": 0,
        "Pause": [],
        "PauseEnd": [],
        "PauseQuantiles": null,
    })
}

/// geth `Stacks(filter)` lists goroutines; a Rust process has OS threads: one line per thread
/// (`/proc/self/task`): id, name and scheduler state. `filter` keeps lines containing it.
fn stacks(filter: Option<&str>) -> String {
    let mut out = String::new();
    let Ok(dir) = std::fs::read_dir("/proc/self/task") else {
        return "threads are not listed on this platform\n".to_owned();
    };
    let mut tids: Vec<u64> = dir
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    tids.sort_unstable();
    for t in tids {
        // a thread that exited between the listing and the read is skipped
        let (Ok(name), Ok(stat)) = (
            std::fs::read_to_string(format!("/proc/self/task/{t}/comm")),
            std::fs::read_to_string(format!("/proc/self/task/{t}/stat")),
        ) else {
            continue;
        };
        // the state follows the `(comm)` field, which may hold spaces
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .unwrap_or("?");
        let line = format!("thread {t} [{}] state {state}\n", name.trim());
        if filter.is_none_or(|f| line.contains(f)) {
            out.push_str(&line);
        }
    }
    out
}

/// ethash `SeedHash(block)`: keccak256 applied `block / 30000` times to 32 zero bytes.
pub fn seed_hash(block: u64) -> B256 {
    let mut seed = B256::ZERO;
    for _ in 0..block / EPOCH_LENGTH {
        seed = keccak256(seed);
    }
    seed
}

fn reset_head(c: &Ctx, p: &Params) -> R {
    let h =
        c.be.chain
            .header(p.hash(0)?)
            .ok_or_else(|| RpcError::server("block not found"))?;
    let v = [json!(crate::json::q(h.number))];
    crate::debug::set_head(c, &reparam(&v, p))?;
    Ok(json!(true))
}

/// Besu `debug_batchSendRawTransaction([raw..])`: each transaction as `eth_sendRawTransaction`,
/// `[{index, success, errorMessage?}]` in order.
fn batch_send(c: &Ctx, p: &Params) -> R {
    let list = p
        .opt(0)
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("invalid argument 0: expected array"))?;
    if list.len() > MAX_BATCH_TXS {
        return Err(RpcError::invalid_params(format!(
            "at most {MAX_BATCH_TXS} transactions per batch"
        )));
    }
    let mut out = Vec::with_capacity(list.len());
    for (i, raw) in list.iter().enumerate() {
        let v = [raw.clone()];
        let mut row = json!({"index": i, "success": true});
        if let Err(e) = crate::eth::send_raw(c, &reparam(&v, p)) {
            row["success"] = json!(false);
            row["errorMessage"] = e.to_value()["message"].clone();
        }
        out.push(row);
    }
    Ok(Value::Array(out))
}

/// Besu `debug_metrics`: `{category: {name: value}}` from the Prometheus text of `/metrics`. The
/// category is the name's first segment after `xone_` (`xone_p2p_peers` is `p2p`/`peers`); a
/// labelled series nests by its label text (`{"version=\"1\"": 1}`).
pub(crate) fn metrics_json(text: &str) -> Value {
    let mut out = serde_json::Map::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let Some((series, v)) = line.rsplit_once(' ') else {
            continue;
        };
        // integers stay integers; anything else (seconds, ratios, NaN) is a float or null
        let num = match (v.parse::<u64>(), v.parse::<f64>()) {
            (Ok(n), _) => json!(n),
            (_, Ok(f)) => serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number),
            _ => continue,
        };
        let (name, labels) = match series.split_once('{') {
            Some((n, l)) => (n, Some(l.trim_end_matches('}'))),
            None => (series, None),
        };
        let bare = name.strip_prefix("xone_").unwrap_or(name);
        let (cat, rest) = bare.split_once('_').unwrap_or(("xone", bare));
        let c = out
            .entry(cat.to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        match labels {
            None => {
                c[rest] = num;
            }
            Some(l) => {
                if !c[rest].is_object() {
                    c[rest] = Value::Object(serde_json::Map::new());
                }
                c[rest][l] = num;
            }
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_json_groups_by_category() {
        let t = "# HELP xone_p2p_peers Peers.\n# TYPE xone_p2p_peers gauge\nxone_p2p_peers 3\n\
                 xone_build_info{version=\"1\"} 1\nxone_import_seconds 0.25\nup 1\n";
        let j = metrics_json(t);
        assert_eq!(j["p2p"]["peers"], 3);
        assert_eq!(j["build"]["info"]["version=\"1\""], 1);
        assert_eq!(j["import"]["seconds"], 0.25);
        assert_eq!(j["xone"]["up"], 1);
    }

    #[test]
    fn seed_hash_matches_ethash() {
        assert_eq!(seed_hash(0), B256::ZERO);
        assert_eq!(seed_hash(29_999), B256::ZERO);
        // ethash epoch 1 seed: keccak256 of 32 zero bytes
        assert_eq!(
            seed_hash(30_000),
            "0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
                .parse::<B256>()
                .unwrap()
        );
        assert_eq!(seed_hash(60_000), keccak256(seed_hash(30_000)));
    }

    #[test]
    fn stacks_lists_this_thread_and_filters() {
        let all = stacks(None);
        assert!(all.lines().count() >= 1, "{all}");
        assert!(stacks(Some("no-such-thread-name")).is_empty());
    }
}
