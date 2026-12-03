//! `debug_*` subset (geth `eth/api_debug.go`, `internal/ethapi/api.go`, `eth/tracers/api.go`):
//! `getRawHeader`, `getRawBlock`, `getRawReceipts`, `getRawTransaction`, `getRawTransactions`
//! and `traceTransaction`, `traceBlockByNumber`, `traceBlockByHash`, `traceCall` with the native tracers
//! `callTracer`, `prestateTracer`, `4byteTracer`, `noopTracer`, `muxTracer` and the default struct
//! (opcode) logger (`logger/logger.go`)
//! (`tracers/native/call.go`, `prestate.go`, `4byte.go`, `noop.go`, `mux.go`). Class C3.
//! With `--features js-tracer`, a geth JS tracer object (or the bundled `opcountTracer`) is also
//! accepted on canonical traces, raw-block `debug_traceBlock` / `debug_traceBadBlock`,
//! `debug_traceSequence`, and as a sub-tracer inside `muxTracer`. `debug_traceSequence`
//! takes every tracer, `muxTracer` included (it re-runs the sequence once per sub-tracer).

use crate::{
    api::{CallFrame, CallLog, CallRequest, PreAccount, TraceOut, Tracer},
    eth::{block_of, header_of, range_limit},
    flat::{flat, Where},
    json::{addr, h256, header_rlp, hex, q, qu, wide_q},
    server::{Cost, Ctx, Registry},
    types::{parse_quantity, BlockRef, Params, RpcError, R},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::{json, Map, Value};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "js-tracer")]
use std::time::{Duration, Instant};
use xone_state::{propose, Proposal, StateDiff, StateRead};
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    // geth `MemStats` shape (`crate::memstats`)
    r.add("debug_memStats", Cost::C0, |_, _| crate::memstats::sample());
    r.add("debug_getRawHeader", Cost::C1, |c, p| {
        Ok(header_of(c, p.block_ref(0)?)?.map_or(Value::Null, |h| hex(&header_rlp(&h))))
    });
    r.add("debug_getRawBlock", Cost::C1, |c, p| {
        Ok(block_of(c, p.block_ref(0)?)?.map_or(Value::Null, |b| hex(&b.raw)))
    });
    r.add("debug_verbosity", Cost::C0, |c, p| {
        let level = p
            .opt(0)
            .and_then(Value::as_u64)
            .and_then(|l| u8::try_from(l).ok().filter(|l| *l <= 5))
            .ok_or_else(|| RpcError::invalid_params("verbosity must be a number, 0 to 5"))?;
        c.be.net.set_log_verbosity(level).map(|()| Value::Null)
    });
    r.add("debug_vmodule", Cost::C0, |c, p| {
        c.be.net.set_log_vmodule(p.str(0)?).map(|()| Value::Null)
    });
    r.add("debug_codeByHash", Cost::C1, code_by_hash);
    r.add("debug_preimage", Cost::C1, preimage);
    r.add("debug_getRawReceipts", Cost::C1, raw_receipts);
    // Nethermind `debug_getConfigValue(category, name)`: xone's keys are the `dumpconfig` TOML keys,
    // `category.name` (or one dotted key); null when not set, secrets redacted
    r.add("debug_getConfigValue", Cost::C0, |c, p| {
        let category = p.str(0)?;
        let key = match p.opt(1).and_then(Value::as_str).filter(|n| !n.is_empty()) {
            Some(name) if !category.is_empty() => format!("{category}.{name}"),
            Some(name) => name.to_owned(),
            None => category.to_owned(),
        };
        Ok(c.be.net.config_value(&key)?.unwrap_or(Value::Null))
    });
    // Besu: the block's EIP-7685 requests (null before Prague, [] for genesis), by re-execution
    r.add("debug_getRawExecutionRequests", Cost::C3, |c, p| {
        let Some(b) = crate::eth::block_of(c, p.block_ref(0)?)? else {
            return Err(RpcError::server("Block not found"));
        };
        if b.header.requests_hash.is_none() {
            return Ok(Value::Null);
        }
        if b.header.number == 0 {
            return Ok(json!([]));
        }
        Ok(match c.be.state.block_requests(b.hash, c.cancel)? {
            Some(list) => Value::Array(list.iter().map(|r| crate::json::hex(r)).collect()),
            None => Value::Null,
        })
    });
    r.add(
        "debug_getRawBlockAccessList",
        Cost::C3,
        raw_block_access_list,
    );
    r.add("debug_getRawTransaction", Cost::C1, raw_tx);
    r.add("debug_getRawTransactions", Cost::C1, raw_txs);
    r.add("debug_traceTransaction", Cost::C3, trace_tx);
    r.add("debug_traceCall", Cost::C3, trace_call);
    r.add("debug_traceSequence", Cost::C3, trace_sequence);
    r.add("debug_traceCallMany", Cost::C3, trace_sequence);
    // Nethermind: the `eth_simulateV1` blocks with each call's trace in place of `calls`
    r.add("debug_simulateV1", Cost::C3, |c, p| {
        let t = tracer(p, 2)?;
        let input = crate::simulate::traced_input(c, p)?;
        let (hash, number) = (input.hash, input.number);
        let blocks = input.sim.clone();
        let run = |tr: &Tracer, sink: &mut dyn FnMut(TraceOut) -> bool| {
            let outs =
                c.be.state
                    .simulate_traced(hash, blocks.clone(), tr, c.cancel)?;
            outs.into_iter().all(sink);
            Ok(())
        };
        let live = |hook, budget, deadline, sink: &mut dyn FnMut(_) -> bool| {
            let outs = c.be.state.simulate_traced_live(
                hash,
                blocks.clone(),
                hook,
                budget,
                deadline,
                c.cancel,
            )?;
            outs.into_iter().all(sink);
            Ok(())
        };
        let traces = seq_run_by(c, number, &live, &run, &t, &Cell::new(0))?;
        crate::simulate::with_traces(input, traces)
    });
    r.add("debug_traceBlock", Cost::C3, trace_block_raw);
    r.add("debug_traceBlockByNumber", Cost::C3, |c, p| {
        trace_block(c, p, BlockRef::Number(p.number_or_latest(0)?))
    });
    r.add("debug_traceBlockByHash", Cost::C3, |c, p| {
        trace_block(c, p, BlockRef::Hash(p.hash(0)?))
    });
    r.add("debug_getBadBlocks", Cost::C1, bad_blocks);
    // Nethermind, geth, Besu database and maintenance methods
    crate::db_maint::register_debug(r);
    r.add("debug_setHead", Cost::C0, set_head);
    r.add("debug_chaindbProperty", Cost::C1, chaindb_property);
    r.add("debug_dbAncients", Cost::C1, |c, _p| {
        Ok(json!(q(c.be.chain.ancients()?)))
    });
    r.add("debug_dbGet", Cost::C1, db_get);
    r.add("debug_dbAncient", Cost::C1, |c, p| {
        let kind = p.str(0)?;
        let n = crate::types::parse_quantity(p.str(1)?)?;
        match c.be.chain.ancient(kind, n)? {
            Some(b) => Ok(hex(&b)),
            None => Err(RpcError::server("ancient item not found")),
        }
    });
    r.add("debug_accountRange", Cost::C2, account_range);
    r.add("debug_dumpBlock", Cost::C2, dump_block);
    r.add("debug_printBlock", Cost::C1, print_block);
    r.add("debug_getAccessibleState", Cost::C1, |c, p| {
        let from = p.number_or_latest(0)?;
        let to = p.number_or_latest(1)?;
        Ok(json!(q(c.be.chain.accessible_state(from, to)?)))
    });
    r.add("debug_getTrieFlushInterval", Cost::C0, |c, _p| {
        Ok(json!(q(c.be.chain.trie_flush_interval())))
    });
    r.add("debug_setTrieFlushInterval", Cost::C0, |c, p| {
        let n = crate::types::parse_quantity(p.str(0)?)?;
        Ok(json!(q(c.be.chain.set_trie_flush_interval(n)?)))
    });
    r.add("debug_storageRangeAt", Cost::C2, storage_range_at);
    r.add("debug_accountAt", Cost::C2, account_at);
    r.add(
        "debug_getModifiedAccountsByNumber",
        Cost::C2,
        modified_by_number,
    );
    r.add(
        "debug_getModifiedAccountsByHash",
        Cost::C2,
        modified_by_hash,
    );
    r.add("debug_traceBadBlock", Cost::C3, trace_bad_block);
    r.add("debug_traceChain", Cost::C3, trace_chain);
    r.add(
        "debug_standardTraceBlockToFile",
        Cost::C3,
        standard_trace_to_file,
    );
    r.add(
        "debug_standardTraceBadBlockToFile",
        Cost::C3,
        standard_trace_bad_block_to_file,
    );
    r.add("debug_intermediateRoots", Cost::C3, intermediate_roots);
    r.add("debug_executionWitness", Cost::C3, |c, p| {
        crate::exec_witness::serve(c, p.block_ref(0)?, "debug_executionWitness")
    });
    r.add("debug_getStatelessInput", Cost::C3, |c, p| {
        crate::stateless_input::serve(c, p.block_ref(0)?)
    });
    r.add("debug_executionWitnessByBlockHash", Cost::C3, |c, p| {
        crate::exec_witness::serve(
            c,
            BlockRef::Hash(p.hash(0)?),
            "debug_executionWitnessByBlockHash",
        )
    });
    r.add(
        "debug_stateRootWithUpdates",
        Cost::C1,
        state_root_with_updates,
    );
    r.add("debug_chainConfig", Cost::C0, chain_config);
    crate::debug_compat::register(r);
}

/// Effective XDC fork rows and consensus settings.
fn chain_config(c: &Ctx, _: &Params) -> R {
    use xone_chainspec::ForkBlock;
    let s = c.be.chain.spec();
    let fork = |fb: ForkBlock| -> Value {
        match fb {
            ForkBlock::At(n) => q(n),
            ForkBlock::Unscheduled => json!("unscheduled"),
            ForkBlock::Never => Value::Null,
        }
    };
    let mut forks = Map::new();
    for ((_, fb), key) in s
        .fork_rows()
        .into_iter()
        .zip(xone_chainspec::ChainSpec::FORK_KEYS.iter())
    {
        forks.insert((*key).to_string(), fork(fb));
    }
    let mut effective = Map::new();
    for (key, fb) in s.effective.rows() {
        effective.insert(key.to_string(), fork(fb));
    }
    let v2 = s.xdpos.v2.as_ref().map(|v| {
        let configs: Map<String, Value> = v
            .configs
            .iter()
            .map(|(round, c)| {
                (
                    round.to_string(),
                    json!({
                        "minePeriod": q(c.mine_period),
                        "timeoutSyncThreshold": q(c.timeout_sync_threshold),
                        "timeoutPeriod": q(c.timeout_period),
                        "certThreshold": c.cert_threshold,
                        "maxMasternodes": q(c.max_masternodes),
                        "maxProtectorNodes": q(c.max_protector_nodes),
                        "maxObserverNodes": q(c.max_observer_nodes),
                        "masternodeReward": c.masternode_reward,
                        "protectorReward": c.protector_reward,
                        "observerReward": c.observer_reward,
                        "minimumMinerBlockPerEpoch": q(c.minimum_miner_block_per_epoch),
                        "limitPenaltyEpoch": q(c.limit_penalty_epoch),
                        "minimumSigningTx": q(c.minimum_signing_tx),
                        "expTimeout": {"base": c.exp_timeout.base, "maxExponent": c.exp_timeout.max_exponent},
                    }),
                )
            })
            .collect();
        let mut out = json!({
            "switchBlock": q(v.switch_block),
            "switchEpoch": q(v.switch_epoch),
            "configs": configs,
        });
        // geth `omitempty`: only a chain that sets it shows it
        if let (Some(b), Some(o)) = (v.bal_seal_block, out.as_object_mut()) {
            o.insert("balSealBlock".into(), json!(q(b)));
        }
        out
    });
    Ok(json!({
        "chainId": q(s.chain_id),
        "genesisHash": h256(s.genesis_hash),
        "genesisStateRoot": h256(s.genesis_state_root),
        "forks": forks,
        "effective": effective,
        "quietWindow": q(s.quiet_window()),
        "xdpos": {
            "period": q(s.xdpos.period),
            "epoch": q(s.xdpos.epoch),
            "reward": q(s.xdpos.reward),
            "rewardCheckpoint": q(s.xdpos.reward_checkpoint),
            "gap": q(s.xdpos.gap),
            "foudationWalletAddr": addr(s.xdpos.foundation_wallet),
            "maxMasternodesV2": q(s.xdpos.max_masternodes_v2),
            "v2": v2,
        },
    }))
}

/// geth `DebugAPI.GetBadBlocks`: the in-memory invalid-block record, newest first.
/// Each entry has `hash`, `blockNumber`, `reason`, and `rlp` / `block` when the store still holds it.
fn bad_blocks(c: &Ctx, _: &Params) -> R {
    let mut out = Vec::new();
    for (hash, number, reason) in c.be.chain.bad_blocks() {
        let block = c.be.chain.block(hash);
        let rlp = block.as_ref().map(|b| hex(&b.raw));
        let hdr = block.map(|b| crate::json::header_json(&b.header, hash));
        out.push(json!({
            "hash": crate::json::h256(hash),
            "blockNumber": crate::json::q(number),
            "reason": reason,
            "rlp": rlp,
            "block": hdr,
        }));
    }
    Ok(Value::Array(out))
}

/// geth `DebugAPI.SetHead`: rewind to `number`. Refused above the head, below the committed
/// floor, or while this node produces blocks.
pub(crate) fn set_head(c: &Ctx, p: &Params) -> R {
    let n = p.number_or_latest(0)?;
    c.be.chain.set_head(n).map(|()| Value::Null)
}

/// geth `DebugAPI.ChaindbProperty`: store table stats. The property name is accepted and
/// ignored: this node has one MDBX environment, not leveldb.
///
/// a single lookup key names both the MDBX table and the row. The form is
/// `<table>/<hex>` (for example `CanonicalHeaders/0x0000000000000001`). Table names are
/// `xone_db::mdbx::T::name`. The method does not scan every table: a key without `/`, or an
/// unknown table name, is invalid.
fn parse_db_get_key(s: &str) -> Result<(&str, Vec<u8>), RpcError> {
    let Some((table, key)) = s.split_once('/') else {
        return Err(RpcError::invalid_params(
            "debug_dbGet key must be <table>/<hex>, e.g. CanonicalHeaders/0x00..; this node does not scan every MDBX table",
        ));
    };
    if table.is_empty() || !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(RpcError::invalid_params(format!("unknown table {table:?}")));
    }
    Ok((table, crate::types::parse_bytes(key)?))
}

fn db_get(c: &Ctx, p: &Params) -> R {
    let (table, key) = parse_db_get_key(p.str(0)?)?;
    match c.be.chain.db_get(table, &key)? {
        Some(b) => Ok(hex(&b)),
        None => Err(RpcError::server("not found")),
    }
}

fn chaindb_property(c: &Ctx, p: &Params) -> R {
    let _ = p.opt(0);
    Ok(Value::String(c.be.chain.chaindb_property(
        p.opt(0).and_then(Value::as_str).unwrap_or(""),
    )?))
}

/// `debug_codeByHash(codeHash, block?)` (reth `debug_codeByHash`): bytecode from the
/// content-addressed code store, so code shared by many contracts is read once and no address is
/// resolved. `block` (default `latest`) must still have its state retained, else the usual
/// missing-history error. The empty-code hash gives `0x`; an unknown hash `null`; stored bytes
/// that do not hash to the key are refused as corrupt rather than served.
fn code_by_hash(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    let (_, at) = crate::eth::state_block(c, p, 1)?;
    // the state of `block` must still be readable, not only its header
    c.be.state.query(at, |_| ())?;
    if h == keccak256([]) {
        return Ok(hex(&[]));
    }
    match c.be.state.code(h) {
        None => Ok(Value::Null),
        Some(b) if keccak256(&b) != h => Err(RpcError::server(format!(
            "code store entry {h:#x} is corrupt: its bytes hash to {:#x}",
            keccak256(&b)
        ))),
        Some(b) => Ok(hex(&b)),
    }
}

/// geth `DebugAPI.GetRawReceipts`: `Receipt.MarshalBinary` of each receipt of the block, `null`
/// for an unknown block, `[]` when the block has no stored receipts (geth `GetReceipts` gives nil).
/// geth `DebugAPI.Preimage`: the stored preimage of a keccak hash, or "unknown preimage".
/// Bytes that do not hash to the key are refused as corrupt rather than served.
fn preimage(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    match c.be.state.preimage(h) {
        None => Err(RpcError::server("unknown preimage")),
        Some(b) if keccak256(&b) != h => Err(RpcError::server(format!(
            "preimage store entry {h:#x} is corrupt: its bytes hash to {:#x}",
            keccak256(&b)
        ))),
        Some(b) => Ok(hex(&b)),
    }
}

fn raw_receipts(c: &Ctx, p: &Params) -> R {
    let Some(b) = block_of(c, p.block_ref(0)?)? else {
        return Ok(Value::Null);
    };
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let raw = c.be.chain.receipts(b.hash).unwrap_or_else(Vec::new);
    Ok(Value::Array(raw.iter().map(|r| hex(r)).collect()))
}

/// `debug_getRawBlockAccessList` (execution-apis `debug/getters.yaml`): the RLP of the
/// EIP-7928 list of the block, `0xc0` for a block without state accesses. An unknown block and a
/// block before Amsterdam are `-32001 Resource not found`; a block whose body or parent state
/// is pruned is `4444 Pruned history unavailable`. The list is recomputed and checked against
/// the header commitment, as `eth_getRawBlockAccessList` does.
fn raw_block_access_list(c: &Ctx, p: &Params) -> R {
    let not_found = || RpcError::new(-32001, "Resource not found");
    let pruned = || RpcError::new(4444, "Pruned history unavailable");
    let h = match header_of(c, p.block_ref(0)?) {
        Ok(Some(h)) => h,
        Ok(None) => return Err(not_found()),
        Err(e) if e.code == 4444 => return Err(pruned()),
        Err(e) => return Err(e),
    };
    if !c.be.chain.spec().is_amsterdam_at(h.number, h.timestamp) {
        return Err(not_found());
    }
    for (class, n) in [
        (Class::Body, h.number),
        (Class::State, h.number.saturating_sub(1)),
    ] {
        match c.be.chain.history(class, n) {
            Ok(()) => {}
            Err(xone_sync::bootstrap::retention::Missing::UnsupportedHistory { .. }) => {
                return Err(pruned());
            }
            Err(e) => return Err(e.into()),
        }
    }
    match c.be.state.raw_block_access_list(h.hash(), c.cancel)? {
        Some(raw) => Ok(hex(&raw)),
        None => Err(not_found()),
    }
}

/// `debug_getRawTransactions` (reth `debug_getRawTransactions`): every transaction
/// of the block as the body stores it (legacy RLP or type byte plus payload), in block order,
/// hex-encoded. `null` for an unknown block; `[]` for a known empty block. The bytes are not
/// decoded or re-encoded.
fn raw_txs(c: &Ctx, p: &Params) -> R {
    Ok(block_of(c, p.block_ref(0)?)?.map_or(Value::Null, |b| {
        Value::Array(b.txs.iter().map(|t| hex(t)).collect())
    }))
}

/// geth `DebugAPI.GetRawTransaction`: the canonical transaction, else the pooled one, as
/// `MarshalBinary` bytes; `"0x"` when neither holds it (geth returns nil `hexutil.Bytes`).
fn raw_tx(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    if let Some((bh, i)) = c.be.chain.tx_location(h) {
        let tx =
            c.be.chain
                .block(bh)
                .and_then(|b| usize::try_from(i).ok().and_then(|i| b.txs.get(i).cloned()));
        if let Some(t) = tx {
            return Ok(hex(&t));
        }
    }
    let (pending, queued) = c.be.pool.content();
    let pooled = pending
        .values()
        .chain(queued.values())
        .flatten()
        .find(|raw| keccak256(raw) == h);
    Ok(hex(pooled.map_or(&[][..], |t| &t[..])))
}

/// Page cap for debug state inspection (geth accountRange default / max).
const STATE_PAGE: usize = 256;

/// geth `DebugAPI.AccountRange`: accounts after `block`, in hashed-key order, starting at `start`.
fn account_range(c: &Ctx, p: &Params) -> R {
    let block = hash_of(c, p.block_ref(0)?)?;
    let start = start_key(p, 1)?;
    let max = page_size(p, 2)?;
    let no_code = p.bool_or(3, false)?;
    let no_storage = p.bool_or(4, false)?;
    let incompletes = p.bool_or(5, false)?;
    let page = c.be.chain.account_page(
        block,
        start,
        max,
        no_code,
        no_storage,
        incompletes,
        c.cancel,
    )?;
    Ok(account_page_json(&page, no_code, no_storage))
}

/// geth `DebugAPI.DumpBlock`: the same page as `accountRange` from the zero key, with code and storage.
fn dump_block(c: &Ctx, p: &Params) -> R {
    let block = hash_of(c, p.block_ref(0)?)?;
    let page =
        c.be.chain
            .account_page(block, B256::ZERO, STATE_PAGE, false, false, true, c.cancel)?;
    Ok(account_page_json(&page, false, false))
}

/// Upper bound on `debug_printBlock` text. Enough for a header and a long hash list;
/// raw transaction payloads are never included.
const PRINT_BLOCK_MAX: usize = 256 * 1024;

/// Human-readable block text. Reuses the typed block fetch; lists transaction hashes,
/// not payloads or secrets.
fn print_block(c: &Ctx, p: &Params) -> R {
    let Some(b) = block_of(c, p.block_ref(0)?)? else {
        return Err(RpcError::server("block not found"));
    };
    let text = format_block(&b);
    if text.len() > PRINT_BLOCK_MAX {
        let mut cut = text[..PRINT_BLOCK_MAX].to_string();
        cut.push_str(
            "
... truncated",
        );
        return Ok(Value::String(cut));
    }
    Ok(Value::String(text))
}

fn format_block(b: &crate::api::BlockView) -> String {
    let h = &b.header;
    let mut s = String::new();
    let line = |s: &mut String, k: &str, v: &str| {
        s.push_str(k);
        s.push_str(": ");
        s.push_str(v);
        s.push('\n');
    };
    line(&mut s, "number", &format!("{}", h.number));
    line(&mut s, "hash", &format!("{:#x}", b.hash));
    line(&mut s, "parentHash", &format!("{:#x}", h.parent_hash));
    line(
        &mut s,
        "nonce",
        &format!("0x{}", alloy_primitives::hex::encode(h.nonce.0.as_slice())),
    );
    line(&mut s, "mixHash", &format!("{:#x}", h.mix_digest));
    line(&mut s, "sha3Uncles", &format!("{:#x}", h.uncle_hash));
    line(&mut s, "stateRoot", &format!("{:#x}", h.state_root));
    line(&mut s, "miner", &format!("{:#x}", h.coinbase));
    line(&mut s, "difficulty", &format!("{:#x}", h.difficulty));
    line(
        &mut s,
        "extraData",
        &format!("0x{}", alloy_primitives::hex::encode(&h.extra_data)),
    );
    line(&mut s, "gasLimit", &h.gas_limit.to_string());
    line(&mut s, "gasUsed", &h.gas_used.to_string());
    line(&mut s, "timestamp", &h.timestamp.to_string());
    line(&mut s, "transactionsRoot", &format!("{:#x}", h.tx_root));
    line(&mut s, "receiptsRoot", &format!("{:#x}", h.receipt_root));
    line(
        &mut s,
        "validators",
        &format!("0x{}", alloy_primitives::hex::encode(&h.validators)),
    );
    line(
        &mut s,
        "validator",
        &format!("0x{}", alloy_primitives::hex::encode(&h.validator)),
    );
    line(
        &mut s,
        "penalties",
        &format!("0x{}", alloy_primitives::hex::encode(&h.penalties)),
    );
    if let Some(v) = h.base_fee {
        line(&mut s, "baseFeePerGas", &format!("{v:#x}"));
    }
    if let Some(v) = h.slot_number {
        line(&mut s, "slotNumber", &v.to_string());
    }
    line(&mut s, "size", &b.raw.len().to_string());
    line(&mut s, "transactions", &b.txs.len().to_string());
    for raw in &b.txs {
        // hashes only: never the raw payload
        line(&mut s, "  tx", &format!("{:#x}", keccak256(raw)));
        if s.len() > PRINT_BLOCK_MAX {
            break;
        }
    }
    line(&mut s, "uncles", &b.uncles.len().to_string());
    s
}

/// geth `DebugAPI.StorageRangeAt`. This slice reads post-block state (the `txIndex` is accepted
/// and ignored until mid-block replay lands).
///
/// Account after transaction `txIndex` of `block`. Inclusive, 0-based.
fn account_at(c: &Ctx, p: &Params) -> R {
    let block = hash_of(c, p.block_ref(0)?)?;
    let tx_index = u64_arg(p, 1)?;
    let address = p.address(2)?;
    match c.be.state.account_after_tx(block, tx_index, address)? {
        None => Ok(Value::Null),
        Some((acc, code)) => {
            let mut o = Map::new();
            o.insert("address".into(), addr(address));
            o.insert("balance".into(), wide_q(&acc.balance));
            o.insert("nonce".into(), json!(acc.nonce));
            o.insert("codeHash".into(), h256(acc.code_hash));
            o.insert("root".into(), h256(acc.storage_root));
            if let Some(code) = code {
                o.insert("code".into(), hex(&code));
            }
            Ok(Value::Object(o))
        }
    }
}

fn storage_range_at(c: &Ctx, p: &Params) -> R {
    let block = hash_of(c, p.block_ref(0)?)?;
    let tx_index = u64_arg(p, 1)?;
    let address = p.address(2)?;
    let start = start_key(p, 3)?;
    let max = page_size(p, 4)?;
    let page =
        c.be.chain
            .storage_page(block, tx_index, address, start, max, c.cancel)?;
    let mut storage = Map::new();
    for (hs, key, v) in &page.storage {
        let mut e = Map::new();
        if let Some(k) = key {
            e.insert("key".into(), h256(*k));
        }
        e.insert("value".into(), h256(B256::from(v.to_be_bytes())));
        if let Value::String(s) = h256(*hs) {
            storage.insert(s, Value::Object(e));
        }
    }
    Ok(json!({
        "storage": storage,
        "nextKey": page.next.map(h256),
    }))
}

fn modified_by_number(c: &Ctx, p: &Params) -> R {
    let from = p.number_or_latest(0)?;
    let to = match p.opt(1) {
        None => from,
        Some(_) => p.number_or_latest(1)?,
    };
    reject_wide_modified_accounts(c, from, to)?;
    let addrs = c.be.chain.modified_accounts(from, to, c.cancel)?;
    Ok(Value::Array(addrs.into_iter().map(addr).collect()))
}

fn modified_by_hash(c: &Ctx, p: &Params) -> R {
    let start = p.hash(0)?;
    let end = match p.opt(1) {
        None => start,
        Some(_) => p.hash(1)?,
    };
    let from_h =
        c.be.chain
            .header(start)
            .ok_or_else(|| RpcError::server("unknown start block hash"))?;
    let to_h =
        c.be.chain
            .header(end)
            .ok_or_else(|| RpcError::server("unknown end block hash"))?;
    reject_wide_modified_accounts(c, from_h.number, to_h.number)?;
    let addrs =
        c.be.chain
            .modified_accounts(from_h.number, to_h.number, c.cancel)?;
    Ok(Value::Array(addrs.into_iter().map(addr).collect()))
}

/// Same `--rpc.rangelimit` cap as `eth_getLogs`: the span `to - from` may equal the limit;
/// `0` is no limit.
fn reject_wide_modified_accounts(c: &Ctx, from: u64, to: u64) -> Result<(), RpcError> {
    if c.limits.logs_blocks != 0 && to.saturating_sub(from) > c.limits.logs_blocks {
        return Err(range_limit(c.limits.logs_blocks));
    }
    Ok(())
}

fn hash_of(c: &Ctx, r: BlockRef) -> Result<B256, RpcError> {
    let Some(h) = header_of(c, r)? else {
        return Err(RpcError::server("unknown block"));
    };
    Ok(h.hash())
}

fn page_size(p: &Params, i: usize) -> Result<usize, RpcError> {
    let n = match p.opt(i) {
        None => STATE_PAGE,
        Some(Value::Number(n)) => {
            let n = n
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("invalid page size"))?;
            usize::try_from(n).unwrap_or(STATE_PAGE)
        }
        Some(Value::String(s)) => usize::try_from(parse_quantity(s)?).unwrap_or(STATE_PAGE),
        Some(_) => return Err(RpcError::invalid_params("invalid page size")),
    };
    Ok(if n == 0 {
        STATE_PAGE
    } else {
        n.min(STATE_PAGE)
    })
}

fn start_key(p: &Params, i: usize) -> Result<B256, RpcError> {
    match p.opt(i) {
        None => Ok(B256::ZERO),
        Some(Value::String(s)) => {
            let h = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .ok_or_else(|| RpcError::invalid_params("hex string without 0x prefix"))?;
            if h.is_empty() {
                return Ok(B256::ZERO);
            }
            if !h.len().is_multiple_of(2) || h.len() > 64 {
                return Err(RpcError::invalid_params(
                    "invalid argument: hex string has wrong length for a start key",
                ));
            }
            let raw = alloy_primitives::hex::decode(h)
                .map_err(|_| RpcError::invalid_params("invalid hex string"))?;
            let mut buf = [0u8; 32];
            buf[..raw.len()].copy_from_slice(&raw);
            Ok(B256::from(buf))
        }
        Some(_) => Err(RpcError::invalid_params("invalid start key")),
    }
}

fn u64_arg(p: &Params, i: usize) -> Result<u64, RpcError> {
    match p.opt(i) {
        None => Err(RpcError::invalid_params(format!(
            "missing value for required argument {i}"
        ))),
        Some(Value::Number(n)) => n.as_u64().ok_or_else(|| {
            RpcError::invalid_params(format!("invalid argument {i}: expected quantity"))
        }),
        Some(Value::String(s)) => parse_quantity(s),
        Some(_) => Err(RpcError::invalid_params(format!(
            "invalid argument {i}: expected quantity"
        ))),
    }
}

fn account_page_json(page: &crate::api::AccountPage, no_code: bool, no_storage: bool) -> Value {
    let mut accounts = Map::new();
    for a in &page.accounts {
        let mut o = Map::new();
        o.insert("balance".into(), wide_q(&a.account.balance));
        o.insert("nonce".into(), Value::from(a.account.nonce));
        o.insert("root".into(), h256(a.account.storage_root));
        o.insert("codeHash".into(), h256(a.account.code_hash));
        if let Some(ad) = a.address {
            o.insert("address".into(), addr(ad));
        } else {
            o.insert("key".into(), h256(a.hashed));
        }
        if !no_code {
            if let Some(code) = &a.code {
                o.insert("code".into(), hex(code));
            }
        }
        if !no_storage && !a.storage.is_empty() {
            let mut st = Map::new();
            for (hs, key, v) in &a.storage {
                let k = key.map(h256).unwrap_or_else(|| h256(*hs));
                if let (Value::String(hk), kv, vv) = (h256(*hs), k, qu(*v)) {
                    let _ = kv;
                    st.insert(hk, vv);
                }
            }
            o.insert("storage".into(), Value::Object(st));
        }
        let key = match a.address {
            Some(ad) => match addr(ad) {
                Value::String(s) => s,
                _ => format!("{:#x}", a.hashed),
            },
            None => match h256(a.hashed) {
                Value::String(s) => s,
                _ => format!("{:#x}", a.hashed),
            },
        };
        accounts.insert(key, Value::Object(o));
    }
    let mut out = Map::new();
    out.insert("root".into(), h256(page.root));
    out.insert("accounts".into(), Value::Object(accounts));
    if let Some(n) = page.next {
        out.insert("next".into(), h256(n));
    }
    Value::Object(out)
}

/// A `tracer` choice. The native ones run in the executor; `noopTracer` and `4byteTracer` are
/// derived from a `callTracer` run (their geth hooks see the same `OnEnter` frames), and
/// `muxTracer` runs each of its tracers and keys the results by name (geth `native/mux.go`).
#[derive(Debug, Clone, PartialEq)]
enum Choice {
    Native(Tracer),
    Noop,
    FourByte,
    /// geth `flatCallTracer`: the Parity flat list of a `callTracer` run.
    Flat {
        convert_parity_errors: bool,
        include_precompiles: bool,
    },
    Mux(Vec<(String, Choice)>),
    /// Geth-compatible JS tracer, only when the `js-tracer` feature is on.
    #[cfg(feature = "js-tracer")]
    Js {
        source: String,
        config: Option<String>,
        timeout: Duration,
        budget: u64,
    },
}

fn reexec(p: &Params, i: usize) -> Result<u64, RpcError> {
    let cfg = match p.opt(i) {
        None | Some(Value::Null) => None,
        Some(Value::Object(o)) => Some(o),
        Some(_) => return Err(RpcError::invalid_params("trace config must be an object")),
    };
    crate::reexec::from_config(cfg)
}

fn tracer(p: &Params, i: usize) -> Result<Choice, RpcError> {
    // geth decodes the config with `json.Unmarshal`: `null` is "not set", a wrong type is an error.
    let cfg = match p.opt(i) {
        None | Some(Value::Null) => None,
        Some(Value::Object(o)) => Some(o),
        Some(_) => return Err(RpcError::invalid_params("trace config must be an object")),
    };
    let name = match cfg.and_then(|o| o.get("tracer")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(RpcError::invalid_params("tracer must be a string")),
    };
    let Some(name) = name else {
        return struct_logger(cfg);
    };
    choice(name, cfg.and_then(|o| o.get("tracerConfig")), cfg)
}

/// geth `logger.Config`, embedded in `TraceConfig`: the default tracer when `tracer` is not set.
fn struct_logger(cfg: Option<&Map<String, Value>>) -> Result<Choice, RpcError> {
    let flag = |k: &str| match cfg.and_then(|o| o.get(k)) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::invalid_params(format!(
            "json: cannot unmarshal non-bool into Go struct field TraceConfig.{k} of type bool"
        ))),
    };
    let limit = match cfg.and_then(|o| o.get("limit")) {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| {
                RpcError::invalid_params(
                    "json: cannot unmarshal into Go struct field TraceConfig.limit of type int",
                )
            })?,
    };
    Ok(Choice::Native(Tracer::Struct {
        enable_memory: flag("enableMemory")?,
        disable_stack: flag("disableStack")?,
        disable_storage: flag("disableStorage")?,
        enable_return_data: flag("enableReturnData")?,
        limit,
    }))
}

/// geth `erc7562TracerConfig`: `ignoredOpcodes` is a list of hex quantities (`hexutil.Uint64`),
/// absent for the default list; `stackTopItemsSize` is read and unused (geth reads one item).
fn erc7562_config(
    tc: Option<&Map<String, Value>>,
    with_log: bool,
) -> Result<xone_executor::erc7562::Erc7562Config, RpcError> {
    let bad = |k: &str| RpcError::invalid_params(format!("tracerConfig.{k} is invalid"));
    if let Some(v) = tc.and_then(|o| o.get("stackTopItemsSize")) {
        if !(v.is_null() || v.is_i64() || v.is_u64()) {
            return Err(bad("stackTopItemsSize"));
        }
    }
    let ignored = match tc.and_then(|o| o.get("ignoredOpcodes")) {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|v| {
                    v.as_str()
                        .and_then(|s| s.strip_prefix("0x"))
                        .and_then(|s| u64::from_str_radix(s, 16).ok())
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| bad("ignoredOpcodes"))
                })
                .collect::<Result<Vec<u8>, _>>()?,
        ),
        Some(_) => return Err(bad("ignoredOpcodes")),
    };
    Ok(xone_executor::erc7562::Erc7562Config::with_ignored(
        with_log,
        ignored.as_deref(),
    ))
}

fn choice(
    name: &str,
    tc: Option<&Value>,
    trace_cfg: Option<&Map<String, Value>>,
) -> Result<Choice, RpcError> {
    let tc = match tc {
        None | Some(Value::Null) => None,
        Some(Value::Object(o)) => Some(o),
        Some(_) => return Err(RpcError::invalid_params("tracerConfig must be an object")),
    };
    let flag = |k: &str| match tc.and_then(|o| o.get(k)) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::invalid_params(format!(
            "tracerConfig.{k} must be a boolean"
        ))),
    };
    match name {
        "callTracer" => Ok(Choice::Native(Tracer::Call {
            only_top_call: flag("onlyTopCall")?,
            with_log: flag("withLog")?,
        })),
        "prestateTracer" => Ok(Choice::Native(Tracer::Prestate(
            xone_executor::trace::PrestateConfig {
                diff_mode: flag("diffMode")?,
                disable_code: flag("disableCode")?,
                disable_storage: flag("disableStorage")?,
                include_empty: flag("includeEmpty")?,
            },
        ))),
        "opcodeSummaryTracer" => Ok(Choice::Native(Tracer::Opcodes)),
        "consoleTracer" => Ok(Choice::Native(Tracer::Console)),
        "keccak256PreimageTracer" => Ok(Choice::Native(Tracer::Keccak)),
        "erc7562Tracer" => {
            erc7562_config(tc, flag("withLog")?).map(|c| Choice::Native(Tracer::Erc7562(c)))
        }
        "noopTracer" => Ok(Choice::Noop),
        "4byteTracer" => Ok(Choice::FourByte),
        "flatCallTracer" => Ok(Choice::Flat {
            convert_parity_errors: flag("convertParityErrors")?,
            include_precompiles: flag("includePrecompiles")?,
        }),
        "muxTracer" => {
            let subs = tc
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| Ok((k.clone(), choice(k, Some(v), None)?)))
                        .collect::<Result<Vec<_>, RpcError>>()
                })
                .transpose()?
                .unwrap_or_else(Vec::new);
            Ok(Choice::Mux(subs))
        }
        // Unknown names: with `js-tracer`, a bundled JS tracer or a JS object is accepted.
        other => {
            #[cfg(feature = "js-tracer")]
            {
                if crate::js_tracer::is_js_tracer(other) {
                    let source = crate::js_tracer::bundled(other).unwrap_or(other).to_owned();
                    let config = tc.map(|o| Value::Object(o.clone()).to_string());
                    return Ok(Choice::Js {
                        source,
                        config,
                        timeout: trace_timeout(trace_cfg),
                        budget: trace_budget(trace_cfg),
                    });
                }
            }
            let _ = trace_cfg;
            Err(RpcError::server(format!("tracer not found: {other}")))
        }
    }
}

/// Hard cap on `stepBudget`. The default when the field is omitted is the same value.
#[cfg(feature = "js-tracer")]
const MAX_JS_STEP_BUDGET: u64 = 10_000_000;

/// Cap a JS tracer's wall-clock timeout at the C3 class deadline.
#[cfg(feature = "js-tracer")]
fn cap_timeout(timeout: Duration, class_deadline: Duration) -> Duration {
    timeout.min(class_deadline)
}

#[cfg(feature = "js-tracer")]
fn cap_js_timeout(c: &Ctx, timeout: Duration) -> Duration {
    cap_timeout(timeout, c.limits.deadline[Cost::C3.index()])
}

/// Cap a JS tracer's opcode-step budget at the server maximum.
#[cfg(feature = "js-tracer")]
fn cap_js_budget(budget: u64) -> u64 {
    budget.min(MAX_JS_STEP_BUDGET)
}

#[cfg(feature = "js-tracer")]
fn trace_timeout(cfg: Option<&Map<String, Value>>) -> Duration {
    match cfg.and_then(|o| o.get("timeout")) {
        Some(Value::String(s)) => parse_go_duration(s).unwrap_or(Duration::from_secs(5)),
        Some(Value::Number(n)) => Duration::from_secs(n.as_u64().unwrap_or(5)),
        _ => Duration::from_secs(5),
    }
}

#[cfg(feature = "js-tracer")]
fn trace_budget(cfg: Option<&Map<String, Value>>) -> u64 {
    cap_js_budget(
        cfg.and_then(|o| o.get("stepBudget"))
            .and_then(Value::as_u64)
            .unwrap_or(MAX_JS_STEP_BUDGET),
    )
}

#[cfg(feature = "js-tracer")]
fn parse_go_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if let Some(n) = s.strip_suffix("ms") {
        return n.parse().ok().map(Duration::from_millis);
    }
    if let Some(n) = s.strip_suffix('s') {
        return n.parse().ok().map(Duration::from_secs);
    }
    if let Some(n) = s.strip_suffix('m') {
        return n
            .parse()
            .ok()
            .map(|m: u64| Duration::from_secs(m.saturating_mul(60)));
    }
    if let Some(n) = s.strip_suffix('h') {
        return n
            .parse()
            .ok()
            .map(|h: u64| Duration::from_secs(h.saturating_mul(3600)));
    }
    s.parse().ok().map(Duration::from_secs)
}

/// geth `fourByteTracer.OnEnter`: count `selector-(len(input)-4)` for each CALL, CALLCODE,
/// DELEGATECALL and STATICCALL frame (the top call included) with at least 4 bytes of input,
/// skipping calls to the `ActivePrecompiles` set of the block.
fn four_byte(f: &CallFrame, precompiles: &BTreeSet<Address>, ids: &mut BTreeMap<String, u64>) {
    let is_call = matches!(
        f.kind.as_str(),
        "CALL" | "CALLCODE" | "DELEGATECALL" | "STATICCALL"
    );
    let to_precompile = f.to.is_some_and(|t| precompiles.contains(&t));
    if let (true, false, Some(sel)) = (is_call, to_precompile, f.input.get(..4)) {
        let size = f.input.len().saturating_sub(4);
        let key = format!("0x{}-{size}", alloy_primitives::hex::encode(sel));
        *ids.entry(key).or_insert(0) += 1;
    }
    for c in &f.calls {
        four_byte(c, precompiles, ids);
    }
}

/// geth `vm.ActivePrecompiles` at `number` (the access-list set, without the XDCx ones).
pub(crate) fn active_precompiles(c: &Ctx, number: u64) -> Result<BTreeSet<Address>, RpcError> {
    let spec = c.be.chain.spec();
    let rules = xone_evm::spec::rules(spec, number)
        .map_err(|e| RpcError::server(format!("fork rules: {e}")))?;
    Ok(xone_evm::precompiles::row(spec, &rules, number).warm())
}

/// Runs `t` on transaction `index` (or every transaction) of `block`; one result per transaction.
fn run(
    c: &Ctx,
    block: B256,
    number: u64,
    index: Option<usize>,
    t: &Choice,
    reexec: u64,
) -> Result<Vec<Value>, RpcError> {
    let mut out = Vec::new();
    run_each(c, block, number, index, t, reexec, &mut |v| {
        out.push(v);
        Ok(())
    })?;
    Ok(out)
}

fn run_each(
    c: &Ctx,
    block: B256,
    number: u64,
    index: Option<usize>,
    t: &Choice,
    reexec: u64,
    emit: &mut dyn FnMut(Value) -> Result<(), RpcError>,
) -> Result<(), RpcError> {
    let txs =
        c.be.chain
            .block(block)
            .ok_or_else(|| RpcError::server("block not found"))?
            .txs;
    let first = index.unwrap_or(0);
    // geth `tracers.Context` of each transaction
    let at = |k: usize| Where {
        block_hash: Some(block),
        block_number: number,
        tx_hash: txs.get(first + k).map(keccak256),
        tx_index: u64::try_from(first + k).unwrap_or(u64::MAX),
    };
    let src: &Source<'_> = &|n, sink| {
        c.be.state
            .trace_each_reexec(block, index, n, reexec, c.cancel, sink)
    };
    #[cfg(feature = "js-tracer")]
    {
        let js = js_run(c, number, move |hook, budget, deadline| {
            c.be.state
                .trace_live(block, index, hook, budget, deadline, reexec, c.cancel)
        });
        return run_with_each(c, number, t, src, &at, emit, Some(&js));
    }
    #[cfg(not(feature = "js-tracer"))]
    run_with_each(c, number, t, src, &at, emit)
}

#[cfg(feature = "js-tracer")]
fn run_js_call(c: &Ctx, block: B256, number: u64, req: &CallRequest, t: &Choice) -> R {
    let Choice::Js {
        source,
        config,
        timeout,
        budget,
    } = t
    else {
        return Err(RpcError::internal("not a JS tracer"));
    };
    let pre = active_precompiles(c, number)?;
    let timeout = cap_js_timeout(c, *timeout);
    let budget = cap_js_budget(*budget);
    let deadline = Some(Instant::now() + timeout);
    crate::js_tracer::with_request_cancel(c.cancel, || {
        let js = crate::js_tracer::JsTracer::new(
            source,
            config.as_deref(),
            pre,
            crate::js_tracer::JsLimits::new(budget, deadline),
        )
        .map_err(RpcError::server)?;
        let hook = std::rc::Rc::new(std::cell::RefCell::new(js));
        let out =
            c.be.state
                .trace_call_live(block, req, hook, budget, deadline, c.cancel)?;
        Ok(out.result)
    })
}

/// The traces of `t` from `src`, which runs one native tracer on the transactions in question
/// and hands each result to a sink.
type Source<'a> =
    dyn Fn(&Tracer, &mut dyn FnMut(TraceOut) -> Result<(), RpcError>) -> Result<(), RpcError> + 'a;

#[cfg(feature = "js-tracer")]
type JsRun<'a> = dyn Fn(&str, Option<&str>, Duration, u64) -> Result<Vec<Value>, RpcError> + 'a;

/// Build a JS tracer and run `exec` (canonical, raw, or sequence) to collect per-tx results.
#[cfg(feature = "js-tracer")]
fn js_run<'a, F>(
    c: &'a Ctx,
    number: u64,
    exec: F,
) -> impl Fn(&str, Option<&str>, Duration, u64) -> Result<Vec<Value>, RpcError> + 'a
where
    F: Fn(
            std::rc::Rc<std::cell::RefCell<crate::js_tracer::JsTracer>>,
            u64,
            Option<Instant>,
        ) -> Result<Vec<xone_executor::live::LiveTxOutcome>, RpcError>
        + 'a,
{
    move |source, config, timeout, budget| {
        let pre = active_precompiles(c, number)?;
        let timeout = cap_js_timeout(c, timeout);
        let budget = cap_js_budget(budget);
        let deadline = Some(Instant::now() + timeout);
        crate::js_tracer::with_request_cancel(c.cancel, || {
            let js = crate::js_tracer::JsTracer::new(
                source,
                config,
                pre,
                crate::js_tracer::JsLimits::new(budget, deadline),
            )
            .map_err(RpcError::server)?;
            let hook = std::rc::Rc::new(std::cell::RefCell::new(js));
            let outs = exec(hook, budget, deadline)?;
            Ok(outs.into_iter().map(|o| o.result).collect())
        })
    }
}

fn run_with(
    c: &Ctx,
    number: u64,
    t: &Choice,
    src: &Source<'_>,
    at: &dyn Fn(usize) -> Where,
    #[cfg(feature = "js-tracer")] js: Option<&JsRun<'_>>,
) -> Result<Vec<Value>, RpcError> {
    let mut out = Vec::new();
    run_with_each(
        c,
        number,
        t,
        src,
        at,
        &mut |v| {
            out.push(v);
            Ok(())
        },
        #[cfg(feature = "js-tracer")]
        js,
    )?;
    Ok(out)
}

fn run_with_each(
    c: &Ctx,
    number: u64,
    t: &Choice,
    src: &Source<'_>,
    at: &dyn Fn(usize) -> Where,
    emit: &mut dyn FnMut(Value) -> Result<(), RpcError>,
    #[cfg(feature = "js-tracer")] js: Option<&JsRun<'_>>,
) -> Result<(), RpcError> {
    let call_frames = |only_top_call, sink: &mut dyn FnMut(TraceOut) -> Result<(), RpcError>| {
        src(
            &Tracer::Call {
                only_top_call,
                with_log: false,
            },
            sink,
        )
    };
    match t {
        Choice::Native(n) => src(n, &mut |o| emit(trace_json_limited(&o, limit_of(n)))),
        Choice::Noop => call_frames(true, &mut |_| emit(Value::Object(Map::new()))),
        Choice::FourByte => {
            let pre = active_precompiles(c, number)?;
            call_frames(false, &mut |o| {
                let mut ids = BTreeMap::new();
                if let TraceOut::Call(f) = &o {
                    four_byte(f, &pre, &mut ids);
                }
                emit(Value::Object(
                    ids.into_iter().map(|(k, n)| (k, json!(n))).collect(),
                ))
            })
        }
        Choice::Flat {
            convert_parity_errors,
            include_precompiles,
        } => {
            let pre = active_precompiles(c, number)?;
            let mut k = 0usize;
            call_frames(false, &mut |o| {
                let v = match &o {
                    TraceOut::Call(f) => Value::Array(flat(
                        f,
                        (!include_precompiles).then_some(&pre),
                        *convert_parity_errors,
                        &at(k),
                    )),
                    _ => return Err(RpcError::internal("a call trace was expected")),
                };
                k += 1;
                emit(v)
            })
        }
        Choice::Mux(subs) => {
            // Mux still re-runs each sub-tracer; results are joined per transaction after all
            // subs finish, then emitted one object at a time.
            let mut per_tx: Vec<Map<String, Value>> = Vec::new();
            for (name, sub) in subs {
                let out = run_with(
                    c,
                    number,
                    sub,
                    src,
                    at,
                    #[cfg(feature = "js-tracer")]
                    js,
                )?;
                if per_tx.len() < out.len() {
                    per_tx.resize_with(out.len(), Map::new);
                }
                for (m, v) in per_tx.iter_mut().zip(out) {
                    m.insert(name.clone(), v);
                }
            }
            if subs.is_empty() {
                // geth runs no hooks and returns `{}` for each transaction.
                return call_frames(true, &mut |_| emit(Value::Object(Map::new())));
            }
            for m in per_tx {
                emit(Value::Object(m))?;
            }
            Ok(())
        }
        #[cfg(feature = "js-tracer")]
        Choice::Js {
            source,
            config,
            timeout,
            budget,
        } => {
            let Some(js) = js else {
                return Err(RpcError::invalid_params(
                    "JavaScript tracers are not supported on this trace path",
                ));
            };
            for v in js(source, config.as_deref(), *timeout, *budget)? {
                emit(v)?;
            }
            Ok(())
        }
    }
}

/// geth `TraceCall` (`eth/tracers/api.go`): the call of argument 0 on the state after block
/// argument 1, with the block as context, traced by the tracer of argument 2; `stateOverrides`
/// and `blockOverrides` of the trace config apply to the call only.
fn trace_call(c: &Ctx, p: &Params) -> R {
    let mut req = crate::call_args::parse(
        p.obj(0)?,
        c.limits.call_gas_cap,
        c.be.chain.spec().chain_id,
        c.be.chain.spec().ethereum_rules,
    )?;
    let (number, h) = crate::eth::state_block(c, p, 1)?;
    let cfg = p.opt(2).and_then(Value::as_object);
    req.overrides.accounts = crate::overrides::state(
        cfg.and_then(|o| o.get("stateOverrides")),
        2,
        c.be.chain.spec().ethereum_rules,
    )?;
    req.overrides.block = crate::overrides::block(cfg.and_then(|o| o.get("blockOverrides")), 2)?;
    let t = tracer(p, 2)?;
    call_choice(c, h, number, &req, &t)
}

/// Sequential calls and signed transactions on a throw-away overlay.
/// Each item is `{ "call": { ... } }`, a bare call object, or `{ "tx": "0x..." }`.
/// The canonical chain is not written.
fn trace_sequence(c: &Ctx, p: &Params) -> R {
    let items = parse_seq_items(
        c,
        p.opt(0)
            .ok_or_else(|| RpcError::invalid_params("missing sequence"))?,
    )?;
    let (number, h) = crate::eth::state_block(c, p, 1)?;
    let t = tracer(p, 2)?;
    seq_response(c, seq_run(c, number, h, &items, &t)?)
}

/// Write each sequence result into a size-checked buffer, as [`trace_block`] does.
fn seq_response(c: &Ctx, items: Vec<Value>) -> R {
    let mut buf = vec![b'['];
    let mut first = true;
    for v in items {
        if !first {
            buf.push(b',');
        }
        first = false;
        serde_json::to_writer(&mut buf, &v).map_err(|e| RpcError::internal(e.to_string()))?;
        if buf.len() > c.limits.response_bytes {
            return Err(RpcError::new(-32003, "response too large"));
        }
    }
    buf.push(b']');
    c.set_raw_result(buf);
    Ok(Value::Array(Vec::new()))
}

/// One tracer over the whole sequence, one result per item. `muxTracer` re-runs the sequence
/// on a fresh overlay for each sub-tracer and keys the results by name per item, as
/// `debug_traceCall` and `debug_traceTransaction` do.
fn seq_run(
    c: &Ctx,
    number: u64,
    h: B256,
    items: &[xone_executor::simulate::SeqItem],
    t: &Choice,
) -> Result<Vec<Value>, RpcError> {
    let run = |tr: &Tracer, sink: &mut dyn FnMut(TraceOut) -> bool| {
        c.be.state
            .trace_sequence(h, items.to_vec(), tr, c.cancel, sink)
    };
    let live = |hook, budget, deadline, sink: &mut dyn FnMut(_) -> bool| {
        c.be.state
            .trace_sequence_live(h, items.to_vec(), hook, budget, deadline, c.cancel, sink)
    };
    seq_run_by(c, number, &live, &run, t, &Cell::new(0))
}

/// The same run with live step hooks (a JavaScript tracer): each item's outcome goes to the sink
/// as it is produced, and `false` from the sink stops the run.
type LiveRun<'a> = dyn Fn(
        std::rc::Rc<std::cell::RefCell<dyn xone_executor::live::LiveHooks>>,
        u64,
        Option<std::time::Instant>,
        &mut dyn FnMut(xone_executor::live::LiveTxOutcome) -> bool,
    ) -> Result<(), RpcError>
    + 'a;

/// A native-tracer run of the items: each trace goes to the sink as it is produced.
type SeqRun<'a> = dyn Fn(&Tracer, &mut dyn FnMut(TraceOut) -> bool) -> Result<(), RpcError> + 'a;

/// Keeps `v` while the encoded size of every result kept so far (`used`, shared by the sub-runs
/// of a `muxTracer`) fits `response_bytes`; once it does not, the run is stopped.
fn keep_within(c: &Ctx, used: &Cell<usize>, arr: &mut Vec<Value>, v: Value) -> bool {
    let n = serde_json::to_vec(&v).map_or(usize::MAX, |b| b.len().saturating_add(1));
    used.set(used.get().saturating_add(n));
    if used.get() > c.limits.response_bytes {
        return false;
    }
    arr.push(v);
    true
}

fn within_budget(c: &Ctx, used: &Cell<usize>, arr: Vec<Value>) -> Result<Vec<Value>, RpcError> {
    if used.get() > c.limits.response_bytes {
        return Err(RpcError::new(-32003, "response too large"));
    }
    Ok(arr)
}

/// The traces of a run, one per item. `run` traces every item with one native tracer; `live`
/// runs it with a JavaScript tracer's hooks. Each result is encoded into the `used` byte budget
/// as it arrives, so a sequence over `response_bytes` is refused without holding every trace.
fn seq_run_by(
    c: &Ctx,
    number: u64,
    live: &LiveRun<'_>,
    run: &SeqRun<'_>,
    t: &Choice,
    used: &Cell<usize>,
) -> Result<Vec<Value>, RpcError> {
    #[cfg(feature = "js-tracer")]
    if let Choice::Js {
        source,
        config,
        timeout,
        budget,
    } = t
    {
        let pre = active_precompiles(c, number)?;
        let timeout = cap_js_timeout(c, *timeout);
        let budget = cap_js_budget(*budget);
        let deadline = Some(Instant::now() + timeout);
        return crate::js_tracer::with_request_cancel(c.cancel, || {
            let js = crate::js_tracer::JsTracer::new(
                source,
                config.as_deref(),
                pre,
                crate::js_tracer::JsLimits::new(budget, deadline),
            )
            .map_err(RpcError::server)?;
            let hook = std::rc::Rc::new(std::cell::RefCell::new(js));
            let mut arr = Vec::new();
            live(hook, budget, deadline, &mut |o| {
                keep_within(c, used, &mut arr, o.result)
            })?;
            within_budget(c, used, arr)
        });
    }
    let tracer = match t {
        Choice::Native(n) => n.clone(),
        Choice::Noop | Choice::FourByte => Tracer::Call {
            only_top_call: matches!(t, Choice::Noop),
            with_log: false,
        },
        Choice::Flat { .. } => Tracer::Call {
            only_top_call: false,
            with_log: false,
        },
        Choice::Mux(subs) => {
            if subs.is_empty() {
                // geth runs no hooks and returns `{}` per item; the noop run keeps item errors.
                return seq_run_by(c, number, live, run, &Choice::Noop, used);
            }
            let mut per_item: Vec<Map<String, Value>> = Vec::new();
            for (name, sub) in subs {
                let out = seq_run_by(c, number, live, run, sub, used)?;
                if per_item.len() < out.len() {
                    per_item.resize_with(out.len(), Map::new);
                }
                for (m, v) in per_item.iter_mut().zip(out) {
                    m.insert(name.clone(), v);
                }
            }
            return Ok(per_item.into_iter().map(Value::Object).collect());
        }
        #[cfg(feature = "js-tracer")]
        Choice::Js { .. } => unreachable!("handled above"),
    };
    let _ = (number, live);
    let mut arr = Vec::new();
    run(&tracer, &mut |o| {
        let v = match t {
            Choice::Native(n) => trace_json_limited(&o, limit_of(n)),
            Choice::Noop => Value::Object(Map::new()),
            Choice::FourByte => {
                let mut ids = BTreeMap::new();
                if let TraceOut::Call(f) = &o {
                    let pre = BTreeSet::new();
                    four_byte(f, &pre, &mut ids);
                }
                Value::Object(ids.into_iter().map(|(k, n)| (k, json!(n))).collect())
            }
            Choice::Flat { .. } => trace_json_limited(&o, usize::MAX),
            Choice::Mux(_) => unreachable!("handled above"),
            #[cfg(feature = "js-tracer")]
            Choice::Js { .. } => unreachable!("handled above"),
        };
        keep_within(c, used, &mut arr, v)
    })?;
    within_budget(c, used, arr)
}

fn parse_seq_items(c: &Ctx, v: &Value) -> Result<Vec<xone_executor::simulate::SeqItem>, RpcError> {
    let arr = v
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("expected an array of calls or signed txs"))?;
    // Checked before any item is parsed or executed; 0 is no limit.
    let max_items = c.limits.trace_items;
    if max_items != 0 && arr.len() > max_items {
        return Err(RpcError::invalid_params(format!(
            "too many items: {} > {max_items}",
            arr.len()
        )));
    }
    let mut items = Vec::with_capacity(arr.len());
    for (i, el) in arr.iter().enumerate() {
        let obj = el
            .as_object()
            .ok_or_else(|| RpcError::invalid_params(format!("item {i}: expected object")))?;
        if let Some(tx) = obj
            .get("tx")
            .or_else(|| obj.get("raw"))
            .or_else(|| obj.get("signed"))
        {
            let s = tx
                .as_str()
                .ok_or_else(|| RpcError::invalid_params(format!("item {i}: tx must be hex")))?;
            let raw = alloy_primitives::hex::decode(s.trim_start_matches("0x"))
                .map_err(|e| RpcError::invalid_params(format!("item {i}: {e}")))?;
            items.push(xone_executor::simulate::SeqItem::RawTx(raw.into()));
        } else {
            let call = obj.get("call").unwrap_or(el);
            let map = call.as_object().ok_or_else(|| {
                RpcError::invalid_params(format!("item {i}: call must be an object"))
            })?;
            let req = crate::call_args::parse(
                map,
                c.limits.call_gas_cap,
                c.be.chain.spec().chain_id,
                c.be.chain.spec().ethereum_rules,
            )?;
            items.push(xone_executor::simulate::SeqItem::Call(Box::new(
                crate::exec::call_msg(&req),
            )));
        }
    }
    Ok(items)
}

/// [`run`] for one call.
fn call_choice(c: &Ctx, block: B256, number: u64, req: &CallRequest, t: &Choice) -> R {
    #[cfg(feature = "js-tracer")]
    if let Choice::Js { .. } = t {
        return run_js_call(c, block, number, req, t);
    }
    let frames = |only_top_call| {
        c.be.state.trace_call(
            block,
            req,
            &Tracer::Call {
                only_top_call,
                with_log: false,
            },
            c.cancel,
        )
    };
    match t {
        Choice::Native(n) => Ok(trace_json_limited(
            &c.be.state.trace_call(block, req, n, c.cancel)?,
            limit_of(n),
        )),
        Choice::Noop => frames(true).map(|_| Value::Object(Map::new())),
        Choice::FourByte => {
            let pre = active_precompiles(c, number)?;
            let mut ids = BTreeMap::new();
            if let TraceOut::Call(f) = frames(false)? {
                four_byte(&f, &pre, &mut ids);
            }
            Ok(Value::Object(
                ids.into_iter().map(|(k, n)| (k, json!(n))).collect(),
            ))
        }
        Choice::Flat {
            convert_parity_errors,
            include_precompiles,
        } => {
            let pre = active_precompiles(c, number)?;
            let TraceOut::Call(f) = frames(false)? else {
                return Err(RpcError::internal("a call trace was expected"));
            };
            // geth `TraceCall` has no transaction context
            Ok(Value::Array(flat(
                &f,
                (!include_precompiles).then_some(&pre),
                *convert_parity_errors,
                &Where::default(),
            )))
        }
        Choice::Mux(subs) => {
            let mut m = Map::new();
            for (name, sub) in subs {
                m.insert(name.clone(), call_choice(c, block, number, req, sub)?);
            }
            Ok(Value::Object(m))
        }
        #[cfg(feature = "js-tracer")]
        Choice::Js { .. } => unreachable!("handled above"),
    }
}

pub(crate) fn trace_tx(c: &Ctx, p: &Params) -> R {
    let t = tracer(p, 1)?;
    let h = p.hash(0)?;
    let Some((bh, i)) = c.be.chain.tx_location(h) else {
        return Err(RpcError::server("transaction not found"));
    };
    let b =
        c.be.chain
            .block(bh)
            .ok_or_else(|| RpcError::server("block not found"))?;
    // parent state may be reconstructed from a retained ancestor (`reexec`).
    let mut out = run(
        c,
        bh,
        b.header.number,
        Some(usize::try_from(i).unwrap_or(usize::MAX)),
        &t,
        reexec(p, 1)?,
    )?;
    out.pop()
        .ok_or_else(|| RpcError::server("transaction not found"))
}

/// geth `TraceBlock` (`eth/tracers/api.go`): the block of RLP argument 0, which need not be in
/// the chain, re-executed on the state of its parent and traced per transaction.
pub(crate) fn trace_block_raw(c: &Ctx, p: &Params) -> R {
    let s = p.str(0)?;
    let raw = s
        .strip_prefix("0x")
        .and_then(|h| alloy_primitives::hex::decode(h).ok())
        .ok_or_else(|| RpcError::invalid_params("invalid argument 0: invalid hex string"))?;
    let t = tracer(p, 1)?;
    let (number, hashes) = c.be.state.decode_block(&raw)?;
    // ponytail: the raw block is not in the chain and its hash is not known here, so a flat trace
    // of it has `blockHash: null` where geth gives the block's hash.
    let at = |k: usize| Where {
        block_number: number,
        tx_hash: hashes.get(k).copied(),
        tx_index: u64::try_from(k).unwrap_or(u64::MAX),
        ..Where::default()
    };
    let mut buf = vec![b'['];
    let mut first = true;
    let mut i = 0usize;
    let src: &Source<'_> = &|n, sink| c.be.state.trace_raw_each(&raw, n, c.cancel, sink);
    #[cfg(feature = "js-tracer")]
    let js = js_run(c, number, |hook, budget, deadline| {
        c.be.state
            .trace_raw_live(&raw, hook, budget, deadline, c.cancel)
    });
    run_with_each(
        c,
        number,
        &t,
        src,
        &at,
        &mut |o| {
            if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            let Some(h) = hashes.get(i).copied() else {
                return Err(RpcError::internal("trace without transaction hash"));
            };
            i += 1;
            if !first {
                buf.push(b',');
            }
            first = false;
            serde_json::to_writer(&mut buf, &json!({"txHash": h256(h), "result": o}))
                .map_err(|e| RpcError::internal(e.to_string()))?;
            if buf.len() > c.limits.response_bytes {
                return Err(RpcError::new(-32003, "response too large"));
            }
            Ok(())
        },
        #[cfg(feature = "js-tracer")]
        Some(&js),
    )?;
    buf.push(b']');
    c.set_raw_result(buf);
    Ok(Value::Array(Vec::new()))
}

fn trace_block(c: &Ctx, p: &Params, r: BlockRef) -> R {
    let t = tracer(p, 1)?;
    let Some(b) = block_of(c, r)? else {
        return Err(RpcError::server("block not found"));
    };
    let mut buf = vec![b'['];
    let mut first = true;
    let mut i = 0usize;
    run_each(
        c,
        b.hash,
        b.header.number,
        None,
        &t,
        reexec(p, 1)?,
        &mut |o| {
            if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            let Some(raw) = b.txs.get(i) else {
                return Err(RpcError::internal("trace without transaction"));
            };
            i += 1;
            if !first {
                buf.push(b',');
            }
            first = false;
            serde_json::to_writer(
                &mut buf,
                &json!({"txHash": h256(keccak256(raw)), "result": o}),
            )
            .map_err(|e| RpcError::internal(e.to_string()))?;
            if buf.len() > c.limits.response_bytes {
                return Err(RpcError::new(-32003, "response too large"));
            }
            Ok(())
        },
    )?;
    buf.push(b']');
    c.set_raw_result(buf);
    Ok(Value::Array(Vec::new()))
}

/// geth `callFrame` marshaling: `type`, `from`, `gas`, `gasUsed`, `to`, `input`, `output`, `error`,
/// `revertReason`, `calls`, `logs`, `value`; the optional ones are omitted when empty. The
/// backend fills `logs` only under `withLog`, so an empty list (no logs, or `withLog=false`) is
/// omitted exactly like geth's `logs,omitempty`.
fn frame(f: &CallFrame) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!(f.kind));
    m.insert("from".into(), addr(f.from));
    m.insert("gas".into(), q(f.gas));
    m.insert("gasUsed".into(), q(f.gas_used));
    if let Some(t) = f.to {
        m.insert("to".into(), addr(t));
    }
    m.insert("input".into(), hex(&f.input));
    if let Some(o) = f.output.as_ref().filter(|o| !o.is_empty()) {
        m.insert("output".into(), hex(o));
    }
    if let Some(e) = &f.error {
        m.insert("error".into(), json!(e));
    }
    if let Some(e) = &f.revert_reason {
        m.insert("revertReason".into(), json!(e));
    }
    if !f.calls.is_empty() {
        m.insert(
            "calls".into(),
            Value::Array(f.calls.iter().map(frame).collect()),
        );
    }
    if !f.logs.is_empty() {
        m.insert(
            "logs".into(),
            Value::Array(f.logs.iter().map(log).collect()),
        );
    }
    if let Some(v) = f.value {
        m.insert("value".into(), qu(v));
    }
    Value::Object(m)
}

/// geth `callLog` marshaling: `address`, `topics`, `data`, `position` (`hexutil.Uint`).
fn log(l: &CallLog) -> Value {
    json!({
        "address": addr(l.address),
        "topics": l.topics.iter().map(|t| h256(*t)).collect::<Vec<_>>(),
        "data": hex(&l.data),
        "position": q(l.position),
    })
}

fn accounts(m: &BTreeMap<Address, PreAccount>) -> Value {
    Value::Object(
        m.iter()
            .map(|(a, x)| {
                let mut o = Map::new();
                if let Some(b) = x.balance {
                    o.insert("balance".into(), qu(b));
                }
                if let Some(n) = x.nonce.filter(|n| *n != 0) {
                    o.insert("nonce".into(), json!(n));
                }
                if let Some(c) = x.code.as_ref().filter(|c| !c.is_empty()) {
                    o.insert("code".into(), hex(c));
                }
                if let Some(h) = x.code_hash {
                    o.insert("codeHash".into(), h256(h));
                }
                if !x.storage.is_empty() {
                    o.insert(
                        "storage".into(),
                        Value::Object(
                            x.storage
                                .iter()
                                .map(|(k, v)| (format!("{k:#x}"), h256(*v)))
                                .collect(),
                        ),
                    );
                }
                (format!("{a:#x}"), Value::Object(o))
            })
            .collect(),
    )
}

fn limit_of(t: &Tracer) -> usize {
    match t {
        Tracer::Struct { limit, .. } => *limit,
        _ => 0,
    }
}

/// geth `formatMemoryWord`: each 32-byte word of memory, the last one zero-padded.
fn memory_words(m: &[u8]) -> Vec<Value> {
    m.chunks(32)
        .map(|w| {
            let mut word = [0u8; 32];
            if let Some(dst) = word.get_mut(..w.len()) {
                dst.copy_from_slice(w);
            }
            hex(&word)
        })
        .collect()
}

/// geth `StructLog.toLegacyJSON`.
fn struct_log(l: &xone_executor::trace::StructLog) -> Value {
    let mut m = Map::new();
    m.insert("pc".into(), json!(l.pc));
    m.insert("op".into(), json!(xone_executor::trace::op_name(l.op)));
    m.insert("gas".into(), json!(l.gas));
    m.insert("gasCost".into(), json!(l.gas_cost));
    m.insert("depth".into(), json!(l.depth));
    if let Some(st) = &l.stack {
        m.insert(
            "stack".into(),
            Value::Array(st.iter().map(|v| json!(format!("{v:#x}"))).collect()),
        );
    }
    if let Some(r) = l.return_data.as_ref().filter(|r| !r.is_empty()) {
        m.insert("returnData".into(), hex(r));
    }
    if let Some(mem) = l.memory.as_ref().filter(|m| !m.is_empty()) {
        m.insert("memory".into(), Value::Array(memory_words(mem)));
    }
    if let Some(s) = l.storage.as_ref().filter(|s| !s.is_empty()) {
        m.insert(
            "storage".into(),
            Value::Object(
                s.iter()
                    .map(|(k, v)| (format!("{k:#x}"), h256(*v)))
                    .collect(),
            ),
        );
    }
    if l.refund != 0 {
        m.insert("refund".into(), json!(l.refund));
    }
    if let Some(e) = &l.error {
        m.insert("error".into(), json!(e));
    }
    Value::Object(m)
}

/// geth `logger.ExecutionResult`; the steps stop once their encoded size passes `limit` (geth
/// `StructLogger.OnOpcode`: a step is kept while the size so far is within the limit).
fn struct_json(r: &xone_executor::trace::StructResult, limit: usize) -> Value {
    let mut size = 0usize;
    let mut logs = Vec::with_capacity(r.logs.len());
    for l in &r.logs {
        if limit != 0 && size > limit {
            break;
        }
        let v = struct_log(l);
        size = size.saturating_add(v.to_string().len());
        logs.push(v);
    }
    json!({
        "gas": r.gas,
        "failed": r.failed,
        "returnValue": hex(&r.return_value),
        "structLogs": logs,
    })
}

/// Reth `trace_transactionOpcodeGas`/`trace_blockOpcodeGas`: the `opcodeSummaryTracer`
/// run of the block's transactions (all, or the one at `index`) as
/// `[{transactionHash, opcodeGas: [{opcode, count, gasUsed}]}]`, opcodes by name.
pub(crate) fn opcode_gas(
    c: &Ctx,
    b: &crate::api::BlockView,
    index: Option<usize>,
) -> Result<Vec<Value>, RpcError> {
    let t = Choice::Native(Tracer::Opcodes);
    let mut out = Vec::new();
    let mut i = index.unwrap_or(0);
    let reexec = crate::reexec::from_config(None)?;
    run_each(c, b.hash, b.header.number, index, &t, reexec, &mut |o| {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let raw = b
            .txs
            .get(i)
            .ok_or_else(|| RpcError::internal("trace without transaction"))?;
        i += 1;
        let mut ops: Vec<Value> = o["opcodes"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, v)| json!({"opcode": name, "count": v["count"], "gasUsed": v["gasCost"]}))
            .collect();
        ops.sort_by(|a, b| a["opcode"].as_str().cmp(&b["opcode"].as_str()));
        out.push(json!({"transactionHash": h256(keccak256(raw)), "opcodeGas": ops}));
        Ok(())
    })?;
    Ok(out)
}

/// `opcodeSummaryTracer`: `{gas, failed, steps, opcodes: {NAME: {count, gasCost}}}`.
fn opcodes_json(r: &xone_executor::trace::OpcodeSummary) -> Value {
    let ops: Map<String, Value> = r
        .ops
        .iter()
        .map(|o| {
            (
                xone_executor::trace::op_name(o.op),
                json!({"count": o.count, "gasCost": o.gas}),
            )
        })
        .collect();
    json!({"gas": r.gas, "failed": r.failed, "steps": r.steps, "opcodes": ops})
}

/// geth `callFrameWithOpcodes` marshaling: the `callTracer` frame plus `accessedSlots`,
/// `extCodeAccessInfo`, `usedOpcodes` (opcode as a hex quantity), `contractSize` (the opcode as a
/// number), `outOfGas` and, on the root, the sorted `keccak` preimages.
fn erc7562_json(f: &xone_executor::erc7562::Erc7562Frame) -> Value {
    let mut call = f.call.clone();
    call.calls.clear();
    let Value::Object(mut m) = frame(&crate::exec::frame(call)) else {
        return Value::Null;
    };
    let x = &f.extra;
    let counts = |c: &BTreeMap<B256, u64>| {
        Value::Object(
            c.iter()
                .map(|(k, n)| (format!("{k:#x}"), json!(n)))
                .collect(),
        )
    };
    m.insert(
        "accessedSlots".into(),
        json!({
            "reads": x.reads.iter().map(|(k, v)| (format!("{k:#x}"), json!([h256(*v)]))).collect::<Map<_, _>>(),
            "writes": counts(&x.writes),
            "transientReads": counts(&x.transient_reads),
            "transientWrites": counts(&x.transient_writes),
        }),
    );
    m.insert(
        "extCodeAccessInfo".into(),
        Value::Array(x.ext_code.iter().map(|a| addr(*a)).collect()),
    );
    m.insert(
        "usedOpcodes".into(),
        Value::Object(
            x.used
                .iter()
                .map(|(o, n)| (format!("{o:#x}"), json!(n)))
                .collect(),
        ),
    );
    m.insert(
        "contractSize".into(),
        Value::Object(
            x.sizes
                .iter()
                .map(|(a, (n, o))| (format!("{a:#x}"), json!({"contractSize": n, "opcode": o})))
                .collect(),
        ),
    );
    m.insert("outOfGas".into(), json!(x.out_of_gas));
    if !f.keccak.is_empty() {
        m.insert(
            "keccak".into(),
            Value::Array(f.keccak.iter().map(|b| hex(b)).collect()),
        );
    }
    if !f.calls.is_empty() {
        m.insert(
            "calls".into(),
            Value::Array(f.calls.iter().map(erc7562_json).collect()),
        );
    }
    Value::Object(m)
}

/// `consoleTracer`: `{messages: [{depth, signature, args, text} | {depth, signature,
/// raw}], dropped}`; `text` joins the arguments with spaces, as the Hardhat console prints them.
fn console_json(r: &xone_executor::console::ConsoleTrace) -> Value {
    let msgs: Vec<Value> = r
        .messages
        .iter()
        .map(|m| match &m.args {
            Some(a) => json!({"depth": m.depth, "signature": m.signature, "args": a, "text": a.join(" ")}),
            None => json!({"depth": m.depth, "signature": m.signature, "raw": m.raw.as_ref().map(|b| hex(b))}),
        })
        .collect();
    json!({"messages": msgs, "dropped": r.dropped})
}

/// [`trace_json`] with the struct logger's `limit`.
pub fn trace_json_limited(o: &TraceOut, limit: usize) -> Value {
    match o {
        TraceOut::Struct(r) => struct_json(r, limit),
        other => trace_json(other),
    }
}

/// The result of one tracer, as geth returns it for `traceTransaction`.
pub fn trace_json(o: &TraceOut) -> Value {
    match o {
        TraceOut::Call(f) => frame(f),
        TraceOut::Struct(r) => struct_json(r, 0),
        TraceOut::Opcodes(r) => opcodes_json(r),
        TraceOut::Console(r) => console_json(r),
        TraceOut::Keccak(r) => Value::Object(
            r.iter()
                .map(|(h, p)| {
                    (
                        format!("{h:#x}"),
                        Value::String(alloy_primitives::hex::encode_prefixed(p)),
                    )
                })
                .collect(),
        ),
        TraceOut::Erc7562(r) => erc7562_json(r),
        TraceOut::Prestate { pre, post: None } => accounts(pre),
        TraceOut::Prestate {
            pre,
            post: Some(post),
        } => json!({"post": accounts(post), "pre": accounts(pre)}),
    }
}

/// Most blocks `debug_traceChain` will walk in one request.
const MAX_TRACE_CHAIN: u64 = 32;

/// geth `TraceBadBlock`: re-trace a block previously rejected and dumped by hash.
fn trace_bad_block(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    let raw =
        c.be.state
            .bad_block_rlp(h)?
            .ok_or_else(|| RpcError::server("block not found"))?;
    let t = tracer(p, 1)?;
    let (number, hashes) = c.be.state.decode_block(&raw)?;
    let at = |k: usize| Where {
        block_number: number,
        tx_hash: hashes.get(k).copied(),
        tx_index: u64::try_from(k).unwrap_or(u64::MAX),
        ..Where::default()
    };
    let mut buf = vec![b'['];
    let mut first = true;
    let mut i = 0usize;
    let src: &Source<'_> = &|n, sink| c.be.state.trace_raw_each(&raw, n, c.cancel, sink);
    #[cfg(feature = "js-tracer")]
    let js = js_run(c, number, |hook, budget, deadline| {
        c.be.state
            .trace_raw_live(&raw, hook, budget, deadline, c.cancel)
    });
    run_with_each(
        c,
        number,
        &t,
        src,
        &at,
        &mut |o| {
            if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            let Some(hx) = hashes.get(i).copied() else {
                return Err(RpcError::internal("trace without transaction hash"));
            };
            i += 1;
            if !first {
                buf.push(b',');
            }
            first = false;
            serde_json::to_writer(&mut buf, &json!({"txHash": h256(hx), "result": o}))
                .map_err(|e| RpcError::internal(e.to_string()))?;
            if buf.len() > c.limits.response_bytes {
                return Err(RpcError::new(-32003, "response too large"));
            }
            Ok(())
        },
        #[cfg(feature = "js-tracer")]
        Some(&js),
    )?;
    buf.push(b']');
    c.set_raw_result(buf);
    Ok(Value::Array(Vec::new()))
}

/// geth `TraceChain`: traces every canonical block in `[start, end]` (inclusive), at most
/// [`MAX_TRACE_CHAIN`] blocks. The raw RLP path is not used; the chain must hold the blocks.
fn trace_chain(c: &Ctx, p: &Params) -> R {
    let start = p.number_or_latest(0)?;
    let end = p.number_or_latest(1)?;
    if end < start {
        return Err(RpcError::invalid_params("end block before start block"));
    }
    if end.saturating_sub(start) >= MAX_TRACE_CHAIN {
        return Err(RpcError::invalid_params(format!(
            "traceChain range is at most {MAX_TRACE_CHAIN} blocks"
        )));
    }
    let t = tracer(p, 2)?;
    let mut buf = vec![b'['];
    let mut first_block = true;
    for n in start..=end {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let Some(b) = block_of(c, BlockRef::Number(n))? else {
            return Err(RpcError::server(format!("block {n} not found")));
        };
        if !first_block {
            buf.push(b',');
        }
        first_block = false;
        buf.extend_from_slice(br#"{"block":"#);
        serde_json::to_writer(&mut buf, &q(n)).map_err(|e| RpcError::internal(e.to_string()))?;
        buf.extend_from_slice(br#","traces":["#);
        let mut first = true;
        let mut i = 0usize;
        run_each(
            c,
            b.hash,
            b.header.number,
            None,
            &t,
            reexec(p, 2)?,
            &mut |o| {
                let Some(raw) = b.txs.get(i) else {
                    return Err(RpcError::internal("trace without transaction"));
                };
                i += 1;
                if !first {
                    buf.push(b',');
                }
                first = false;
                serde_json::to_writer(
                    &mut buf,
                    &json!({"txHash": h256(keccak256(raw)), "result": o}),
                )
                .map_err(|e| RpcError::internal(e.to_string()))?;
                if buf.len() > c.limits.response_bytes {
                    return Err(RpcError::new(-32003, "response too large"));
                }
                Ok(())
            },
        )?;
        buf.extend_from_slice(b"]}");
    }
    buf.push(b']');
    c.set_raw_result(buf);
    Ok(Value::Array(Vec::new()))
}

/// Stream each transaction's trace into a capped file (16 × `limits.response_bytes`).
/// When the backend exposes a traces directory the file is written as values arrive;
/// otherwise the same cap is applied in memory and the body finishes through
/// `write_trace_file`.
type TraceEmit<'a> =
    dyn FnMut(&mut dyn FnMut(&Value) -> Result<(), RpcError>) -> Result<(), RpcError> + 'a;

fn write_standard_trace(c: &Ctx, stem: &str, emit: &mut TraceEmit<'_>) -> R {
    let cap = crate::trace_file::file_cap(c.limits.response_bytes);
    let cancelled = || {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            Err(RpcError::server("request cancelled"))
        } else {
            Ok(())
        }
    };
    if let Some(dir) = c.be.state.traces_directory() {
        let mut w = crate::trace_file::TraceFileWriter::create(&dir, stem, cap)?;
        match emit(&mut |v| {
            cancelled()?;
            w.append(v)
        }) {
            Ok(()) => w.finish().map(|path| json!([path])),
            Err(e) => Err(e),
        }
    } else {
        let mut mem = crate::trace_file::TraceJsonArray::new(Vec::new(), cap)?;
        emit(&mut |v| {
            cancelled()?;
            mem.append(v)
        })?;
        let body = mem.finish()?;
        let body = String::from_utf8(body).map_err(|e| RpcError::server(e.to_string()))?;
        let path = c.be.state.write_trace_file(stem, &body)?;
        Ok(json!([path]))
    }
}

/// geth `StandardTraceBadBlockToFile`: the default struct logger of a previously rejected
/// block, written under the datadir's `traces` directory. Returns the file path. The stem is
/// derived from the hash; path separators are refused by the writer.
fn standard_trace_bad_block_to_file(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    let raw =
        c.be.state
            .bad_block_rlp(h)?
            .ok_or_else(|| RpcError::server("block not found"))?;
    if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    let t = tracer(p, 1)?;
    let (number, hashes) = c.be.state.decode_block(&raw)?;
    let at = |k: usize| Where {
        block_number: number,
        tx_hash: hashes.get(k).copied(),
        tx_index: u64::try_from(k).unwrap_or(u64::MAX),
        ..Where::default()
    };
    #[cfg(feature = "js-tracer")]
    let js = js_run(c, number, |hook, budget, deadline| {
        c.be.state
            .trace_raw_live(&raw, hook, budget, deadline, c.cancel)
    });
    let stem = format!("{h:#x}-{number}-bad");
    write_standard_trace(c, &stem, &mut |sink| {
        run_with_each(
            c,
            number,
            &t,
            &|n, s| c.be.state.trace_raw_each(&raw, n, c.cancel, s),
            &at,
            &mut |v| sink(&v),
            #[cfg(feature = "js-tracer")]
            Some(&js),
        )
    })
}

/// geth `StandardTraceBlockToFile`: the default struct logger of one block, written under the
/// datadir. Returns the file path.
fn standard_trace_to_file(c: &Ctx, p: &Params) -> R {
    let r = p.block_ref(0)?;
    let Some(b) = block_of(c, r)? else {
        return Err(RpcError::server("block not found"));
    };
    if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    let t = tracer(p, 1)?;
    let stem = format!("{:#x}-{}", b.hash, b.header.number);
    write_standard_trace(c, &stem, &mut |sink| {
        run_each(
            c,
            b.hash,
            b.header.number,
            None,
            &t,
            reexec(p, 1)?,
            &mut |v| sink(&v),
        )
    })
}

/// geth `IntermediateRoots`: the state root after each transaction of the block.
fn intermediate_roots(c: &Ctx, p: &Params) -> R {
    let r = p.block_ref(0)?;
    let Some(b) = block_of(c, r)? else {
        return Err(RpcError::server("block not found"));
    };
    let roots = c.be.state.intermediate_roots(b.hash, c.cancel)?;
    Ok(Value::Array(roots.into_iter().map(h256).collect()))
}

/// `debug_stateRootWithUpdates(delta, block?)`: the post-state root and hashed trie
/// updates of `delta` on the state of `block` (default `latest`), without committing them.
/// A historical view that cannot compute a root is refused with a clear error.
fn state_root_with_updates(c: &Ctx, p: &Params) -> R {
    let delta = p
        .opt(0)
        .ok_or_else(|| RpcError::invalid_params("missing value for required argument 0"))?;
    let (_, at) = crate::eth::state_block(c, p, 1)?;
    let proposal = c.be.state.query(at, |view| {
        let diff = parse_state_diff(view, delta)?;
        propose(view, &diff).map_err(|m| match m {
            xone_state::Missing::NoRoot => RpcError::server(
                "this state cannot compute a state root (historical views may not serve debug_stateRootWithUpdates)",
            ),
            other => RpcError::server(other.to_string()),
        })
    })?;
    Ok(proposal_json(&proposal?))
}

fn parse_state_diff(view: &dyn StateRead, v: &Value) -> Result<StateDiff, RpcError> {
    let obj = v
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("expected a state delta object"))?;
    let mut diff = StateDiff::default();
    if let Some(accounts) = obj.get("accounts") {
        let map = accounts
            .as_object()
            .ok_or_else(|| RpcError::invalid_params("accounts must be an object"))?;
        for (k, val) in map {
            let addr = parse_addr(k)?;
            if val.is_null() {
                diff.accounts.insert(addr, None);
                continue;
            }
            let a = val.as_object().ok_or_else(|| {
                RpcError::invalid_params("account update must be an object or null")
            })?;
            let mut acc = view.account(addr).unwrap_or(xone_state::Account::default());
            if let Some(n) = a.get("nonce") {
                acc.nonce = parse_u64(n)?;
            }
            if let Some(b) = a.get("balance") {
                acc.balance = parse_balance(b)?;
            }
            if let Some(c) = a.get("code") {
                let bytes = parse_bytes(c)?;
                acc.code_hash = keccak256(&bytes);
            }
            if let Some(c) = a.get("codeHash").or_else(|| a.get("code_hash")) {
                acc.code_hash = parse_hash_value(c)?;
            }
            if let Some(st) = a.get("storage") {
                let sm = st
                    .as_object()
                    .ok_or_else(|| RpcError::invalid_params("storage must be an object"))?;
                for (slot, value) in sm {
                    diff.storage
                        .insert((addr, parse_hash(slot)?), parse_u256(value)?);
                }
            }
            diff.accounts.insert(addr, Some(acc));
        }
    }
    if let Some(storage) = obj.get("storage") {
        let map = storage
            .as_object()
            .ok_or_else(|| RpcError::invalid_params("storage must be an object"))?;
        for (ak, slots) in map {
            let addr = parse_addr(ak)?;
            let sm = slots
                .as_object()
                .ok_or_else(|| RpcError::invalid_params("storage slots must be an object"))?;
            for (slot, value) in sm {
                diff.storage
                    .insert((addr, parse_hash(slot)?), parse_u256(value)?);
            }
        }
    }
    Ok(diff)
}

fn proposal_json(p: &Proposal) -> Value {
    let accounts: Map<String, Value> = p
        .updates
        .accounts
        .iter()
        .map(|(h, a)| {
            let v = match a {
                None => Value::Null,
                Some(acc) => json!({
                    "nonce": crate::json::q(acc.nonce),
                    "balance": format!("0x{}", alloy_primitives::hex::encode(acc.balance.to_be_bytes())),
                    "storageRoot": format!("{:#x}", acc.storage_root),
                    "codeHash": format!("{:#x}", acc.code_hash),
                }),
            };
            (format!("{h:#x}"), v)
        })
        .collect();
    let storage: Vec<Value> = p
        .updates
        .storage
        .iter()
        .map(|((a, s), v)| {
            json!({
                "account": format!("{a:#x}"),
                "slot": format!("{s:#x}"),
                "value": crate::json::qu(*v),
            })
        })
        .collect();
    json!({
        "root": format!("{:#x}", p.root),
        "updates": { "accounts": accounts, "storage": storage }
    })
}

fn parse_addr(s: &str) -> Result<Address, RpcError> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes = alloy_primitives::hex::decode(h)
        .map_err(|_| RpcError::invalid_params(format!("invalid address {s}")))?;
    Address::try_from(bytes.as_slice())
        .map_err(|_| RpcError::invalid_params(format!("invalid address {s}")))
}

fn parse_hash(s: &str) -> Result<B256, RpcError> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes = alloy_primitives::hex::decode(h)
        .map_err(|_| RpcError::invalid_params(format!("invalid hash {s}")))?;
    B256::try_from(bytes.as_slice())
        .map_err(|_| RpcError::invalid_params(format!("invalid hash {s}")))
}

fn parse_hash_value(v: &Value) -> Result<B256, RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("expected a 0x hash"))?;
    parse_hash(s)
}

fn parse_u64(v: &Value) -> Result<u64, RpcError> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("expected a nonce")),
        Value::String(s) => {
            let h = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .unwrap_or(s);
            u64::from_str_radix(h, 16).map_err(|_| RpcError::invalid_params("expected a nonce"))
        }
        _ => Err(RpcError::invalid_params("expected a nonce")),
    }
}

fn parse_u256(v: &Value) -> Result<U256, RpcError> {
    let s = match v {
        Value::String(s) => s.as_str(),
        Value::Number(n) => {
            return n
                .as_u64()
                .map(U256::from)
                .ok_or_else(|| RpcError::invalid_params("expected a quantity"));
        }
        _ => return Err(RpcError::invalid_params("expected a quantity")),
    };
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if h.is_empty() {
        return Ok(U256::ZERO);
    }
    U256::from_str_radix(h, 16).map_err(|_| RpcError::invalid_params("expected a quantity"))
}

fn parse_bytes(v: &Value) -> Result<Bytes, RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("expected hex bytes"))?;
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let b = alloy_primitives::hex::decode(h)
        .map_err(|_| RpcError::invalid_params("expected hex bytes"))?;
    Ok(Bytes::from(b))
}

fn parse_balance(v: &Value) -> Result<xone_primitives::WideBalance, RpcError> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n
            .as_u64()
            .map(|n| format!("{n:#x}"))
            .ok_or_else(|| RpcError::invalid_params("expected a balance"))?,
        _ => return Err(RpcError::invalid_params("expected a balance")),
    };
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s.as_str());
    if h.is_empty() {
        return Ok(xone_primitives::WideBalance::default());
    }
    if !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RpcError::invalid_params("expected a hex balance"));
    }
    let h = if h.len() % 2 == 1 {
        format!("0{h}")
    } else {
        h.to_owned()
    };
    let bytes = alloy_primitives::hex::decode(&h)
        .map_err(|_| RpcError::invalid_params("expected a hex balance"))?;
    let b = xone_primitives::WideBalance::from_be_bytes(&bytes);
    b.check_legal()
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, B256};

    fn call(kind: &str, to: u64, input: &[u8], calls: Vec<CallFrame>) -> CallFrame {
        CallFrame {
            kind: kind.into(),
            to: Some(Address::with_last_byte(u8::try_from(to).unwrap_or(0xff))),
            input: Bytes::copy_from_slice(input),
            calls,
            ..CallFrame::default()
        }
    }

    #[test]
    fn struct_log_carries_its_error_and_the_limit_stops_the_steps() {
        use xone_executor::trace::{StructLog, StructResult};
        let step = |pc, error: Option<&str>| StructLog {
            pc,
            error: error.map(str::to_owned),
            ..StructLog::default()
        };
        let r = StructResult {
            failed: true,
            logs: vec![step(0, None), step(1, Some("out of gas")), step(2, None)],
            ..StructResult::default()
        };
        let v = struct_json(&r, 0);
        assert_eq!(v["structLogs"][1]["error"], "out of gas");
        assert!(v["structLogs"][0].get("error").is_none());
        assert_eq!(v["structLogs"].as_array().map(Vec::len), Some(3));
        // a step is kept while the size so far is within the limit
        let v = struct_json(&r, 1);
        assert_eq!(v["structLogs"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn four_byte_counts_calls_and_skips_creates_precompiles_and_short_input() {
        let sel = [0xa9, 0x05, 0x9c, 0xbb];
        let mut long = sel.to_vec();
        long.extend([0u8; 64]);
        let top = call(
            "CALL",
            0x50,
            &long,
            vec![
                call("STATICCALL", 0x51, &sel, vec![]),
                call("DELEGATECALL", 0x52, &long, vec![]),
                // a precompile, a create and short input are not counted
                call("STATICCALL", 0x02, &long, vec![]),
                call("CREATE", 0x53, &long, vec![]),
                call("CALL", 0x54, &[1, 2, 3], vec![]),
                call("CALLCODE", 0x55, &sel, vec![]),
            ],
        );
        let pre: BTreeSet<Address> = [Address::with_last_byte(2)].into();
        let mut ids = BTreeMap::new();
        four_byte(&top, &pre, &mut ids);
        let want: BTreeMap<String, u64> = [
            ("0xa9059cbb-64".to_owned(), 2),
            ("0xa9059cbb-0".to_owned(), 2),
        ]
        .into();
        assert_eq!(ids, want);
    }

    fn parse(cfg: Value) -> Result<Choice, RpcError> {
        let v = [json!("0x00"), cfg];
        tracer(
            &Params {
                v: &v,
                head: 0,
                head_hash: B256::ZERO,
                finalized: None,
                safe: None,
                earliest: 0.into(),
            },
            1,
        )
    }

    #[test]
    fn tracer_names() {
        assert_eq!(
            parse(json!({"tracer": "noopTracer"})).ok(),
            Some(Choice::Noop)
        );
        assert_eq!(
            parse(json!({"tracer": "4byteTracer"})).ok(),
            Some(Choice::FourByte)
        );
        assert_eq!(
            parse(json!({"tracer": "flatCallTracer"})).ok(),
            Some(Choice::Flat {
                convert_parity_errors: false,
                include_precompiles: false
            })
        );
        assert_eq!(
            parse(json!({"tracer": "flatCallTracer", "tracerConfig":
                {"convertParityErrors": true, "includePrecompiles": true}}))
            .ok(),
            Some(Choice::Flat {
                convert_parity_errors: true,
                include_precompiles: true
            })
        );
        assert_eq!(
            parse(json!({"tracer": "prestateTracer", "tracerConfig":
                {"diffMode": true, "disableCode": true, "disableStorage": true, "includeEmpty": true}}))
            .ok(),
            Some(Choice::Native(Tracer::Prestate(
                xone_executor::trace::PrestateConfig {
                    diff_mode: true,
                    disable_code: true,
                    disable_storage: true,
                    include_empty: true
                }
            )))
        );
        assert!(
            parse(json!({"tracer": "prestateTracer", "tracerConfig": {"includeEmpty": 1}}))
                .is_err()
        );
        let mux = parse(json!({"tracer": "muxTracer", "tracerConfig": {
            "callTracer": {"onlyTopCall": true},
            "4byteTracer": {},
        }}));
        assert_eq!(
            mux.ok(),
            Some(Choice::Mux(vec![
                ("4byteTracer".into(), Choice::FourByte),
                (
                    "callTracer".into(),
                    Choice::Native(Tracer::Call {
                        only_top_call: true,
                        with_log: false
                    })
                ),
            ]))
        );
        assert!(parse(json!({"tracer": "muxTracer", "tracerConfig": {"jsTracer": {}}})).is_err());
        #[cfg(not(feature = "js-tracer"))]
        assert!(parse(json!({"tracer": "opcountTracer"})).is_err());
        #[cfg(feature = "js-tracer")]
        {
            assert!(matches!(
                parse(json!({"tracer": "opcountTracer"})).ok(),
                Some(Choice::Js { .. })
            ));
            let mux = parse(json!({"tracer": "muxTracer", "tracerConfig": {
                "callTracer": {},
                "opcountTracer": {},
            }}));
            let Choice::Mux(subs) = mux.expect("mux with JS sub") else {
                panic!("expected mux");
            };
            assert!(
                subs.iter()
                    .any(|(n, c)| n == "opcountTracer" && matches!(c, Choice::Js { .. })),
                "{subs:?}"
            );
            let src = "{ count: 0, step: function() { this.count += 1; }, fault: function() {}, result: function() { return this.count; } }";
            let mut cfg = Map::new();
            cfg.insert(src.to_owned(), json!({}));
            let mux = parse(json!({"tracer": "muxTracer", "tracerConfig": cfg}));
            let Choice::Mux(subs) = mux.expect("mux with object-literal JS sub") else {
                panic!("expected mux");
            };
            assert!(
                subs.iter().any(|(_, c)| matches!(c, Choice::Js { .. })),
                "{subs:?}"
            );
        }
        assert_eq!(
            parse(json!({"enableMemory": true, "limit": 10})).ok(),
            Some(Choice::Native(Tracer::Struct {
                enable_memory: true,
                disable_stack: false,
                disable_storage: false,
                enable_return_data: false,
                limit: 10,
            }))
        );
    }

    fn cfg(v: Value) -> Result<Choice, RpcError> {
        parse(v)
    }

    #[test]
    fn tracer_config_is_typed() {
        assert_eq!(
            cfg(json!({"tracer": "callTracer", "tracerConfig": {"withLog": true}})).ok(),
            Some(Choice::Native(Tracer::Call {
                only_top_call: false,
                with_log: true
            }))
        );
        assert_eq!(
            cfg(json!({"tracer": "callTracer", "tracerConfig": {"withLog": null}})).ok(),
            Some(Choice::Native(Tracer::Call {
                only_top_call: false,
                with_log: false
            }))
        );
        assert!(cfg(json!({"tracer": "callTracer", "tracerConfig": {"withLog": "true"}})).is_err());
        assert!(cfg(json!({"tracer": "callTracer", "tracerConfig": {"onlyTopCall": 1}})).is_err());
        assert!(cfg(json!({"tracer": "callTracer", "tracerConfig": []})).is_err());
        assert!(cfg(json!({"tracer": 5})).is_err());
        assert!(cfg(json!("callTracer")).is_err());
    }

    #[test]
    fn frame_logs_follow_calls_and_are_omitted_when_empty() {
        let mut f = CallFrame {
            kind: "CALL".into(),
            ..CallFrame::default()
        };
        assert!(frame(&f).get("logs").is_none());
        f.logs.push(CallLog {
            address: Address::repeat_byte(1),
            topics: vec![B256::repeat_byte(2)],
            data: Bytes::from_static(&[0xab]),
            position: 1,
        });
        let v = frame(&f);
        assert_eq!(
            v["logs"],
            json!([{
                "address": "0x0101010101010101010101010101010101010101",
                "topics": ["0x0202020202020202020202020202020202020202020202020202020202020202"],
                "data": "0xab",
                "position": "0x1",
            }])
        );
    }

    #[cfg(feature = "js-tracer")]
    #[test]
    fn cap_js_timeout_honours_the_class_deadline_and_budget_has_a_ceiling() {
        use std::time::Duration;
        let max = Duration::from_secs(30);
        assert_eq!(
            cap_timeout(Duration::from_secs(5), max),
            Duration::from_secs(5)
        );
        assert_eq!(
            cap_timeout(Duration::from_secs(3600), max),
            Duration::from_secs(30)
        );
        assert_eq!(cap_js_budget(1), 1);
        assert_eq!(cap_js_budget(10_000_000), 10_000_000);
        assert_eq!(cap_js_budget(u64::MAX), 10_000_000);
        let obj = |v: Value| v.as_object().cloned().unwrap();
        assert_eq!(trace_budget(Some(&obj(json!({"stepBudget": 1})))), 1);
        assert_eq!(
            trace_budget(Some(&obj(json!({"stepBudget": 99_999_999_999u64})))),
            10_000_000
        );
        assert_eq!(trace_budget(None), 10_000_000);
        assert_eq!(
            cap_timeout(trace_timeout(Some(&obj(json!({"timeout": "1h"})))), max),
            Duration::from_secs(30)
        );
    }
}
