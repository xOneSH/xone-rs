//! The `eth` namespace subset the fleet uses (geth `internal/ethapi/api.go`, `eth/filters/api.go`).
//! `eth_getProof` is served in class C2.
//! `eth_getMultiProof` is served in class C2.

use crate::{
    api::{BlockView, CallRequest},
    json::{
        addr, block_json, h256, header_json, hex, log_json, q, qu, receipt_json, receipt_json_at,
        tx_json, Loc,
    },
    server::{Cost, Ctx, GasOracle, Registry},
    subscriptions::LogFilter,
    types::{not_canonical, resolve_tag, BlockRef, Params, RpcError, R},
};
use alloy_primitives::{keccak256, Address, B256, U256};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    // EIP-7910: every XDC fork is block-gated, so geth-XDC has no timestamp fork to report
    // (`ChainConfig.Timestamp(f)` is nil for all of them): the archive answers three nulls
    // on Apothem and net2040 (`conformance/vectors/rpc/*/eth_config.jsonl`).
    r.add("eth_config", Cost::C0, eth_config);
    r.add("eth_capabilities", Cost::C0, capabilities);
    r.add("eth_chainId", Cost::C0, |c, _| {
        Ok(q(c.be.chain.spec().chain_id))
    });
    r.add("eth_blockNumber", Cost::C0, |c, _| {
        Ok(q(c.be.chain.head().0))
    });
    r.add("eth_syncing", Cost::C0, |c, _| {
        Ok(match c.be.chain.syncing() {
            None => json!(false),
            Some((s, cur, hi)) => {
                json!({"startingBlock": q(s), "currentBlock": q(cur), "highestBlock": q(hi)})
            }
        })
    });
    r.add("eth_mining", Cost::C0, |c, _| {
        Ok(json!(c.be.chain.mining_as().is_some()))
    });
    // geth `ProtocolVersion` (`hexutil.Uint` of the best eth version this node offers)
    r.add("eth_protocolVersion", Cost::C0, |c, _| {
        Ok(q(c.be.net.node_info().eth_version))
    });
    // geth `Hashrate`; no proof-of-work runs on an XDPoS or proof-of-stake chain
    r.add("eth_hashrate", Cost::C0, |_, _| Ok(json!("0x0")));
    // geth ethash `GetWork` without a remote sealer answers "not supported" (-32000)
    r.add("eth_getWork", Cost::C0, |_, _| {
        Err(RpcError::server("not supported"))
    });
    r.add("eth_coinbase", Cost::C0, |c, _| {
        c.be.chain
            .mining_as()
            .map(addr)
            .ok_or_else(|| RpcError::server("etherbase must be explicitly specified"))
    });
    // geth `GasPrice` (`internal/ethapi/api.go:78-87`): the sampled tip plus the head's base
    // fee, never below what the pool admits for the next block (the fallback of an empty history)
    r.add("eth_gasPrice", Cost::C2, |c, _| {
        let (_, head) = c.be.chain.head();
        let base =
            c.be.chain
                .header(head)
                .and_then(|h| h.base_fee)
                .map_or(U256::ZERO, U256::from);
        Ok(qu(tip_cap(c)?
            .saturating_add(base)
            .max(c.be.pool.gas_price())))
    });
    r.add("eth_feeHistory", Cost::C2, fee_history);
    r.add("eth_gasPriceHistogram", Cost::C2, gas_price_histogram);
    // geth `MaxPriorityFeePerGas` is `SuggestGasTipCap`, and `eth_gasPrice` is that tip plus
    // the head's base fee (`internal/ethapi/api.go:78-97`): the gas price less the head's base fee
    r.add("eth_maxPriorityFeePerGas", Cost::C2, |c, _| {
        Ok(qu(tip_cap(c)?))
    });
    // execution-apis `eth_baseFee`: the base fee of the *next* block (geth CalcBaseFee).
    r.add("eth_baseFee", Cost::C1, base_fee);
    r.add("eth_blobBaseFee", Cost::C1, blob_base_fee);
    // geth `EthereumAccountAPI.Accounts`: this node holds no account manager for RPC
    r.add("eth_accounts", Cost::C0, |_, _| Ok(json!([])));
    // geth filters the pool by the node's own accounts; this node holds none
    r.add("eth_pendingTransactions", Cost::C0, |_, _| Ok(json!([])));
    r.add("eth_getHeaderByNumber", Cost::C1, header_by_number);
    r.add("eth_getHeaderByHash", Cost::C1, header_by_hash);
    // XDPoS blocks carry no uncles: geth answers null for any index
    r.add("eth_getUncleByBlockNumberAndIndex", Cost::C1, |c, p| {
        uncle_at(c, p, true)
    });
    r.add("eth_getUncleByBlockHashAndIndex", Cost::C1, |c, p| {
        uncle_at(c, p, false)
    });
    r.add("eth_getRawTransactionByHash", Cost::C1, raw_tx_by_hash);
    r.add(
        "eth_getRawTransactionByBlockNumberAndIndex",
        Cost::C1,
        |c, p| raw_tx_by_index(c, p, true),
    );
    r.add(
        "eth_getRawTransactionByBlockHashAndIndex",
        Cost::C1,
        |c, p| raw_tx_by_index(c, p, false),
    );
    r.add("eth_getBlockByNumber", Cost::C1, |c, p| {
        block_by(c, p, true)
    });
    r.add("eth_getBlockByHash", Cost::C1, |c, p| block_by(c, p, false));
    r.add("eth_getBlockTransactionCountByNumber", Cost::C1, |c, p| {
        count(c, p, true)
    });
    r.add("eth_getBlockTransactionCountByHash", Cost::C1, |c, p| {
        count(c, p, false)
    });
    r.add("eth_getUncleCountByBlockNumber", Cost::C1, |c, p| {
        uncles(c, p, true)
    });
    r.add("eth_getUncleCountByBlockHash", Cost::C1, |c, p| {
        uncles(c, p, false)
    });
    r.add("eth_getBlockReceipts", Cost::C2, block_receipts);
    r.add("eth_getTransactionByHash", Cost::C1, tx_by_hash);
    r.add(
        "eth_getTransactionBySenderAndNonce",
        Cost::C2,
        tx_by_sender_and_nonce,
    );
    r.add(
        "eth_getTransactionByBlockNumberAndIndex",
        Cost::C1,
        |c, p| tx_by_index(c, p, true),
    );
    r.add("eth_getTransactionByBlockHashAndIndex", Cost::C1, |c, p| {
        tx_by_index(c, p, false)
    });
    r.add("eth_getTransactionReceipt", Cost::C1, tx_receipt);
    r.add("eth_getBalance", Cost::C1, balance);
    r.add("eth_getTransactionCount", Cost::C1, tx_count);
    r.add("eth_getCode", Cost::C1, code);
    r.add("eth_getStorageAt", Cost::C1, storage);
    r.add("eth_getProof", Cost::C2, get_proof);
    r.add(
        "eth_getAccountWithProof",
        Cost::C2,
        crate::proof::get_account_with_proof,
    );
    r.add("eth_getMultiProof", Cost::C2, get_multi_proof);
    r.add("eth_call", Cost::C1, call);
    r.add("eth_estimateGas", Cost::C2, estimate);
    crate::simulate::register(r);
    r.add("eth_createAccessList", Cost::C2, create_access_list);
    // geth `FillTransaction`: the defaults of an unsigned transaction, nothing signed
    r.add(
        "eth_fillTransaction",
        Cost::C2,
        crate::fill::fill_transaction,
    );
    r.add("eth_getLogs", Cost::C2, get_logs);
    r.add("eth_getLogsWithProof", Cost::C2, get_logs_with_proof);
    r.add("eth_getBlockAccessList", Cost::C3, get_block_access_list);
    r.add(
        "eth_getRawBlockAccessList",
        Cost::C3,
        get_raw_block_access_list,
    );
    // Reth names of the same two reads
    r.add(
        "eth_getBlockAccessListByBlockHash",
        Cost::C3,
        get_block_access_list,
    );
    r.add(
        "eth_getBlockAccessListByBlockNumber",
        Cost::C3,
        get_block_access_list,
    );
    r.add(
        "eth_getBlockAccessListRaw",
        Cost::C3,
        get_raw_block_access_list,
    );
    crate::eth_compat::register(r);
    crate::filters::register(r);
    r.add("eth_sendRawTransaction", Cost::C1, send_raw);
    // C0: the wait holds no class permit (a 60 s wait would starve C1); `Hub::sync_slot` bounds it
    r.add("eth_sendRawTransactionSync", Cost::C0, send_raw_sync);
}

/// The first block of `class` that this node holds: 0 when it holds all, else the floor the typed
/// refusal of the same read names; a store error means nothing is served.
fn oldest_held(c: &Ctx, class: Class, head: u64) -> u64 {
    match c.be.chain.history(class, 0) {
        Ok(()) => 0,
        Err(xone_sync::bootstrap::retention::Missing::UnsupportedHistory { floor, .. }) => floor,
        Err(_) => head,
    }
}

/// geth `eth_capabilities` (`internal/ethapi/capabilities.go`, execution-apis#755): the head and,
/// per resource, the oldest block this node serves. The numbers come from the retention that
/// refuses a read below it, so the two never disagree. Bodies and transaction lookups follow the
/// body floor, receipts and logs the receipt floor, state and state proofs the state floor.
/// No resource has a sliding `deleteStrategy` here.
fn capabilities(c: &Ctx, _: &Params) -> R {
    let (head, hash) = c.be.chain.head();
    let held = |class| json!({"disabled": false, "oldestBlock": q(oldest_held(c, class, head))});
    Ok(json!({
        "head": {"number": q(head), "hash": h256(hash)},
        "state": held(Class::State),
        "tx": held(Class::Body),
        "logs": held(Class::Receipt),
        "receipts": held(Class::Receipt),
        "blocks": held(Class::Body),
        "stateproofs": {"disabled": false, "oldestBlock": q(oldest_held(c, Class::State, head))},
    }))
}

/// geth `errors.New("header not found")` for a state read at an unknown block.
fn no_header() -> RpcError {
    RpcError::server("header not found")
}

/// the canonical chain or store generation moved mid-request; the client retries.
pub(crate) fn chain_changed() -> RpcError {
    RpcError::server("canonical chain changed during the query; retry")
}

/// EIP-7910 `eth_config`. XDC block-gated chains have no timestamp fork to report
/// (three nulls, as the archive). Ethereum-rules / Hive fills `current` from the
/// genesis schedule and the head timestamp, and `next` / `last` from the scheduled
/// time forks after it.
fn eth_config(c: &Ctx, _p: &Params) -> R {
    let spec = c.be.chain.spec();
    if !spec.ethereum_rules {
        return Ok(json!({"current": null, "next": null, "last": null}));
    }
    let Some(info) = spec.eip7910.as_ref() else {
        return Ok(json!({"current": null, "next": null, "last": null}));
    };
    let (_, hash) = c.be.chain.head();
    let ts = c.be.chain.header(hash).map(|h| h.timestamp).unwrap_or(0);
    let activation = xone_chainspec::eip7910::current_time_fork(info, ts).map_or(0, |(_, t)| t);
    let current = fork_config(spec, info, activation, ts);
    let (next, last) = match xone_chainspec::eip7910::future_fork_times(info, ts) {
        Some((n, l)) => (fork_config(spec, info, n, n), fork_config(spec, info, l, l)),
        None => (Value::Null, Value::Null),
    };
    Ok(json!({"current": current, "next": next, "last": last}))
}

/// One EIP-7910 fork object: the rules in force at `at`, reported with `activation`.
fn fork_config(
    spec: &xone_chainspec::ChainSpec,
    info: &xone_chainspec::Eip7910,
    activation: u64,
    at: u64,
) -> Value {
    // The peers' fork list: every block fork passed, the time forks up to `at`.
    let fork = spec.fork_schedule.id(spec.genesis_hash, u64::MAX, at).hash;
    let mut m = serde_json::Map::new();
    m.insert("activationTime".into(), json!(activation));
    if let Some(b) = xone_chainspec::eip7910::active_blob_schedule(info, at) {
        m.insert(
            "blobSchedule".into(),
            json!({
                "target": b.target,
                "max": b.max,
                "baseFeeUpdateFraction": b.base_fee_update_fraction,
            }),
        );
    }
    m.insert("chainId".into(), q(spec.chain_id));
    m.insert(
        "forkId".into(),
        json!(format!("0x{}", alloy_primitives::hex::encode(fork))),
    );
    m.insert("precompiles".into(), ethereum_precompiles(info, at));
    m.insert(
        "systemContracts".into(),
        ethereum_system_contracts(info, at),
    );
    Value::Object(m)
}

/// The precompiles active at `at` (geth `ActivePrecompiles`): Cancun adds the KZG point
/// evaluation, Prague the BLS12-381 set (EIP-2537), Osaka P256VERIFY (EIP-7951).
fn ethereum_precompiles(info: &xone_chainspec::Eip7910, at: u64) -> Value {
    let on = |f: &str| xone_chainspec::eip7910::time_fork_active(info, f, at);
    let mut m = serde_json::Map::new();
    let mut add = |name: &str, addr: &str| {
        m.insert(name.into(), json!(addr));
    };
    add("ECREC", "0x0000000000000000000000000000000000000001");
    add("SHA256", "0x0000000000000000000000000000000000000002");
    add("RIPEMD160", "0x0000000000000000000000000000000000000003");
    add("ID", "0x0000000000000000000000000000000000000004");
    add("MODEXP", "0x0000000000000000000000000000000000000005");
    add("BN254_ADD", "0x0000000000000000000000000000000000000006");
    add("BN254_MUL", "0x0000000000000000000000000000000000000007");
    add(
        "BN254_PAIRING",
        "0x0000000000000000000000000000000000000008",
    );
    add("BLAKE2F", "0x0000000000000000000000000000000000000009");
    if on("cancun") {
        add(
            "KZG_POINT_EVALUATION",
            "0x000000000000000000000000000000000000000a",
        );
    }
    if on("prague") {
        add("BLS12_G1ADD", "0x000000000000000000000000000000000000000b");
        add("BLS12_G1MSM", "0x000000000000000000000000000000000000000c");
        add("BLS12_G2ADD", "0x000000000000000000000000000000000000000d");
        add("BLS12_G2MSM", "0x000000000000000000000000000000000000000e");
        add(
            "BLS12_PAIRING_CHECK",
            "0x000000000000000000000000000000000000000f",
        );
        add(
            "BLS12_MAP_FP_TO_G1",
            "0x0000000000000000000000000000000000000010",
        );
        add(
            "BLS12_MAP_FP2_TO_G2",
            "0x0000000000000000000000000000000000000011",
        );
    }
    if on("osaka") {
        add("P256VERIFY", "0x0000000000000000000000000000000000000100");
    }
    Value::Object(m)
}

/// The system contracts active at `at`: Cancun's beacon roots (EIP-4788), Prague's history,
/// deposit and request contracts (EIP-2935, 6110, 7002, 7251), Amsterdam's builder queues (EIP-8282).
fn ethereum_system_contracts(info: &xone_chainspec::Eip7910, at: u64) -> Value {
    let on = |f: &str| xone_chainspec::eip7910::time_fork_active(info, f, at);
    let deposit = info.deposit_contract.map_or_else(
        || "0x0000000000000000000000000000000000000000".to_string(),
        |a| format!("{a:#x}"),
    );
    let mut m = serde_json::Map::new();
    if on("cancun") {
        m.insert(
            "BEACON_ROOTS_ADDRESS".into(),
            json!("0x000f3df6d732807ef1319fb7b8bb8522d0beac02"),
        );
    }
    if on("amsterdam") {
        m.insert(
            "BUILDER_DEPOSIT_CONTRACT_ADDRESS".into(),
            json!("0x0000bff46984e3725691fa540a8c7589300d8282"),
        );
        m.insert(
            "BUILDER_EXIT_CONTRACT_ADDRESS".into(),
            json!("0x000064d678505ad48f8ccb093bc65613800e8282"),
        );
    }
    if on("prague") {
        m.insert(
            "CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS".into(),
            json!("0x0000bbddc7ce488642fb579f8b00f3a590007251"),
        );
        m.insert("DEPOSIT_CONTRACT_ADDRESS".into(), json!(deposit));
        m.insert(
            "HISTORY_STORAGE_ADDRESS".into(),
            json!("0x0000f90827f1c53a10cb7a02335b175320002935"),
        );
        m.insert(
            "WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS".into(),
            json!("0x00000961ef480eb55e80d19ad83579a64c007002"),
        );
    }
    Value::Object(m)
}

/// `eth_getHeaderByNumber` (and `erigon_getHeaderByNumber`, same shape).
pub(crate) fn header_by_number(c: &Ctx, p: &Params) -> R {
    // geth: `pending` has no header
    if p.opt(0).and_then(Value::as_str) == Some("pending") {
        return Ok(Value::Null);
    }
    // header retention, not body retention: below the floor the 4444 error says `Header`
    let r = selector(p, true)?;
    if matches!(r, BlockRef::Number(_)) {
        if let Some(hd) = header_of(c, r)? {
            return Ok(Value::Object(header_json(&hd, hd.hash())));
        }
    }
    Ok(block_pinned(c, p, true)?.map_or(Value::Null, |b| {
        Value::Object(header_json(&b.header, b.hash))
    }))
}

/// `eth_getHeaderByHash` (and `erigon_getHeaderByHash`, same shape).
pub(crate) fn header_by_hash(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    Ok(c.be
        .chain
        .header(h)
        .map_or(Value::Null, |hd| Value::Object(header_json(&hd, h))))
}

pub fn block_of(c: &Ctx, r: BlockRef) -> Result<Option<BlockView>, RpcError> {
    if matches!(r, BlockRef::Pending) {
        return c.be.chain.pending_block();
    }
    let hash = match r {
        BlockRef::Pending => unreachable!(),
        BlockRef::Hash(h) => h,
        BlockRef::CanonicalHash(h) => {
            let Some(b) = c.be.chain.block(h) else {
                return Ok(None);
            };
            if c.be.chain.hash_by_number(b.header.number) != Some(h) {
                return Err(not_canonical());
            }
            return Ok(Some(b));
        }
        BlockRef::Number(n) => {
            if n > c.be.chain.head().0 {
                return Ok(None);
            }
            c.be.chain.history(Class::Body, n)?;
            match c.be.chain.hash_by_number(n) {
                Some(h) => h,
                None => return Ok(None),
            }
        }
    };
    Ok(c.be.chain.block(hash))
}

/// The header of `r` alone: a retained header answers even when its body is pruned or not yet
/// downloaded (header retention is checked, not body retention).
pub fn header_of(c: &Ctx, r: BlockRef) -> Result<Option<xone_primitives::Header>, RpcError> {
    if matches!(r, BlockRef::Pending) {
        return Ok(c.be.chain.pending_block()?.map(|b| b.header));
    }
    let hash = match r {
        BlockRef::Pending => unreachable!(),
        BlockRef::Hash(h) => h,
        BlockRef::CanonicalHash(h) => {
            let Some(hd) = c.be.chain.header(h) else {
                return Ok(None);
            };
            if c.be.chain.hash_by_number(hd.number) != Some(h) {
                return Err(not_canonical());
            }
            return Ok(Some(hd));
        }
        BlockRef::Number(n) => {
            if n > c.be.chain.head().0 {
                return Ok(None);
            }
            c.be.chain.history(Class::Header, n)?;
            match c.be.chain.hash_by_number(n) {
                Some(h) => h,
                None => return Ok(None),
            }
        }
    };
    Ok(c.be.chain.header(hash))
}

/// The header a state read runs at; unknown is "header not found", below the window is the typed error.
/// Where a state read or call runs.
pub(crate) enum StateAt {
    Block(u64, B256),
    Pending,
}

/// The header a state read runs at; unknown is "header not found", below the window is the typed error.
pub(crate) fn state_at(c: &Ctx, p: &Params, i: usize) -> Result<StateAt, RpcError> {
    let r = p.block_ref_or_latest(i)?;
    if matches!(r, BlockRef::Pending) {
        return Ok(StateAt::Pending);
    }
    let hash = match r {
        BlockRef::Pending => unreachable!(),
        BlockRef::Hash(h) | BlockRef::CanonicalHash(h) => h,
        BlockRef::Number(n) => c.be.chain.hash_by_number(n).ok_or_else(no_header)?,
    };
    let h = c.be.chain.header(hash).ok_or_else(no_header)?;
    if matches!(r, BlockRef::CanonicalHash(_)) && c.be.chain.hash_by_number(h.number) != Some(hash)
    {
        return Err(not_canonical());
    }
    c.be.chain.history(Class::State, h.number)?;
    Ok(StateAt::Block(h.number, hash))
}

/// The storage root of `a` after `block`: the account trie's, as `eth_getProof` gives it. The flat
/// account row of a node on disk state keeps the root of the account's last account change, not
/// of its last slot change. A backend that serves no proofs answers `row`.
pub(crate) fn storage_root(c: &Ctx, block: B256, a: Address, row: B256) -> B256 {
    c.be.state
        .get_proof(block, a, &[], c.cancel)
        .map_or(row, |p| p.storage_root)
}

pub(crate) fn state_block(c: &Ctx, p: &Params, i: usize) -> Result<(u64, B256), RpcError> {
    match state_at(c, p, i)? {
        StateAt::Block(n, h) => Ok((n, h)),
        StateAt::Pending => Err(RpcError::invalid_params(
            "pending is not served for this method",
        )),
    }
}

pub(crate) fn query_at<R>(
    c: &Ctx,
    p: &Params,
    i: usize,
    f: impl FnOnce(&dyn xone_state::StateRead) -> R,
) -> Result<R, RpcError> {
    Ok(match state_at(c, p, i)? {
        StateAt::Block(_, h) => c.be.state.query(h, f)?,
        StateAt::Pending => c.be.state.query_pending(f)?,
    })
}

fn call_at(
    c: &Ctx,
    p: &Params,
    i: usize,
    req: &crate::api::CallRequest,
) -> Result<crate::api::CallOutput, RpcError> {
    match state_at(c, p, i)? {
        StateAt::Block(_, h) => c.be.state.call(h, req, c.cancel),
        StateAt::Pending => c.be.state.call_pending(req, c.cancel),
    }
}

pub(crate) fn estimate_at(
    c: &Ctx,
    p: &Params,
    i: usize,
    req: &crate::api::CallRequest,
) -> Result<u64, RpcError> {
    match state_at(c, p, i)? {
        StateAt::Block(_, h) => c.be.state.estimate_gas(h, req, c.cancel),
        StateAt::Pending => c.be.state.estimate_gas_pending(req, c.cancel),
    }
}

fn access_list_at(
    c: &Ctx,
    p: &Params,
    i: usize,
    req: &crate::api::CallRequest,
) -> Result<crate::api::AccessListOut, RpcError> {
    match state_at(c, p, i)? {
        StateAt::Block(_, h) => c.be.state.create_access_list(h, req, c.cancel),
        StateAt::Pending => c.be.state.create_access_list_pending(req, c.cancel),
    }
}

pub(crate) fn block_by(c: &Ctx, p: &Params, by_number: bool) -> R {
    match block_pinned(c, p, by_number)? {
        Some(b) => {
            let mut v = block_json(&b, p.bool_or(1, false)?, c.be.chain.spec())?;
            // geth: the pending block has no hash, nonce or miner yet
            if matches!(selector(p, by_number)?, BlockRef::Pending) {
                for k in ["hash", "nonce", "miner"] {
                    v[k] = Value::Null;
                }
            }
            Ok(v)
        }
        None => Ok(Value::Null),
    }
}

fn selector(p: &Params, by_number: bool) -> Result<BlockRef, RpcError> {
    Ok(if by_number {
        p.pinned_number(0)?
    } else {
        BlockRef::Hash(p.hash(0)?)
    })
}

/// a pinned tag (`latest` and the like) must not return `null` if an earlier
/// canonical block is already readable.
fn block_pinned(c: &Ctx, p: &Params, by_number: bool) -> Result<Option<BlockView>, RpcError> {
    let r = selector(p, by_number)?;
    if matches!(r, BlockRef::Pending) {
        return block_of(c, r);
    }
    if let Some(b) = block_of(c, r)? {
        return Ok(Some(b));
    }
    // the head fallback is for the head only: an unreadable finalized or safe block is
    // null, never the head
    if !by_number || !p.is_head_tag(0) {
        return Ok(None);
    }
    let (mut n, mut h) = c.be.chain.head();
    if h != p.head_hash {
        n = p.head;
        h = p.head_hash;
    }
    if let Some(b) = c.be.chain.block(h) {
        return Ok(Some(b));
    }
    for k in 1..=64u64 {
        let Some(pn) = n.checked_sub(k) else {
            break;
        };
        let Some(ph) = c.be.chain.hash_by_number(pn) else {
            continue;
        };
        if let Some(b) = c.be.chain.block(ph) {
            return Ok(Some(b));
        }
    }
    Ok(None)
}

fn count(c: &Ctx, p: &Params, by_number: bool) -> R {
    Ok(block_pinned(c, p, by_number)?.map_or(Value::Null, |b| {
        q(u64::try_from(b.txs.len()).unwrap_or(u64::MAX))
    }))
}

fn uncles(c: &Ctx, p: &Params, by_number: bool) -> R {
    Ok(block_pinned(c, p, by_number)?.map_or(Value::Null, |b| {
        q(u64::try_from(b.uncles.len()).unwrap_or(u64::MAX))
    }))
}

pub(crate) fn loc(spec: &xone_chainspec::ChainSpec, b: &BlockView, index: usize) -> Loc {
    Loc {
        block: b.hash,
        number: b.header.number,
        time: b.header.timestamp,
        index: u64::try_from(index).unwrap_or(u64::MAX),
        base_fee: b.header.base_fee,
        blob_base_fee: crate::json::loc_blob_fee(
            spec,
            b.header.timestamp,
            b.header.excess_blob_gas,
        ),
    }
}

pub(crate) fn block_receipts(c: &Ctx, p: &Params) -> R {
    // EIP-1898 (geth `BlockNumberOrHash`): `{blockHash|blockNumber, requireCanonical}` names the
    // block exactly; an unknown hash is null, a non-canonical one with `requireCanonical` an error.
    // Only a tag or the omitted argument takes the pinned-head path below.
    if matches!(p.opt(0), Some(Value::Object(_))) {
        let Some(b) = block_of(c, p.block_ref(0)?)? else {
            return Ok(Value::Null);
        };
        return receipts_json(c, &b);
    }
    // execution-apis: a 32-byte 0x-string is a block hash, not a quantity.
    let by_number = !p
        .opt(0)
        .and_then(Value::as_str)
        .is_some_and(|s| s.len() == 66 && (s.starts_with("0x") || s.starts_with("0X")));
    let Some(b) = block_pinned(c, p, by_number)? else {
        return Ok(Value::Null);
    };
    receipts_json(c, &b)
}

/// The `eth_getBlockReceipts` answer of block `b`.
pub(crate) fn receipts_json(c: &Ctx, b: &BlockView) -> R {
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let rc = c.receipts_of(b.hash, || RpcError::server("receipts not found"))?;
    let spec = c.be.chain.spec();
    let mut out = Vec::with_capacity(b.txs.len());
    // One pass: the first log index and, under EIP-8116, the gas sum of the receipts before.
    let mut first_log = 0usize;
    let mut sum_before = 0u64;
    let per_tx = spec.is_eip8116_at(b.header.timestamp);
    for (i, t) in b.txs.iter().enumerate() {
        out.push(receipt_json_at(
            t,
            &rc,
            i,
            first_log,
            sum_before,
            &loc(spec, b, i),
            spec,
        )?);
        if per_tx {
            sum_before = sum_before.saturating_add(rc.get(i).map_or(0, |r| r.cumulative_gas_used));
        }
        first_log += rc.get(i).map_or(0, |r| r.logs.len());
    }
    Ok(Value::Array(out))
}

fn tx_at(c: &Ctx, b: &BlockView, i: usize) -> R {
    match b.txs.get(i) {
        Some(t) => tx_json(
            t,
            c.be.chain.spec().chain_id,
            Some(&loc(c.be.chain.spec(), b, i)),
        ),
        None => Ok(Value::Null),
    }
}

/// geth `hexutil.Uint`: a `0x` quantity without leading zeros. A block tag (`latest`, `pending`, ...)
/// or a decimal is not an index.
fn index(p: &Params, i: usize) -> Result<usize, RpcError> {
    parse_index(p.str(i)?)
}

pub(crate) fn parse_index(s: &str) -> Result<usize, RpcError> {
    let bad = || {
        RpcError::invalid_params(
            "invalid index: hex string without 0x prefix or with leading zeros",
        )
    };
    let d = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(bad)?;
    if d.is_empty() || (d.len() > 1 && d.starts_with('0')) || !crate::types::all_hex(d) {
        return Err(bad());
    }
    let v = u64::from_str_radix(d, 16).map_err(|_| bad())?;
    u32::try_from(v)
        .ok()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(bad)
}

fn tx_by_index(c: &Ctx, p: &Params, by_number: bool) -> R {
    let r = selector(p, by_number)?;
    let i = index(p, 1)?;
    match block_of(c, r)? {
        Some(b) => tx_at(c, &b, i),
        None => Ok(Value::Null),
    }
}

/// geth `GetUncleByBlock*AndIndex`: the uncle as a block without transactions, null past the end.
fn uncle_at(c: &Ctx, p: &Params, by_number: bool) -> R {
    let i = index(p, 1)?;
    let Some(b) = block_of(c, selector(p, by_number)?)? else {
        return Ok(Value::Null);
    };
    Ok(b.uncles.get(i).map_or(Value::Null, |u| {
        let mut m = header_json(u, u.hash());
        m.insert("transactions".into(), json!([]));
        m.insert("uncles".into(), json!([]));
        Value::Object(m)
    }))
}

/// geth `GetRawTransactionByHash`: the canonical transaction, else the pool's, else null.
fn raw_tx_by_hash(c: &Ctx, p: &Params) -> R {
    let h = p.hash(0)?;
    if let Some((bh, i)) = c.be.chain.tx_location(h) {
        if let Some(b) = c.be.chain.block(bh) {
            let i = usize::try_from(i).unwrap_or(usize::MAX);
            return Ok(b.txs.get(i).map_or(Value::Null, |t| hex(t)));
        }
    }
    let (pending, queued) = c.be.pool.content();
    Ok(pending
        .values()
        .chain(queued.values())
        .flatten()
        .find(|raw| xone_executor::tx::tx_hash(raw) == h)
        .map_or(Value::Null, |t| hex(t)))
}

/// geth `GetRawTransactionByBlock*AndIndex`: a nil `hexutil.Bytes` past the end or for an unknown
/// block, which encodes as `"0x"`.
fn raw_tx_by_index(c: &Ctx, p: &Params, by_number: bool) -> R {
    let i = index(p, 1)?;
    let b = block_of(c, selector(p, by_number)?)?;
    Ok(b.and_then(|b| b.txs.get(i).cloned())
        .map_or_else(|| hex(&[]), |t| hex(&t)))
}

fn tx_by_hash(c: &Ctx, p: &Params) -> R {
    tx_object(c, p.hash(0)?)
}

/// `eth_getTransactionBySenderAndNonce(addr, nonce)` (reth `eth` namespace): the
/// transaction object from `addr` with `nonce`, mined or in the pool, or null. A nonce below the
/// sender's nonce at the head is looked up in the canonical chain (newest first), any other in
/// the pool, so a nonce that was never used does not walk the chain.
fn tx_by_sender_and_nonce(c: &Ctx, p: &Params) -> R {
    let who = p.address(0)?;
    let nonce = crate::ots::sender_nonce_param(p, 1)?;
    let (_, head) = c.be.chain.head();
    let next =
        c.be.state
            .query(head, |s| s.account(who).map_or(0, |a| a.nonce))?;
    if nonce < next {
        return match crate::ots::mined_by_sender_nonce(c, who, nonce)? {
            Some(h) => tx_object(c, h),
            None => Ok(Value::Null),
        };
    }
    let chain_id = c.be.chain.spec().chain_id;
    let (pending, queued) = c.be.pool.content();
    for raw in pending
        .get(&who)
        .into_iter()
        .chain(queued.get(&who))
        .flatten()
    {
        if xone_executor::tx::decode_stored(raw, chain_id, None)
            .is_ok_and(|t| t.from == who && t.nonce == nonce)
        {
            return tx_json(raw, chain_id, None);
        }
    }
    Ok(Value::Null)
}

/// The transaction object of `h`: mined, else from the pool, else null.
pub(crate) fn tx_object(c: &Ctx, h: B256) -> R {
    if let Some((bh, i)) = c.be.chain.tx_location(h) {
        if let Some(b) = c.be.chain.block(bh) {
            return tx_at(c, &b, usize::try_from(i).unwrap_or(usize::MAX));
        }
    }
    // Not mined: the pool (geth `GetPoolTransaction`).
    // The pool lock is released before the transaction is encoded.
    match c.be.pool.transaction(h) {
        Some(raw) => tx_json(&raw, c.be.chain.spec().chain_id, None),
        None => Ok(Value::Null),
    }
}

fn tx_receipt(c: &Ctx, p: &Params) -> R {
    receipt_of(c, p.hash(0)?)
}

/// The receipt of transaction `hash`, `null` while it is not in a canonical block.
pub(crate) fn receipt_of(c: &Ctx, hash: B256) -> R {
    let Some((bh, i)) = c.be.chain.tx_location(hash) else {
        return Ok(Value::Null);
    };
    let b =
        c.be.chain
            .block(bh)
            .ok_or_else(|| RpcError::server("block not found"))?;
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let rc = c.receipts_of(bh, || RpcError::server("receipts not found"))?;
    let i = usize::try_from(i).unwrap_or(usize::MAX);
    let tx = b
        .txs
        .get(i)
        .ok_or_else(|| RpcError::server("transaction not found"))?;
    receipt_json(
        tx,
        &rc,
        i,
        &loc(c.be.chain.spec(), &b, i),
        c.be.chain.spec(),
    )
}

fn balance(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    // a stored wide balance is reported in full as a hex quantity, never narrowed or refused.
    let bal = query_at(c, p, 1, |s| s.account(a))?.map(|x| x.balance);
    Ok(bal.as_ref().map_or_else(|| q(0), crate::json::wide_q))
}

fn tx_count(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    // under `--rpc.pending-block empty` and `none` the pending nonce is the head state's, as the
    // pending balance is: the pending block holds no pool transaction
    if matches!(p.opt(1).and_then(Value::as_str), Some("pending")) && c.be.pool.pending_shows_pool()
    {
        if let Some(n) = c.be.pool.pending_nonce(a) {
            return Ok(q(n));
        }
    }
    Ok(q(
        query_at(c, p, 1, |s| s.account(a))?.map_or(0, |x| x.nonce)
    ))
}

fn code(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    let Some(acct) = query_at(c, p, 1, |s| s.account(a))? else {
        return Ok(hex(&[]));
    };
    if acct.code_hash == keccak256([]) {
        return Ok(hex(&[]));
    }
    c.be.state
        .code(acct.code_hash)
        .map(|b| hex(&b))
        .ok_or_else(|| RpcError::server("code not found"))
}

fn storage(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    // geth `hexutil.Big` key: any length up to 32 bytes, left padded.
    let key = p.str(1)?;
    let digits = key
        .strip_prefix("0x")
        .or_else(|| key.strip_prefix("0X"))
        .ok_or_else(|| RpcError::invalid_params("invalid storage key"))?;
    if digits.len() > 64 {
        return Err(RpcError::invalid_params(format!(
            "storage key too long (want at most 32 bytes): \"{key}\""
        )));
    }
    if !crate::types::all_hex(digits) {
        return Err(RpcError::invalid_params("invalid storage key"));
    }
    let k = U256::from_str_radix(digits, 16)
        .map_err(|_| RpcError::invalid_params("invalid storage key"))?;
    let v = query_at(c, p, 2, |s| s.storage(a, B256::from(k)))?;
    Ok(h256(B256::from(v)))
}

pub(crate) fn proof_slot_key(s: &str) -> Result<B256, RpcError> {
    let d = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .filter(|d| crate::types::all_hex(d))
        .ok_or_else(|| RpcError::invalid_params("invalid storage key"))?;
    let k =
        U256::from_str_radix(d, 16).map_err(|_| RpcError::invalid_params("invalid storage key"))?;
    Ok(B256::from(k))
}

pub(crate) fn get_proof(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    let keys = p.opt(1).and_then(Value::as_array).ok_or_else(|| {
        RpcError::invalid_params("invalid argument 1: expected array of storage keys")
    })?;
    // the same slot budget as eth_getMultiProof, before any trie work
    if keys.len() > xone_state::trie::MAX_MULTI_PROOF_SLOTS {
        return Err(RpcError::invalid_params(format!(
            "too many storage keys: {} (at most {})",
            keys.len(),
            xone_state::trie::MAX_MULTI_PROOF_SLOTS
        )));
    }
    let ethereum = c.be.chain.spec().ethereum_rules;
    let mut slots = Vec::with_capacity(keys.len());
    let mut full_width = Vec::with_capacity(keys.len());
    for (i, v) in keys.iter().enumerate() {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params(format!("invalid storage key at {i}")))?;
        // Ethereum rules: geth `decodeHash` refuses more than 32 bytes, leading zeros included
        let digits = s.trim_start_matches("0x").trim_start_matches("0X").len();
        if ethereum && digits > 64 {
            return Err(RpcError::invalid_params(format!(
                "unable to decode storage key: hex string too long, want at most 32 bytes (key {i})"
            )));
        }
        slots.push(proof_slot_key(s)?);
        // geth `decodeHash` pads an odd digit count by one nibble, so 63 digits are 32 bytes and
        // echoed as 32 bytes (Ethereum rules). XDC keeps the 66-character test.
        full_width.push(if ethereum {
            digits.div_ceil(2) == 32
        } else {
            s.len() == 66
        });
    }
    let StateAt::Block(_, h) = state_at(c, p, 2)? else {
        return Err(RpcError::invalid_params(
            "eth_getProof is not served on pending",
        ));
    };
    let proof = c.be.state.get_proof(h, a, &slots, c.cancel)?;
    // A missing account has zero code hash and storage root, as geth reports them on every chain
    // (`StateDB.GetCodeHash`/`GetStorageRoot` of a nil object; the same on Ethereum). geth-XDC xdc.28
    // answers the same on Apothem; XDPoSChain does not serve eth_getProof.
    let missing = proof.account.is_none();
    let acct = proof.account.unwrap_or(xone_state::Account::default());
    let storage = proof
        .storage
        .iter()
        .zip(&full_width)
        .map(|((key, value, nodes), full)| {
            json!({
                // geth-XDC internal/ethapi/api.go:428-436 (pin 6fc8e8c2): a 32-byte input key is
                // echoed as 32 bytes, any other length is a compact hex quantity (`0x0`)
                "key": if *full { h256(*key) } else { qu(U256::from_be_bytes(key.0)) },
                "value": qu(*value),
                // geth: a missing account has no storage trie, so no storage proof (`[]`)
                "proof": if missing {
                    Vec::new()
                } else {
                    nodes.iter().map(|n| hex(n)).collect::<Vec<_>>()
                },
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "address": addr(a),
        "accountProof": proof.account_proof.iter().map(|n| hex(n)).collect::<Vec<_>>(),
        "balance": crate::json::wide_q(&acct.balance),
        "codeHash": h256(if missing { B256::ZERO } else { acct.code_hash }),
        "nonce": q(acct.nonce),
        "storageHash": h256(if missing { B256::ZERO } else { proof.storage_root }),
        "storageProof": storage,
    }))
}

fn parse_multi_proof_targets(p: &Params) -> Result<Vec<(Address, Vec<B256>)>, RpcError> {
    let arr = p.opt(0).and_then(Value::as_array).ok_or_else(|| {
        RpcError::invalid_params("invalid argument 0: expected array of account objects")
    })?;
    let mut targets = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            RpcError::invalid_params(format!(
                "invalid argument 0 item {i}: expected object with address and storageKeys"
            ))
        })?;
        let addr = obj.get("address").and_then(Value::as_str).ok_or_else(|| {
            RpcError::invalid_params(format!("invalid argument 0 item {i}: missing address"))
        })?;
        let address = crate::types::parse_address(addr)?;
        let mut slots = Vec::new();
        match obj.get("storageKeys") {
            None | Some(Value::Null) => {}
            Some(Value::Array(keys)) => {
                for (j, v) in keys.iter().enumerate() {
                    let s = v.as_str().ok_or_else(|| {
                        RpcError::invalid_params(format!(
                            "invalid storage key at account {i} index {j}"
                        ))
                    })?;
                    slots.push(proof_slot_key(s)?);
                }
            }
            Some(_) => {
                return Err(RpcError::invalid_params(format!(
                    "invalid argument 0 item {i}: storageKeys must be an array"
                )));
            }
        }
        targets.push((address, slots));
    }
    Ok(targets)
}

fn proof_json(address: Address, proof: &xone_state::trie::AccountProof) -> Value {
    // an absent account is the empty one (nonce 0, no balance, empty storage and code)
    let acct = proof.account.clone().unwrap_or(xone_state::Account {
        nonce: 0,
        ..xone_state::Account::default()
    });
    let storage = proof
        .storage
        .iter()
        .map(|(key, value, nodes)| {
            json!({
                // geth EIP-1186: the slot key is a compact hex quantity (`0x0`), not a 32-byte hash
                "key": qu(U256::from_be_bytes(key.0)),
                "value": qu(*value),
                "proof": nodes.iter().map(|n| hex(n)).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "address": addr(address),
        "accountProof": proof.account_proof.iter().map(|n| hex(n)).collect::<Vec<_>>(),
        "balance": crate::json::wide_q(&acct.balance),
        "codeHash": h256(acct.code_hash),
        "nonce": q(acct.nonce),
        "storageHash": h256(proof.storage_root),
        "storageProof": storage,
    })
}

fn get_multi_proof(c: &Ctx, p: &Params) -> R {
    use std::sync::atomic::Ordering;
    if c.cancel.load(Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    let targets = parse_multi_proof_targets(p)?;
    xone_state::trie::proof_budget(&targets)
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let StateAt::Block(_, h) = state_at(c, p, 1)? else {
        return Err(RpcError::invalid_params(
            "eth_getMultiProof is not served on pending",
        ));
    };
    let header = c.be.chain.header(h).ok_or_else(no_header)?;
    let proofs = c.be.state.get_multi_proof(h, &targets, c.cancel)?;
    Ok(json!({
        "blockHash": h256(h),
        "stateRoot": h256(header.state_root),
        "accounts": proofs
            .iter()
            .map(|(a, pr)| proof_json(*a, pr))
            .collect::<Vec<_>>(),
    }))
}

/// The call of argument 0, run at block argument 1. Under XDC rules its `authorizationList` is kept where
/// the chain takes type 4 at that block ([`call_block`]), as [`fork_gate`] judges Ethereum call fields.
fn call_request(c: &Ctx, p: &Params) -> Result<CallRequest, RpcError> {
    let o = p.obj(0)?;
    let spec = c.be.chain.spec();
    let listed = o.get("authorizationList").is_some_and(|v| !v.is_null());
    // the block is resolved only for a list, so every other call keeps its error order
    let (number, time) = if listed && !spec.ethereum_rules {
        call_block(c, p, 1)?
    } else {
        (0, 0)
    };
    crate::call_args::parse_at(o, c.limits.call_gas_cap, spec, number, time)
}

/// The number and time of the block a call at block argument `i` runs on: the block itself, or on
/// pending the next block (head + 1) with the head's time, a lower bound of its time.
fn call_block(c: &Ctx, p: &Params, i: usize) -> Result<(u64, u64), RpcError> {
    let time = |h: B256| c.be.chain.header(h).map_or(0, |h| h.timestamp);
    Ok(match state_at(c, p, i)? {
        StateAt::Block(n, h) => (n, time(h)),
        StateAt::Pending => {
            let (n, h) = c.be.chain.head();
            (n.saturating_add(1), time(h))
        }
    })
}

/// The call of argument 0 with the overrides of arguments 2 (state) and 3 (block).
fn call_with_overrides(c: &Ctx, p: &Params) -> Result<CallRequest, RpcError> {
    let mut req = call_request(c, p)?;
    req.overrides.accounts =
        crate::overrides::state(p.opt(2), 2, c.be.chain.spec().ethereum_rules)?;
    req.overrides.block = crate::overrides::block(p.opt(3), 3)?;
    Ok(req)
}

/// Ethereum rules only: geth refuses call fields that the fork of the target block does
/// not allow, and an empty `blobVersionedHashes` (a blob call without blobs), before running it.
fn fork_gate(c: &Ctx, p: &Params, i: usize, req: &CallRequest) -> Result<(), RpcError> {
    let spec = c.be.chain.spec();
    if !spec.ethereum_rules {
        return Ok(());
    }
    let number = match state_at(c, p, i)? {
        StateAt::Block(n, _) => n,
        StateAt::Pending => c.be.chain.head().0.saturating_add(1),
    };
    call_fork_check(spec, number, p.obj(0)?, req)
}

fn call_fork_check(
    spec: &xone_chainspec::ChainSpec,
    number: u64,
    raw: &serde_json::Map<String, Value>,
    req: &CallRequest,
) -> Result<(), RpcError> {
    if req.access_list.is_some() && !spec.berlin.is_active(number) {
        return Err(RpcError::server("transaction type not supported"));
    }
    if (req.max_fee.is_some() || req.max_priority_fee.is_some()) && !spec.london.is_active(number) {
        return Err(RpcError::server(
            "maxFeePerGas and maxPriorityFeePerGas are not valid before London is active",
        ));
    }
    if raw
        .get("blobVersionedHashes")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        return Err(RpcError::server("blob transaction missing blob hashes"));
    }
    Ok(())
}

fn call(c: &Ctx, p: &Params) -> R {
    let req = call_with_overrides(c, p)?;
    fork_gate(c, p, 1, &req)?;
    let out = call_at(c, p, 1, &req)?;
    match out.error {
        None => Ok(hex(&out.output)),
        // geth `revertError`: code 3, the reason in the message and the output in `data`.
        Some(e) if e.starts_with("execution reverted") => Err(RpcError {
            code: 3,
            message: e,
            data: Some(hex(&out.output)),
        }),
        Some(e) => Err(RpcError::server(e)),
    }
}

fn estimate(c: &Ctx, p: &Params) -> R {
    let mut req = call_with_overrides(c, p)?;
    // geth `DoEstimateGas`: without `gas` the ceiling is the block's gas limit (capped by
    // `--rpc.gascap`), not the cap itself
    if p.obj(0)?.get("gas").is_none() {
        req.gas = None;
    }
    fork_gate(c, p, 1, &req)?;
    Ok(q(estimate_at(c, p, 1, &req)?))
}

/// geth `CreateAccessList`: `{accessList, gasUsed, error?}` for the call of argument 0 at block
/// argument 1 (default `latest`), with the state override of argument 2.
fn create_access_list(c: &Ctx, p: &Params) -> R {
    let mut req = call_request(c, p)?;
    req.overrides.accounts =
        crate::overrides::state(p.opt(2), 2, c.be.chain.spec().ethereum_rules)?;
    fork_gate(c, p, 1, &req)?;
    let out = access_list_at(c, p, 1, &req)?;
    let list: Vec<Value> = out
        .access_list
        .iter()
        .map(|t| {
            json!({
                "address": addr(t.address),
                "storageKeys": t.storage_keys.iter().map(|k| h256(*k)).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut m = serde_json::Map::new();
    m.insert("accessList".into(), Value::Array(list));
    if let Some(e) = out.error {
        m.insert("error".into(), json!(e));
    }
    m.insert("gasUsed".into(), q(out.gas_used));
    Ok(Value::Object(m))
}

pub(crate) fn send_raw(c: &Ctx, p: &Params) -> R {
    // `--rpc.validator`: every route to the pool (eth_, debug_batchSendRawTransaction, graphql, bundles) ends here
    if c.limits.deny_submission {
        return Err(RpcError::new(
            -32601,
            "transaction submission is not available on a validator node",
        ));
    }
    // forward-only keeps nothing in the pool, so an exact duplicate the upstream took lately
    // would be decoded, recovered and checked again: answer it from the bounded duplicate cache
    if forward_only(c) {
        if let Some(h) = c.limits.txforward.known(p.opt(0)) {
            return Ok(h);
        }
    }
    let raw = p.bytes(0)?;
    // geth `Transaction.UnmarshalBinary`: a typed envelope needs a type byte and a payload
    if raw.len() <= 1 && raw.first().is_none_or(|b| *b <= 0x7f) {
        return Err(RpcError::server("typed transaction too short"));
    }
    // geth `SubmitTransaction` refuses a special transaction (to 0x89 or 0x90) and checks the fee
    // before the pool sees the transaction. Bytes that do not decode go on to the pool, which
    // reports why. The sender is not needed: no recovery.
    if let Ok(t) =
        xone_executor::tx::decode_stored(&raw, c.be.chain.spec().chain_id, Some(Address::ZERO))
    {
        if xone_evm::route::is_special_tx(t.to) {
            return Err(RpcError::server(
                "don't allow transaction sent to BlockSigners & RandomizeSMC smart contract via API",
            ));
        }
        let spec = c.be.chain.spec();
        check_tx_fee(
            t.gas_price,
            t.gas,
            fee_cap_for(t.to, spec.pq_devnet(), c.limits.tx_fee_cap),
            if spec.ethereum_rules { "ether" } else { "XDC" },
        )?;
        check_protected(&t, c.limits.allow_unprotected_txs)?;
    }
    // `--rpc.send-policy`: recover the sender only when a policy is set, refuse before the pool
    if let Some(sp) = &c.limits.send_policy {
        let mut t = xone_executor::tx::decode_stored(&raw, c.be.chain.spec().chain_id, None)
            .map_err(|e| RpcError::server(e.to_string()))?;
        t.recover_authorities();
        let auths: Vec<_> = t
            .authorities
            .iter()
            .zip(&t.authorizations)
            .map(|(a, auth)| (*a, auth.address))
            .collect();
        // warn-only logs the broken rule and returns Ok; a hard refusal is Err
        sp.check(
            &t.from,
            t.to.as_ref(),
            t.value,
            t.gas,
            t.gas_price,
            &t.data,
            &auths,
            xone_executor::tx::tx_hash(&raw),
        )
        .map_err(RpcError::server)?;
    }
    if forward_only(c) {
        // every admission check, then the server forwards it; nothing is kept here
        return c
            .be
            .pool
            .check_raw(&raw)
            .map(h256)
            .map_err(RpcError::server);
    }
    c.be.pool.add_raw(&raw).map(h256).map_err(RpcError::server)
}

/// `--rpc.txforward.local=false` with `--rpc.txforward` set.
fn forward_only(c: &Ctx) -> bool {
    c.limits.txforward.0.is_some() && !c.limits.txforward_local
}

/// EIP-7966 `eth_sendRawTransactionSync` (geth `SendRawTransactionSync`): submit as
/// `eth_sendRawTransaction`, then wait for the receipt. The wait is `timeoutMs` (the second
/// argument) or `tx_sync_default_timeout`, at most `tx_sync_max_timeout`; when it passes, error 4
/// with the transaction hash as data says the transaction is in the pool but not yet in a block.
/// A dropped request or an expired deadline stops the wait.
fn send_raw_sync(c: &Ctx, p: &Params) -> R {
    if forward_only(c) {
        // the receipt wait needs the transaction in this node's pool
        return Err(RpcError::server(
            "eth_sendRawTransactionSync is not served in forward-only mode (--rpc.txforward.local=false)",
        ));
    }
    let timeout = match p.opt(1) {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => Some(
            s.strip_prefix("0x")
                .map_or_else(|| crate::types::dec_u64(s), crate::types::hex_u64)
                .ok_or_else(|| RpcError::invalid_params("invalid argument 1: not a uint64"))?,
        ),
        Some(_) => return Err(RpcError::invalid_params("invalid argument 1: not a uint64")),
    };
    let timeout = match timeout.filter(|t| *t > 0) {
        Some(ms) => std::time::Duration::from_millis(ms).min(c.limits.tx_sync_max_timeout),
        None => c.limits.tx_sync_default_timeout,
    };
    let _slot = c
        .hub
        .sync_slot(c.limits.tx_sync_waiters)
        .ok_or_else(|| RpcError::limit(Value::String("too many waiting requests".into())))?;
    // taken before the submit: a block published in between still wakes the first wait
    let mut seen = c.hub.ticks();
    let hash_hex = send_raw(c, p)?;
    let hash: B256 = hash_hex
        .as_str()
        .and_then(|h| h.parse().ok())
        .ok_or_else(|| RpcError::internal("pool returned no hash"))?;
    wait_receipt(
        timeout,
        TX_DROP_GRACE,
        c.cancel,
        hash,
        || receipt_of(c, hash),
        || c.be.pool.transaction(hash).is_some(),
        |d| seen = c.hub.wait_block(seen, d),
    )
}

/// How long a transaction may be missing from the pool, with no receipt, before the wait ends
/// with error 5. A block that includes it reaches the chain and the pool in two steps; this covers
/// the gap.
const TX_DROP_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// The longest single sleep of the wait: a missed block event costs at most this.
const SYNC_SLICE: std::time::Duration = std::time::Duration::from_millis(250);

/// Waits until `receipt` is not `null`, the request is cancelled, `timeout` passes (geth's error 4
/// with `hash` as data) or the transaction has been out of the pool for `grace` with no receipt
/// (error 5, same data: the pool dropped it). `sleep` blocks for at most the given time, or until
/// the next block.
fn wait_receipt(
    timeout: std::time::Duration,
    grace: std::time::Duration,
    cancel: &std::sync::atomic::AtomicBool,
    hash: B256,
    mut receipt: impl FnMut() -> R,
    mut pooled: impl FnMut() -> bool,
    mut sleep: impl FnMut(std::time::Duration),
) -> R {
    let until = std::time::Instant::now() + timeout;
    let mut gone: Option<std::time::Instant> = None;
    loop {
        let r = receipt()?;
        if !r.is_null() {
            return Ok(r);
        }
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let now = std::time::Instant::now();
        if now >= until {
            return Err(RpcError {
                code: 4,
                message: format!(
                    "The transaction was added to the transaction pool but wasn't processed in {timeout:?}"
                ),
                data: Some(Value::String(format!("{hash:#x}"))),
            });
        }
        if pooled() {
            gone = None;
        } else if now.duration_since(*gone.get_or_insert(now)) >= grace {
            return Err(RpcError {
                code: 5,
                message: "The transaction was added to the transaction pool but was dropped from it before a block included it".into(),
                data: Some(Value::String(format!("{hash:#x}"))),
            });
        }
        sleep((until - now).min(SYNC_SLICE));
    }
}

/// geth `internal/ethapi/api.go` `SubmitTransaction`: a legacy transaction signed without a chain ID
/// (v = 27/28) can be replayed on any chain, so RPC refuses it unless the operator opted in
/// (`--rpc.allow-unprotected-txs`). Typed transactions always carry their chain ID, and one signed for
/// another chain fails to decode here and is refused by the pool.
pub(crate) fn check_protected(t: &xone_executor::tx::Tx, allow: bool) -> Result<(), RpcError> {
    if allow || t.chain_id.is_some() {
        return Ok(());
    }
    Err(RpcError::server(
        "only replay-protected (EIP-155) transactions allowed over RPC",
    ))
}

/// The `--rpc.txfeecap` for a transaction to `to`: none for a call to the PQ role-key
/// registry or the v0.5 `PQRegistry` on a chain that has it (one `register` is about 7.1M gas, about 4.5 XDC at 625 gwei),
/// the configured cap for every other transaction.
pub(crate) fn fee_cap_for(to: Option<Address>, pq_devnet: bool, cap: f64) -> f64 {
    let registry = to == Some(xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS)
        || to == Some(xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS);
    if registry && pq_devnet {
        0.0
    } else {
        cap
    }
}

/// geth `internal/ethapi/api.go` `checkTxFee`: `gasPrice * gas` in ether (the fee cap for a type 2
/// transaction) above `cap` is refused; a `cap` of 0 is no cap.
pub(crate) fn check_tx_fee(
    gas_price: U256,
    gas: u64,
    cap: f64,
    unit: &str,
) -> Result<(), RpcError> {
    if cap == 0.0 {
        return Ok(());
    }
    let wei = gas_price.saturating_mul(U256::from(gas));
    let fee = wei.to_string().parse::<f64>().unwrap_or(f64::INFINITY) / 1e18;
    if fee > cap {
        return Err(RpcError::server(format!(
            "tx fee ({fee:.2} {unit}) exceeds the configured cap ({cap:.2} {unit})"
        )));
    }
    Ok(())
}

fn resolve_block_hash(c: &Ctx, p: &Params) -> Result<Option<alloy_primitives::B256>, RpcError> {
    let r = p.block_ref_or_latest(0)?;
    match r {
        BlockRef::Pending => Ok(c.be.chain.pending_block()?.map(|b| b.hash)),
        BlockRef::Number(n) => Ok(c.be.chain.hash_by_number(n)),
        BlockRef::Hash(h) | BlockRef::CanonicalHash(h) => {
            if matches!(r, BlockRef::CanonicalHash(_)) {
                let Some(header) = c.be.chain.header(h) else {
                    return Ok(None);
                };
                if c.be.chain.hash_by_number(header.number) != Some(h) {
                    return Err(crate::types::not_canonical());
                }
            }
            Ok(Some(h))
        }
    }
}

/// `eth_getBlockAccessList`: JSON access list of a block, or null if pre-fork or unknown.
/// The list is recomputed and checked against the header hash; a mismatch is refused.
fn get_block_access_list(c: &Ctx, p: &Params) -> R {
    let Some(h) = resolve_block_hash(c, p)? else {
        return Ok(Value::Null);
    };
    match c.be.state.block_access_list(h, c.cancel)? {
        Some((_hash, _raw, js)) => Ok(js),
        None => Ok(Value::Null),
    }
}

/// `eth_getRawBlockAccessList`: 0x-prefixed RLP of the same list, or null.
fn get_raw_block_access_list(c: &Ctx, p: &Params) -> R {
    let Some(h) = resolve_block_hash(c, p)? else {
        return Ok(Value::Null);
    };
    match c.be.state.block_access_list(h, c.cancel)? {
        Some((_hash, raw, _js)) => Ok(Value::String(format!("{raw:#x}"))),
        None => Ok(Value::Null),
    }
}

/// The blocks of a log query: the canonical number (`None` for a `blockHash` query) and hash.
pub(crate) type LogBlocks = Vec<(Option<u64>, B256)>;

/// geth-XDC `invalidParamsErr("exceed maximum block range %d", limit)` (`eth/filters/filter.go`):
/// the span `to - from` may equal the limit; the default limit is 10,000 (v1.17.10-xdc.26).
pub(crate) fn range_limit(limit: u64) -> RpcError {
    RpcError::invalid_params(format!("exceed maximum block range {limit}"))
}

/// The blocks an `eth_getLogs` filter `o` names, with the range checks and limits of
/// `eth_getLogs`, and the chain view they were pinned in (also `overlay_getLogs`).
pub(crate) fn log_blocks(
    c: &Ctx,
    o: &serde_json::Map<String, Value>,
    filter: &LogFilter,
) -> Result<(crate::api::ChainView, LogBlocks), RpcError> {
    // Range queries pin the canonical index and store generation as one view, so a
    // reorg or prune between consecutive number reads cannot mix branches. A `blockHash`
    // query names its block and has no range to pin.
    let tip = c.be.chain.chain_view(None);
    let blocks: Vec<(Option<u64>, B256)> = if o.get("blockHash").is_some_and(|v| !v.is_null()) {
        let h = o
            .get("blockHash")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("invalid blockHash"))?;
        let bh = crate::types::parse_hash(h)?;
        let header =
            c.be.chain
                .header(bh)
                .ok_or_else(|| RpcError::server("unknown block"))?;
        // The same retention refusal as a range query, never an empty list.
        c.be.chain
            .history_logs_filtered(header.number, header.number, &filter.addresses)?;
        c.methods.logs_range(1);
        vec![(None, bh)]
    } else {
        // Same type and pending checks as the polling-filter path.
        crate::filters::bound(o, "fromBlock")?;
        crate::filters::bound(o, "toBlock")?;
        let earliest = c.be.chain.earliest();
        let end = |k: &str, d: u64, fin: Option<u64>, safe: Option<u64>| match o
            .get(k)
            .and_then(Value::as_str)
        {
            None => Ok(d),
            Some(s) => resolve_tag(s, d, fin, safe, earliest),
        };
        let (from, to) = (
            end("fromBlock", tip.head.0, tip.finalized, tip.safe)?,
            end("toBlock", tip.head.0, tip.finalized, tip.safe)?,
        );
        // the span as asked, before any limit refuses it: wide scans show even when refused
        c.methods
            .logs_range(to.saturating_sub(from).saturating_add(1));
        // geth-XDC eth/filters/filter.go:148-150 refuses an over-wide range before
        // filter.go:233 checks the head, so a huge `toBlock` reports the range limit.
        // Under `ethereum_rules` the head check comes first (Hive rpc-compat).
        if !c.be.chain.spec().ethereum_rules
            && c.limits.logs_blocks != 0
            && to.saturating_sub(from) > c.limits.logs_blocks
        {
            return Err(range_limit(c.limits.logs_blocks));
        }
        if from > tip.head.0 || to > tip.head.0 {
            return Err(RpcError::invalid_params(
                "block range extends beyond current head block",
            ));
        }
        if from > to {
            return Err(RpcError::invalid_params("invalid block range params"));
        }
        if c.limits.logs_blocks != 0 && to - from > c.limits.logs_blocks {
            return Err(range_limit(c.limits.logs_blocks));
        }
        c.be.chain
            .history_logs_filtered(from, to, &filter.addresses)?;
        let view = c.be.chain.chain_view(Some((from, to.min(tip.head.0))));
        let want = to.min(view.head.0).saturating_sub(from).saturating_add(1);
        if from <= view.head.0 && u64::try_from(view.hashes.len()) != Ok(want) {
            let missing = (from..=to.min(view.head.0))
                .find(|n| !view.hashes.iter().any(|(bn, _)| bn == n))
                .unwrap_or(from);
            return Err(incomplete(missing, "canonical hash"));
        }
        view.hashes.into_iter().map(|(n, h)| (Some(n), h)).collect()
    };
    Ok((tip, blocks))
}

pub(crate) fn get_logs(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    let filter = LogFilter::parse_with(o, c.limits.log_query_limit)
        .map_err(|e| crate::types::arg_err(0, e))?;
    let (_, blocks) = log_blocks(c, o, &filter)?;
    // when the log index covers a block, only candidate blocks are loaded.
    // Uncovered retained blocks still take the bloom/receipt path. Missing coverage
    // is never treated as "no matches".
    let skip = {
        let useful = !filter.addresses.is_empty() || filter.topics.iter().any(|t| !t.is_empty());
        let lo = blocks.iter().find_map(|(n, _)| *n);
        let hi = blocks.iter().rev().find_map(|(n, _)| *n);
        if useful {
            if let (Some(lo), Some(hi)) = (lo, hi) {
                if let Some((cands, (cf, ct))) =
                    c.be.chain
                        .log_index_hint(lo, hi, &filter.addresses, &filter.topics)
                {
                    Some((cands.into_iter().collect::<BTreeSet<_>>(), cf, ct))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };
    // write each matching log as JSON into `buf` and never build a `Vec<Value>`.
    // A cancel, prune, reorg, or overflow mid-scan returns an error; the buffer is dropped
    // and no partial array is served (late-error contract).
    let mut buf = vec![b'['];
    let mut first = true;
    let mut n = 0usize;
    let spans: Vec<Option<u64>> = blocks.iter().map(|(n, _)| *n).collect();
    for (k, (at, bh)) in blocks.into_iter().enumerate() {
        if c.cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        if let (Some(n), Some((cands, cf, ct))) = (at, skip.as_ref()) {
            if n >= *cf && n <= *ct && !cands.contains(&n) {
                continue;
            }
        }
        if let Some(m) = at.filter(|m| c.be.chain.history(Class::Receipt, *m).is_err()) {
            // Below the receipt floor: `history_logs_filtered` let this query through, so only
            // kept addresses are named and the stash holds their receipts.
            let (Some(rows), Some(h)) = (c.be.chain.selective_receipts(bh), c.be.chain.header(bh))
            else {
                return Err(incomplete(m, "receipts"));
            };
            for r in &rows {
                let rc = xone_consensus::verify::Receipt::decode(&r.receipt)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                let l = Loc {
                    block: bh,
                    number: m,
                    time: h.timestamp,
                    index: r.tx_index,
                    base_fee: h.base_fee,
                    blob_base_fee: crate::json::loc_blob_fee(
                        c.be.chain.spec(),
                        h.timestamp,
                        h.excess_blob_gas,
                    ),
                };
                for (j, lg) in (0u64..).zip(&rc.logs) {
                    if filter.matches(lg.address, lg.data.topics()) {
                        if !first {
                            buf.push(b',');
                        }
                        first = false;
                        crate::json::write_log_json(
                            &mut buf,
                            lg,
                            &l,
                            r.tx_hash,
                            r.tx_index,
                            crate::json::log_index(
                                c.be.chain.spec(),
                                h.timestamp,
                                r.log_offset + j,
                                j,
                            ),
                            false,
                        );
                        n += 1;
                    }
                }
            }
            if c.limits.logs_results != 0 && n > c.limits.logs_results {
                return Err(logs_overflow(c.limits.logs_results, &spans, k));
            }
            continue;
        }
        let missing = || match at {
            Some(n) => incomplete(n, "block"),
            None => RpcError::server("unknown block"),
        };
        // The header bloom rules out a block before its body or receipts are read or decoded.
        let bloom = c.be.chain.header(bh).ok_or_else(missing)?.bloom;
        if !filter.may_match(&bloom) {
            continue;
        }
        let b = c.be.chain.block(bh).ok_or_else(missing)?;
        let rc = match c.receipts_of(bh, || incomplete(b.header.number, "receipts")) {
            Ok(rc) => rc,
            // A block without transactions has no receipts to lose: its empty list is complete.
            Err(_) if b.txs.is_empty() => Default::default(),
            Err(e) => return Err(e),
        };
        // The store generation moves on every commit, so it cannot tell a reorg from a new head.
        // A pinned block that is no longer canonical at its number is a reorg: the client retries.
        if at.is_some_and(|n| c.be.chain.hash_by_number(n) != Some(bh)) {
            return Err(chain_changed());
        }
        let _ = at;
        if rc.len() != b.txs.len() {
            return Err(incomplete(b.header.number, "receipts"));
        }
        let mut idx = 0u64;
        for (i, r) in rc.iter().enumerate() {
            let l = loc(c.be.chain.spec(), &b, i);
            // `rc.len() == b.txs.len()` above; the hash is taken only for a matching log.
            let mut tx = None;
            for (j, lg) in r.logs.iter().enumerate() {
                if filter.matches(lg.address, lg.data.topics()) {
                    if !first {
                        buf.push(b',');
                    }
                    first = false;
                    let tx = *tx.get_or_insert_with(|| keccak256(&b.txs[i]));
                    let at = crate::json::log_index(
                        c.be.chain.spec(),
                        l.time,
                        idx,
                        u64::try_from(j).unwrap_or(u64::MAX),
                    );
                    crate::json::write_log_json(&mut buf, lg, &l, tx, l.index, at, false);
                    n += 1;
                }
                idx += 1;
            }
        }
        if c.limits.logs_results != 0 && n > c.limits.logs_results {
            return Err(logs_overflow(c.limits.logs_results, &spans, k));
        }
        if buf.len() > c.limits.response_bytes {
            return Err(RpcError::new(-32003, "response too large"));
        }
    }
    buf.push(b']');
    c.set_raw_result(buf);
    Ok(Value::Array(Vec::new()))
}

/// The length `{"logs":[..],"receiptProofs":[..]}` packs to, from the summed packed length
/// `items` of its `logs` and `proofs` entries: a running count instead of packing the whole
/// result again after each block.
fn packed_logs_with_proof_len(items: usize, logs: usize, proofs: usize) -> usize {
    r#"{"logs":[],"receiptProofs":[]}"#.len()
        + items
        + logs.saturating_sub(1)
        + proofs.saturating_sub(1)
}

/// `eth_getLogsWithProof`: the same filter and limits as `eth_getLogs`, plus a receipt
/// inclusion proof for each receipt that contributed a log. A missing or mismatched proof is an
/// error; a partial list is never served.
pub(crate) fn get_logs_with_proof(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    let filter = LogFilter::parse_with(o, c.limits.log_query_limit)
        .map_err(|e| crate::types::arg_err(0, e))?;
    let (_, blocks) = log_blocks(c, o, &filter)?;
    let skip = {
        let useful = !filter.addresses.is_empty() || filter.topics.iter().any(|t| !t.is_empty());
        let lo = blocks.iter().find_map(|(n, _)| *n);
        let hi = blocks.iter().rev().find_map(|(n, _)| *n);
        if useful {
            if let (Some(lo), Some(hi)) = (lo, hi) {
                if let Some((cands, (cf, ct))) =
                    c.be.chain
                        .log_index_hint(lo, hi, &filter.addresses, &filter.topics)
                {
                    Some((cands.into_iter().collect::<BTreeSet<_>>(), cf, ct))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };
    let mut logs = Vec::new();
    let mut proofs = Vec::new();
    let mut proven: BTreeSet<(B256, usize)> = BTreeSet::new();
    let mut bytes = 0usize;
    let json_len = |v: &Value| {
        serde_json::to_vec(v)
            .map(|b| b.len())
            .map_err(|e| RpcError::internal(e.to_string()))
    };
    let spans: Vec<Option<u64>> = blocks.iter().map(|(n, _)| *n).collect();
    for (k, (at, bh)) in blocks.into_iter().enumerate() {
        if c.cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        if let (Some(n), Some((cands, cf, ct))) = (at, skip.as_ref()) {
            if n >= *cf && n <= *ct && !cands.contains(&n) {
                continue;
            }
        }
        let Some(b) = c.be.chain.block(bh) else {
            return Err(match at {
                Some(n) => incomplete(n, "block"),
                None => RpcError::server("unknown block"),
            });
        };
        if !filter.may_match(&b.header.bloom) {
            continue;
        }
        let raw = match c.be.chain.receipts(bh) {
            Some(r) => r,
            None if b.txs.is_empty() => Vec::new(),
            None => {
                return Err(match at {
                    Some(n) => incomplete(n, "receipts"),
                    None => RpcError::server("complete proof data is unavailable"),
                });
            }
        };
        if at.is_some_and(|n| c.be.chain.hash_by_number(n) != Some(bh)) {
            return Err(chain_changed());
        }
        if raw.len() != b.txs.len() {
            return Err(match at {
                Some(n) => incomplete(n, "receipts"),
                None => RpcError::server("complete proof data is unavailable"),
            });
        }
        let rc = if raw.is_empty() {
            Vec::new()
        } else {
            crate::json::decode_receipts(&raw)?
        };
        let mut idx = 0u64;
        let mut hits = Vec::new();
        for (i, r) in rc.iter().enumerate() {
            let l = loc(c.be.chain.spec(), &b, i);
            let tx = b
                .txs
                .get(i)
                .map(|t| xone_executor::tx::tx_hash(t))
                .ok_or_else(|| RpcError::internal("receipt without transaction"))?;
            let mut hit = false;
            for (j, lg) in r.logs.iter().enumerate() {
                if filter.matches(lg.address, lg.data.topics()) {
                    let at = crate::json::log_index(
                        c.be.chain.spec(),
                        l.time,
                        idx,
                        u64::try_from(j).unwrap_or(u64::MAX),
                    );
                    let v = log_json(lg, &l, tx, l.index, at, false);
                    bytes += json_len(&v)?;
                    logs.push(v);
                    hit = true;
                }
                idx += 1;
            }
            if hit && proven.insert((bh, i)) {
                hits.push((i, tx));
            }
        }
        // one build of the block's tries for all its hits
        if !hits.is_empty() {
            for v in crate::proof::receipt_inclusion_proofs(
                bh,
                b.header.number,
                &b.txs,
                &raw,
                &hits,
                b.header.tx_root,
                b.header.receipt_root,
            )? {
                bytes += json_len(&v)?;
                proofs.push(v);
            }
        }
        if c.limits.logs_results != 0 && logs.len() > c.limits.logs_results {
            return Err(logs_overflow(c.limits.logs_results, &spans, k));
        }
        if packed_logs_with_proof_len(bytes, logs.len(), proofs.len()) > c.limits.response_bytes {
            return Err(RpcError::new(-32003, "response too large"));
        }
    }
    Ok(json!({"logs": logs, "receiptProofs": proofs}))
}

/// The error for a log query whose result passed `limit` while scanning block index `k` of `spans`
/// (the canonical block numbers, `None` for a query by block hash). The request still fails; `data`
/// says what the client can do. When blocks before `k` are all numbered, they were scanned
/// completely and stayed within the limit, so `retryFrom..=retryTo` is a safe nonempty subrange; the
/// rest starts at `nextFrom`. When `k` is the first block (or the query names one block hash) the
/// block alone is over the limit: `unsplittable` is true and no range is offered.
/// The hint is valid for the canonical chain as scanned; after a reorg the client retries the whole
/// query.
pub(crate) fn logs_overflow(limit: usize, spans: &[Option<u64>], k: usize) -> RpcError {
    let mut e = RpcError::server(format!("query returned more than {limit} results"));
    let hex = |n: u64| Value::String(format!("{n:#x}"));
    let done: Option<(u64, u64)> = match (
        spans.first().copied().flatten(),
        k.checked_sub(1)
            .and_then(|i| spans.get(i).copied().flatten()),
    ) {
        (Some(a), Some(b)) if a <= b => Some((a, b)),
        _ => None,
    };
    e.data = Some(match (done, spans.get(k).copied().flatten()) {
        (Some((a, b)), _) => {
            let mut d = serde_json::json!({"limit": limit, "retryFrom": hex(a), "retryTo": hex(b), "unsplittable": false});
            if let Some(n) = b.checked_add(1) {
                d["nextFrom"] = hex(n);
            }
            d
        }
        (None, at) => {
            let mut d = serde_json::json!({"limit": limit, "unsplittable": true});
            if let Some(n) = at {
                d["block"] = hex(n);
            }
            d
        }
    });
    e
}

/// `eth_getLogs` could not read `what` of canonical block `n`: a partial list would look complete,
/// so the query is refused.
fn incomplete(n: u64, what: &str) -> RpcError {
    RpcError::server(format!(
        "{what} of canonical block {n} is not available; the log query is incomplete"
    ))
}

/// Default / caps for `eth_gasPriceHistogram`.
const HISTOGRAM_DEFAULT_BLOCKS: u64 = 20;
const HISTOGRAM_MAX_BLOCKS: u64 = 1024;
const HISTOGRAM_DEFAULT_BUCKETS: usize = 10;
const HISTOGRAM_MAX_BUCKETS: usize = 128;

fn parse_count(p: &Params, i: usize, default: u64) -> Result<u64, RpcError> {
    let bad = || RpcError::invalid_params(format!("invalid argument {i}: invalid count"));
    match p.opt(i) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::String(s)) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) => crate::types::hex_u64(h).ok_or_else(bad),
            None => crate::types::dec_u64(s).ok_or_else(bad),
        },
        Some(Value::Number(n)) => n.as_u64().ok_or_else(bad),
        Some(_) => Err(bad()),
    }
}

/// Equal-width histogram of `prices`. Bounds have one more entry than `counts`.
fn price_histogram(
    mut prices: Vec<U256>,
    buckets: usize,
) -> Result<(Vec<U256>, Vec<u64>), RpcError> {
    if prices.is_empty() {
        return Err(RpcError::server(
            "insufficient data for a gas price histogram",
        ));
    }
    if buckets == 0 || buckets > HISTOGRAM_MAX_BUCKETS {
        return Err(RpcError::invalid_params(format!(
            "bucket count must be 1 to {HISTOGRAM_MAX_BUCKETS}"
        )));
    }
    prices.sort();
    let min = prices[0];
    let max = *prices.last().unwrap_or(&min);
    let span = max.saturating_sub(min);
    if span.is_zero() || buckets == 1 {
        return Ok((
            vec![min, max],
            vec![u64::try_from(prices.len()).unwrap_or(u64::MAX)],
        ));
    }
    let width = span / U256::from(u64::try_from(buckets).unwrap_or(u64::MAX));
    if width.is_zero() {
        return Ok((
            vec![min, max],
            vec![u64::try_from(prices.len()).unwrap_or(u64::MAX)],
        ));
    }
    let mut bounds = vec![min];
    for i in 1..buckets {
        bounds.push(min + width * U256::from(u64::try_from(i).unwrap_or(u64::MAX)));
    }
    bounds.push(max);
    let mut counts = vec![0u64; buckets];
    for p in &prices {
        let mut idx = buckets - 1;
        for i in 0..buckets - 1 {
            if *p < bounds[i + 1] {
                idx = i;
                break;
            }
        }
        counts[idx] += 1;
    }
    Ok((bounds, counts))
}

/// Effective gas price paid per gas: the fee cap on a legacy transaction, otherwise
/// `min(fee cap, base fee + tip)`.
fn effective_gas_price(fee_cap: U256, tip_cap: Option<U256>, base: U256) -> U256 {
    match tip_cap {
        None => fee_cap,
        Some(tip) => fee_cap.min(base.saturating_add(tip)),
    }
}

/// Effective per-gas price paid by a decoded transaction in a block with `base` and `blob_price`.
/// For an EIP-8141 frame transaction, uses `FrameTx::fees` rather than the total `max_fee` field.
fn tx_effective_price(t: &xone_executor::tx::Tx, base: U256, blob_price: U256) -> U256 {
    if let Some(f) = &t.frame {
        return f
            .fees(f.max_gas(), base, blob_price)
            .map(|fees| fees.price)
            .unwrap_or(base);
    }
    effective_gas_price(t.gas_price, t.priority_fee, base)
}

/// Effective per-gas tip paid by a decoded transaction in a block with `base` and `blob_price`.
/// For an EIP-8141 frame transaction, derives the per-gas tip from `FrameTx::fees` so a high
/// nominal `max_priority_fee` with `max_fee == max_gas * base` samples as a zero tip.
fn tx_effective_tip(t: &xone_executor::tx::Tx, base: Option<U256>, blob_price: U256) -> U256 {
    if let Some(f) = &t.frame {
        let b = base.unwrap_or(U256::ZERO);
        return f
            .fees(f.max_gas(), b, blob_price)
            .map(|fees| fees.price.saturating_sub(b))
            .unwrap_or(U256::ZERO);
    }
    effective_tip(t.gas_price, t.priority_fee.unwrap_or(t.gas_price), base)
}

fn gas_price_histogram(c: &Ctx, p: &Params) -> R {
    let count = parse_count(p, 0, HISTOGRAM_DEFAULT_BLOCKS)?.clamp(1, HISTOGRAM_MAX_BLOCKS);
    let (head, _) = c.be.chain.head();
    let last = match p.opt(1) {
        None | Some(Value::Null) => head,
        Some(_) => p.number_or_latest(1)?,
    };
    if last > head {
        return Err(RpcError::server(format!(
            "request beyond head block: requested {last}, head {head}"
        )));
    }
    let buckets = usize::try_from(parse_count(
        p,
        2,
        u64::try_from(HISTOGRAM_DEFAULT_BUCKETS).unwrap_or(u64::MAX),
    )?)
    .unwrap_or(HISTOGRAM_DEFAULT_BUCKETS);
    let count = count.min(last + 1);
    let first = last + 1 - count;
    let id = c.be.chain.spec().chain_id;
    let mut prices = Vec::new();
    let mut skipped_special = 0u64;
    let mut sampled = 0u64;
    for n in first..=last {
        let Some(b) = block_of(c, BlockRef::Number(n))? else {
            continue;
        };
        sampled += 1;
        let base = b.header.base_fee.unwrap_or(U256::ZERO);
        let blob_price = U256::from(
            crate::json::loc_blob_fee(
                c.be.chain.spec(),
                b.header.timestamp,
                b.header.excess_blob_gas,
            )
            .unwrap_or(0),
        );
        for raw in &b.txs {
            let t = xone_executor::tx::decode_stored(raw, id, None)
                .map_err(|e| RpcError::internal(e.to_string()))?;
            let price = tx_effective_price(&t, base, blob_price);
            if price < U256::from(2) {
                skipped_special += 1;
                continue;
            }
            if t.from == b.header.coinbase {
                continue;
            }
            prices.push(price);
        }
    }
    let (bounds, counts) = price_histogram(prices, buckets)?;
    Ok(json!({
        "bucketBounds": bounds.iter().copied().map(qu).collect::<Vec<_>>(),
        "counts": counts,
        "oldestBlock": q(first),
        "sampledBlocks": q(sampled),
        "skippedSpecial": q(skipped_special),
    }))
}

/// `eth_feeHistory` (geth `eth/gasprice/feehistory.go`): `baseFeePerGas` has one more entry than the
/// range, the last being the next block's base fee, which xOne does not predict: it repeats the
/// last block's value (ponytail: exact next-block base fee when the fee rules are exposed).
/// geth `maxHeaderHistory` and `maxBlockHistory` defaults (`eth/ethconfig/config.go`).
const FEE_HISTORY_MAX_BLOCKS: u64 = 1024;
/// geth `maxQueryLimit`, `eth/gasprice/feehistory.go:47`.
const FEE_HISTORY_MAX_PERCENTILES: usize = 100;

/// geth `float64(x)`.
#[allow(clippy::as_conversions)] // geth's own float arithmetic, reproduced
fn f64_of(x: u64) -> f64 {
    x as f64
}

/// geth `uint64(f)` for a finite, non-negative `f` (truncation).
#[allow(clippy::as_conversions)] // geth's own float arithmetic, reproduced
fn u64_of(f: f64) -> u64 {
    f as u64
}

/// geth `EffectiveGasTip` (`core/types/transaction.go:384-415`): the tip cap without a base fee;
/// below the base fee the fee cap itself (geth leaves `dst` at the cap on `ErrGasFeeCapTooLow`);
/// else `min(tip cap, fee cap - base fee)`.
fn effective_tip(cap: U256, tip: U256, base: Option<U256>) -> U256 {
    match base {
        None => tip,
        Some(b) if cap < b => cap,
        Some(b) => tip.min(cap - b),
    }
}

/// geth `processBlock` reward row (`eth/gasprice/feehistory.go:116-150`): `(tip, gas used)` per
/// transaction, sorted stably by tip, walked against `gasUsed * p / 100` of the block.
fn reward_row(block_gas_used: u64, mut txs: Vec<(U256, u64)>, pct: &[f64]) -> Vec<Value> {
    if txs.is_empty() {
        return pct.iter().map(|_| q(0)).collect();
    }
    txs.sort_by_key(|a| a.0);
    let mut idx = 0usize;
    let mut sum = txs.first().map_or(0, |t| t.1);
    pct.iter()
        .map(|p| {
            let threshold = u64_of(f64_of(block_gas_used) * p / 100.0);
            while sum < threshold && idx + 1 < txs.len() {
                idx += 1;
                sum = sum.saturating_add(txs.get(idx).map_or(0, |t| t.1));
            }
            qu(txs.get(idx).map_or(U256::ZERO, |t| t.0))
        })
        .collect()
}

/// geth `eth_feeHistory` (`internal/ethapi/api.go:107-142`, `eth/gasprice/feehistory.go:239-361`).
/// The effective tip and gas used of each transaction of block `b`: from the cache by
/// block hash, else from its receipts and transactions, then cached. A block whose receipts are
/// pruned or missing is an error, not a guess.
fn fee_rows(
    c: &Ctx,
    b: &BlockView,
    base: Option<U256>,
) -> Result<crate::fee_cache::Rows, RpcError> {
    let n = b.header.number;
    let lock = || {
        c.fee_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if b.txs.is_empty() {
        return Ok(std::sync::Arc::new(Vec::new()));
    }
    if let Some(r) = lock().get(&b.hash) {
        return Ok(r);
    }
    let spec = c.be.chain.spec();
    // the percentiles need every receipt: an unavailable one is an error, not a guess
    c.be.chain.history(Class::Receipt, n)?;
    let rc = c.receipts_of(b.hash, || {
        RpcError::server(format!("receipts of block {n} not found"))
    })?;
    if rc.len() != b.txs.len() {
        return Err(RpcError::server(format!(
            "receipts of block {n} do not match its transactions"
        )));
    }
    let blob_price = U256::from(
        crate::json::loc_blob_fee(spec, b.header.timestamp, b.header.excess_blob_gas).unwrap_or(0),
    );
    let mut txs: Vec<(U256, u64)> = Vec::with_capacity(b.txs.len());
    let mut prev = 0u64;
    for (t, r) in b.txs.iter().zip(rc.iter()) {
        let tx = xone_executor::tx::decode_stored(t, spec.chain_id, None)
            .map_err(|e| RpcError::internal(e.to_string()))?;
        let used = crate::json::tx_gas_of_receipt(
            spec,
            n,
            b.header.timestamp,
            r.cumulative_gas_used,
            prev,
        )?;
        prev = r.cumulative_gas_used;
        txs.push((tx_effective_tip(&tx, base, blob_price), used));
    }
    let rows = std::sync::Arc::new(txs);
    lock().put(b.hash, rows.clone());
    Ok(rows)
}

fn fee_history(c: &Ctx, p: &Params) -> R {
    // geth `math.HexOrDecimal64`: a hex or decimal string, or a JSON number
    let bad = || RpcError::invalid_params("invalid argument 0: invalid block count");
    let count = match p.opt(0) {
        Some(Value::String(s)) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) if crate::types::all_hex(h) => u64::from_str_radix(h, 16).map_err(|_| bad())?,
            Some(_) => return Err(bad()),
            None if crate::types::all_hex(s) => s.parse::<u64>().map_err(|_| bad())?,
            None => return Err(bad()),
        },
        Some(Value::Number(n)) => n.as_u64().ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    let pct: Vec<f64> = match p.opt(2) {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_f64()
                    .ok_or_else(|| RpcError::invalid_params("invalid reward percentile"))
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(RpcError::invalid_params("invalid reward percentiles")),
    };
    if count == 0 {
        return Ok(json!({"oldestBlock": q(0), "gasUsedRatio": null}));
    }
    if pct.len() > FEE_HISTORY_MAX_PERCENTILES {
        return Err(RpcError::server(format!(
            "invalid reward percentile: over the query limit {FEE_HISTORY_MAX_PERCENTILES}"
        )));
    }
    for (i, v) in pct.iter().enumerate() {
        if !(0.0..=100.0).contains(v) {
            return Err(RpcError::server(format!(
                "invalid reward percentile: {v:.6}"
            )));
        }
        if let Some(prev) = i.checked_sub(1).and_then(|j| pct.get(j)) {
            if v <= prev {
                return Err(RpcError::server(format!(
                    "invalid reward percentile: #{}:{prev:.6} >= #{i}:{v:.6}",
                    i - 1
                )));
            }
        }
    }
    let tip = c.be.chain.chain_view(None);
    let head = tip.head.0;
    let last = p.number_or_latest(1)?;
    if last > head {
        return Err(RpcError::server(format!(
            "request beyond head block: requested {last}, head {head}"
        )));
    }
    let count = count.min(FEE_HISTORY_MAX_BLOCKS).min(last + 1);
    let first = last + 1 - count;
    let view = c.be.chain.chain_view(Some((first, last)));
    if u64::try_from(view.hashes.len()) != Ok(last.saturating_sub(first).saturating_add(1)) {
        return Err(no_header());
    }
    let spec = c.be.chain.spec();
    let (mut fees, mut ratio, mut rewards) = (vec![], vec![], vec![]);
    // Ethereum rules: EIP-1559 next fee and the EIP-4844/7840 blob columns.
    let (mut blob_fees, mut blob_ratio) = (vec![], vec![]);
    let mut next_fee = q(0);
    let mut blob_fees_next = q(0);
    for (n, h) in &view.hashes {
        let n = *n;
        if c.be.chain.hash_by_number(n) != Some(*h) {
            return Err(chain_changed());
        }
        let b = block_of(c, BlockRef::Hash(*h))?.ok_or_else(no_header)?;
        let base = b.header.base_fee;
        fees.push(qu(base.unwrap_or(U256::ZERO)));
        // geth: `CalcBaseFee` of the child when London is active there; on XDC the tier of n + 1
        next_fee = if spec.ethereum_rules {
            let (fee, blob, used) = eth_fee_columns(spec, &b.header);
            blob_fees.push(q(blob.0));
            blob_ratio.push(json!(used));
            blob_fees_next = q(blob.1);
            fee
        } else if spec.london.is_active(n + 1) {
            q(xone_evm::basefee::xdc_base_fee_for_block(spec, n + 1))
        } else {
            q(0)
        };
        ratio.push(json!(if b.header.gas_limit == 0 {
            0.0
        } else {
            f64_of(b.header.gas_used) / f64_of(b.header.gas_limit)
        }));
        if pct.is_empty() {
            continue;
        }
        let txs = fee_rows(c, &b, base)?;
        rewards.push(Value::Array(reward_row(
            b.header.gas_used,
            txs.to_vec(),
            &pct,
        )));
    }
    fees.push(next_fee);
    // No blob transactions on XDC (geth skips blob fees `!config.IsXDC()`): zeros, the fee
    // series one longer.
    let mut m = if spec.ethereum_rules {
        blob_fees.push(blob_fees_next);
        json!({"oldestBlock": q(first), "baseFeePerGas": fees, "gasUsedRatio": ratio, "baseFeePerBlobGas": blob_fees, "blobGasUsedRatio": blob_ratio})
    } else {
        let zeros = vec![q(0); fees.len()];
        json!({"oldestBlock": q(first), "baseFeePerGas": fees, "gasUsedRatio": ratio, "baseFeePerBlobGas": zeros, "blobGasUsedRatio": vec![0; ratio.len()]})
    };
    if !pct.is_empty() {
        m["reward"] = Value::Array(rewards);
    }
    Ok(m)
}

#[cfg(test)]
mod logs_overflow_tests {
    use super::*;

    #[test]
    fn offers_only_completed_nonempty_ranges() {
        let spans = [Some(10), Some(11), Some(12)];
        let d = logs_overflow(5, &spans, 2).data.unwrap();
        assert_eq!(d["retryFrom"], "0xa");
        assert_eq!(d["retryTo"], "0xb");
        assert_eq!(d["nextFrom"], "0xc");
        assert_eq!(d["unsplittable"], false);
        let d = logs_overflow(5, &spans, 0).data.unwrap();
        assert_eq!(d["unsplittable"], true);
        assert_eq!(d["block"], "0xa");
        assert!(d.get("retryFrom").is_none());
        let d = logs_overflow(5, &[None], 0).data.unwrap();
        assert_eq!(d["unsplittable"], true);
        assert!(d.get("block").is_none());
        assert_eq!(
            logs_overflow(5, &spans, 1).message,
            "query returned more than 5 results"
        );
    }
}

#[cfg(test)]
mod fee_tests {
    use alloy_primitives::U256;
    #[test]
    fn tx_fee_cap_matches_geth() {
        // 1 XDC cap: 21000 gas at 50 gwei is fine, 1e6 gas at 2000 gwei (2 XDC) is not
        let g = |x: u128| U256::from(x);
        assert!(super::check_tx_fee(g(50_000_000_000), 21_000, 1.0, "ether").is_ok());
        let e = super::check_tx_fee(g(2_000_000_000_000), 1_000_000, 1.0, "ether").unwrap_err();
        assert_eq!(
            e.to_value()["message"],
            "tx fee (2.00 ether) exceeds the configured cap (1.00 ether)"
        );
        let xdc = super::check_tx_fee(g(2_000_000_000_000), 1_000_000, 1.0, "XDC").unwrap_err();
        assert_eq!(
            xdc.to_value()["message"],
            "tx fee (2.00 XDC) exceeds the configured cap (1.00 XDC)"
        );
        assert!(super::check_tx_fee(g(2_000_000_000_000), 1_000_000, 0.0, "ether").is_ok());
        assert!(super::check_tx_fee(g(u128::MAX), u64::MAX, 1e9, "ether").is_err());
        assert!(super::check_tx_fee(U256::MAX, u64::MAX, 1e9, "ether").is_err());
    }

    /// A `register` to the PQ role-key registry at 625 gwei passes the default 1 XDC cap
    /// on a PQ chain; a 5 XDC fee to another address, or to 0x...5051 on a chain without the
    /// registry, is still refused.
    #[test]
    fn pq_registry_calls_pass_the_fee_cap() {
        use alloy_primitives::{address, Address};
        let reg = Some(xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS);
        let gwei625 = U256::from(625_000_000_000u64);
        let cap = |to, pq| super::fee_cap_for(to, pq, 1.0);
        assert!(super::check_tx_fee(gwei625, 7_140_000, cap(reg, true), "XDC").is_ok());
        assert!(super::check_tx_fee(gwei625, 7_140_000, cap(reg, false), "XDC").is_err());
        let other: Option<Address> = Some(address!("00000000000000000000000000000000000000ff"));
        // 8,000,000 gas at 625 gwei = 5 XDC
        assert!(super::check_tx_fee(gwei625, 8_000_000, cap(other, true), "XDC").is_err());
        assert!(super::check_tx_fee(gwei625, 8_000_000, cap(None, true), "XDC").is_err());
    }

    #[test]
    fn unprotected_legacy_needs_an_explicit_opt_in() {
        let tx = |chain_id| xone_executor::tx::Tx {
            ty: 0,
            chain_id,
            nonce: 0,
            gas_price: U256::from(1),
            priority_fee: None,
            gas: 21_000,
            to: None,
            value: Default::default(),
            data: Default::default(),
            access_list: vec![],
            from: Default::default(),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        };
        let e = super::check_protected(&tx(None), false).unwrap_err();
        assert_eq!(
            e.to_value()["message"],
            "only replay-protected (EIP-155) transactions allowed over RPC"
        );
        assert!(super::check_protected(&tx(None), true).is_ok());
        assert!(super::check_protected(&tx(Some(50)), false).is_ok());
    }
}

#[cfg(test)]
mod fee_history_tests {
    use super::*;

    #[test]
    fn effective_tip_is_geths() {
        let g = |x: u64| U256::from(x);
        // no base fee: the tip cap
        assert_eq!(effective_tip(g(100), g(7), None), g(7));
        // under the base fee: geth leaves the fee cap
        assert_eq!(effective_tip(g(10), g(7), Some(g(12))), g(10));
        assert_eq!(effective_tip(g(100), g(7), Some(g(12))), g(7));
        assert_eq!(effective_tip(g(15), g(7), Some(g(12))), g(3));
    }

    #[test]
    fn reward_rows_use_full_gas_and_fractional_percentiles() {
        let g = |x: u64| U256::from(x);
        // gas values above u32: the threshold uses the whole number
        let big = 6_000_000_000u64;
        let txs = vec![(g(30), big), (g(10), big), (g(20), big)];
        let row = reward_row(3 * big, txs, &[0.0, 33.3, 33.4, 66.7, 100.0]);
        let want = [q(10), q(10), q(20), q(30), q(30)];
        assert_eq!(row, want);
        // an empty block: zeros
        assert_eq!(reward_row(0, vec![], &[10.0, 90.5]), [q(0), q(0)]);
        // geth's walk stops at the first tx whose running sum reaches the threshold
        let row = reward_row(100, vec![(g(1), 50), (g(2), 50)], &[49.9, 50.0, 50.9, 51.0]);
        // 50.9% of 100 truncates to 50, as geth's uint64(float64)
        assert_eq!(row, [q(1), q(1), q(1), q(2)]);
    }
}

/// geth `gasprice.Oracle.SuggestTipCap` with the full-node defaults (`ethconfig.FullNodeGPO`): the
/// three lowest effective tips of each of the last 20 blocks (up to 40 when blocks give one or none),
/// tips under 2 wei and the miner's own transactions skipped, an empty block counting as the last
/// price, the 60th percentile, capped at 500 gwei. The start price is `miner.gasprice` (1e6 wei).
/// ponytail: no per-head cache; recomputed per call (C2), cache it if it shows in profiles.
/// The base fee of the next block. Under `ethereum_rules` this is geth `CalcBaseFee`
/// (EIP-1559 from the parent's gas used). On XDC it is the fixed tier of `head + 1`.
/// EIP-1559 `INITIAL_BASE_FEE`: the first London block's base fee.
const INITIAL_BASE_FEE: u64 = 1_000_000_000;

/// `eth_feeHistory` on Ethereum rules, as geth `processBlock`: the child's EIP-1559 base fee,
/// this block's blob base fee and the child's (from `CalcExcessBlobGas`), and the blob gas ratio.
fn eth_fee_columns(
    spec: &xone_chainspec::ChainSpec,
    h: &xone_primitives::Header,
) -> (Value, (u64, u64), f64) {
    let child = h.number.saturating_add(1);
    let fee = if spec.london.is_active(child) || spec.is_eip1559(child) {
        q(h.base_fee.map_or(INITIAL_BASE_FEE, |b| {
            xone_evm::basefee::eip1559_next_base_fee(
                u64::try_from(b).unwrap_or(u64::MAX),
                h.gas_used,
                h.gas_limit,
            )
        }))
    } else {
        q(0)
    };
    let Some(p) = crate::json::blob_params(spec, h.timestamp, h.excess_blob_gas.is_some()) else {
        return (fee, (0, 0), 0.0);
    };
    let excess = h.excess_blob_gas.unwrap_or(0);
    let used = h.blob_gas_used.unwrap_or(0);
    let base = h
        .base_fee
        .map_or(0, |b| u64::try_from(b).unwrap_or(u64::MAX));
    let next = crate::json::next_excess_blob_gas(excess, used, base, &p);
    (
        fee,
        (
            crate::json::blob_base_fee_with(excess, &p),
            crate::json::blob_base_fee_with(next, &p),
        ),
        crate::json::blob_gas_used_ratio(used, &p),
    )
}

fn base_fee(c: &Ctx, _p: &Params) -> R {
    let (number, hash) = c.be.chain.head();
    let h =
        c.be.chain
            .header(hash)
            .ok_or_else(|| RpcError::server("header not found"))?;
    let spec = c.be.chain.spec();
    if spec.ethereum_rules {
        if !(spec.london.is_active(number.saturating_add(1))
            || spec.is_eip1559(number.saturating_add(1)))
        {
            return Ok(q(0));
        }
        let parent = h
            .base_fee
            .ok_or_else(|| RpcError::server("header is missing baseFee"))?;
        let parent = u64::try_from(parent).unwrap_or(u64::MAX);
        Ok(q(xone_evm::basefee::eip1559_next_base_fee(
            parent,
            h.gas_used,
            h.gas_limit,
        )))
    } else {
        Ok(q(xone_evm::basefee::xdc_base_fee_for_block(
            spec,
            number.saturating_add(1),
        )))
    }
}

fn blob_base_fee(c: &Ctx, _p: &Params) -> R {
    let (_, hash) = c.be.chain.head();
    let h =
        c.be.chain
            .header(hash)
            .ok_or_else(|| RpcError::server("header not found"))?;
    let excess = h
        .excess_blob_gas
        .ok_or_else(|| RpcError::server("header is missing excessBlobGas"))?;
    Ok(q(crate::json::blob_base_fee(
        c.be.chain.spec(),
        h.timestamp,
        excess,
    )))
}

pub(crate) fn tip_cap(c: &Ctx) -> Result<U256, RpcError> {
    let (_, head) = c.be.chain.head();
    cached_tip(c.tip_cache, head, |last| sample_tip(c, last))
}

/// geth `SuggestTipCap` start price (`miner.gasprice`, 1e6 wei): the stand-in for empty blocks
/// before any price was sampled.
const START_TIP: u64 = 1_000_000;

/// geth `Oracle.lastHead`/`lastPrice`: one sampling per head. A new head, a reorg
/// included, samples again from that head, so a block it displaced is never read; the price of
/// the previous head stands in for empty blocks, as geth's `lastPrice`.
fn cached_tip(
    cache: &std::sync::Mutex<Option<(B256, U256)>>,
    head: B256,
    sample: impl FnOnce(U256) -> Result<U256, RpcError>,
) -> Result<U256, RpcError> {
    let cached = *cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((h, price)) = cached {
        if h == head {
            return Ok(price);
        }
    }
    let price = sample(cached.map_or(U256::from(START_TIP), |(_, p)| p))?;
    *cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((head, price));
    Ok(price)
}

/// The samples of one block (geth `getBlockValues`): its 3 lowest effective tips, without tips
/// under the ignore price (2 wei by default: zero-fee special transactions) and without the
/// coinbase's own transactions.
fn block_tips(mut tips: Vec<(U256, Address)>, coinbase: Address, ignore: U256) -> Vec<U256> {
    tips.sort_by_key(|t| t.0);
    tips.into_iter()
        .filter(|(tip, from)| *tip >= ignore && *from != coinbase)
        .map(|t| t.0)
        .take(3)
        .collect()
}

/// geth `SuggestTipCap` from block `head` down: the samples of the last `o.blocks` blocks (up to
/// twice that when blocks give one sample or none, an empty block counting as `last`), the
/// `o.percentile` percentile, capped at `o.max_price` (defaults 20, 60, 500 gwei).
fn tip_from(
    head: u64,
    last: U256,
    o: &GasOracle,
    mut values: impl FnMut(u64) -> Result<Vec<U256>, RpcError>,
) -> Result<U256, RpcError> {
    let blocks = o.blocks.max(1);
    let mut number = head;
    let mut results = vec![];
    let mut exp = 0;
    let mut pending = std::collections::VecDeque::new();
    while exp < blocks && number > 0 {
        pending.push_back(number);
        exp += 1;
        number -= 1;
    }
    while let Some(n) = pending.pop_front() {
        exp -= 1;
        let mut v = values(n)?;
        if v.is_empty() {
            v = vec![last];
        }
        if v.len() == 1 && results.len() + 1 + exp < blocks * 2 && number > 0 {
            pending.push_back(number);
            exp += 1;
            number -= 1;
        }
        results.extend(v);
    }
    results.sort();
    let price = results
        .get(results.len().saturating_sub(1) * o.percentile.min(100) / 100)
        .copied()
        .unwrap_or(last);
    Ok(price.min(U256::from(o.max_price)))
}

#[cfg(test)]
#[cfg(test)]
mod histogram_tests {
    use super::*;

    fn w(n: u64) -> U256 {
        U256::from(n)
    }

    #[test]
    fn empty_prices_are_insufficient_data() {
        let e = price_histogram(vec![], 10).unwrap_err();
        assert!(e.message.contains("insufficient data"), "{e:?}");
    }

    #[test]
    fn equal_prices_collapse_to_one_bucket() {
        let (b, c) = price_histogram(vec![w(5), w(5), w(5)], 10).unwrap();
        assert_eq!(b, vec![w(5), w(5)]);
        assert_eq!(c, vec![3]);
    }

    #[test]
    fn spread_prices_fill_equal_width_buckets() {
        let prices: Vec<U256> = (0..10).map(w).collect();
        let (b, c) = price_histogram(prices, 5).unwrap();
        assert_eq!(b.first().copied(), Some(w(0)));
        assert_eq!(b.last().copied(), Some(w(9)));
        assert_eq!(b.len(), 6);
        assert_eq!(c.len(), 5);
        assert_eq!(c.iter().sum::<u64>(), 10);
    }

    #[test]
    fn special_zero_fee_transactions_are_skipped_by_effective_price() {
        assert_eq!(
            effective_gas_price(U256::ZERO, None, U256::ZERO),
            U256::ZERO
        );
        assert!(effective_gas_price(U256::ZERO, None, U256::ZERO) < U256::from(2));
        assert_eq!(
            effective_gas_price(U256::from(20), Some(U256::from(2)), U256::from(10)),
            U256::from(12)
        );
        assert_eq!(
            effective_gas_price(U256::from(20), None, U256::from(10)),
            U256::from(20)
        );
    }
}

#[cfg(test)]
mod tx_sync_tests {
    use super::*;
    use std::{sync::atomic::AtomicBool, time::Duration};

    const NONE: Duration = Duration::from_secs(60);

    fn nap(d: Duration) {
        std::thread::sleep(d.min(Duration::from_millis(5)));
    }

    #[test]
    fn the_receipt_is_returned_once_the_transaction_is_included() {
        let mut polls = 0;
        let r = wait_receipt(
            Duration::from_secs(5),
            NONE,
            &AtomicBool::new(false),
            B256::ZERO,
            || {
                polls += 1;
                Ok(if polls < 4 {
                    Value::Null
                } else {
                    json!({"status": "0x1"})
                })
            },
            || true,
            nap,
        )
        .unwrap();
        assert_eq!(r["status"], "0x1");
        assert_eq!(polls, 4);
    }

    #[test]
    fn the_wait_ends_with_error_4_at_the_timeout_and_on_cancel() {
        let h = B256::repeat_byte(7);
        let t = std::time::Instant::now();
        let e = wait_receipt(
            Duration::from_millis(120),
            NONE,
            &AtomicBool::new(false),
            h,
            || Ok(Value::Null),
            || true,
            nap,
        )
        .unwrap_err();
        assert!(t.elapsed() >= Duration::from_millis(120));
        assert_eq!(e.code, 4);
        assert_eq!(e.data, Some(Value::String(format!("{h:#x}"))));
        assert!(
            e.message.contains("wasn't processed in 120ms"),
            "{}",
            e.message
        );
        let e = wait_receipt(
            Duration::from_secs(60),
            NONE,
            &AtomicBool::new(true),
            h,
            || Ok(Value::Null),
            || true,
            nap,
        )
        .unwrap_err();
        assert_eq!(e.code, -32000);
    }

    #[test]
    fn a_transaction_dropped_from_the_pool_ends_the_wait_with_error_5() {
        let h = B256::repeat_byte(9);
        let t = std::time::Instant::now();
        let e = wait_receipt(
            Duration::from_secs(60),
            Duration::from_millis(60),
            &AtomicBool::new(false),
            h,
            || Ok(Value::Null),
            || false,
            nap,
        )
        .unwrap_err();
        assert_eq!(e.code, 5, "{}", e.message);
        assert!(t.elapsed() >= Duration::from_millis(60) && t.elapsed() < Duration::from_secs(5));
        assert_eq!(e.data, Some(Value::String(format!("{h:#x}"))));
    }

    #[test]
    fn a_receipt_inside_the_grace_wins_over_the_drop() {
        // out of the pool for two polls, then the receipt appears: the receipt is the answer
        let mut polls = 0;
        let r = wait_receipt(
            Duration::from_secs(5),
            Duration::from_secs(5),
            &AtomicBool::new(false),
            B256::ZERO,
            || {
                polls += 1;
                Ok(if polls < 3 {
                    Value::Null
                } else {
                    json!({"ok": 1})
                })
            },
            || false,
            nap,
        )
        .unwrap();
        assert_eq!(r["ok"], 1);
    }
}

fn sample_tip(c: &Ctx, last: U256) -> Result<U256, RpcError> {
    let id = c.be.chain.spec().chain_id;
    let o = c.limits.gpo;
    tip_from(c.be.chain.head().0, last, &o, |n| {
        let b = block_of(c, BlockRef::Number(n))?.ok_or_else(no_header)?;
        // `EffectiveGasTip`: min(tip cap, fee cap - base fee), a missing base fee counting as 0.
        // Frame transactions use `FrameTx::fees` so zero-tip frames cannot inflate suggested tips.
        let base = b.header.base_fee.unwrap_or(U256::ZERO);
        let blob_price = U256::from(
            crate::json::loc_blob_fee(
                c.be.chain.spec(),
                b.header.timestamp,
                b.header.excess_blob_gas,
            )
            .unwrap_or(0),
        );
        let mut tips = vec![];
        for raw in &b.txs {
            let t = xone_executor::tx::decode_stored(raw, id, None)
                .map_err(|e| RpcError::internal(e.to_string()))?;
            let tip = tx_effective_tip(&t, Some(base), blob_price);
            tips.push((tip, t.from));
        }
        Ok(block_tips(
            tips,
            b.header.coinbase,
            U256::from(o.ignore_price),
        ))
    })
}

#[cfg(test)]
mod tip_tests {
    use super::*;

    const D: GasOracle = GasOracle::DEFAULT;
    const TWO: U256 = U256::from_limbs([2, 0, 0, 0]);

    /// each `--gpo.*` knob changes the suggestion; the defaults keep geth's answer.
    #[test]
    fn frame_tx_zero_tip_does_not_inflate_oracle_or_histogram() {
        let base = gwei(10);
        let u256_bytes = |v: U256| -> alloy_primitives::Bytes {
            let b = v.to_be_bytes::<32>();
            let first = b.iter().position(|&x| x != 0).unwrap_or(32);
            alloy_primitives::Bytes::copy_from_slice(&b[first..])
        };
        let make_frame = |max_fee: U256, max_priority_fee: U256| {
            let frame = xone_evm::frame::FrameTx {
                chain_id: 1,
                profile: xone_evm::frame::Profile::Hegota0,
                nonce_seq: 0,
                nonce_keys: vec![],
                sender: Address::repeat_byte(0x11),
                frames: vec![xone_evm::frame::Frame {
                    mode: xone_evm::frame::Mode::Default,
                    flags: 0,
                    to: Some(Address::repeat_byte(0x22)),
                    execution_gas: 50_000,
                    state_gas: 0,
                    value: U256::ZERO,
                    data: alloy_primitives::Bytes::new(),
                }],
                max_fee: u256_bytes(max_fee),
                max_priority_fee: u256_bytes(max_priority_fee),
                blob_hashes: vec![],
            };
            let max_gas = frame.max_gas();
            let raw = frame.encode();
            let decoded = xone_executor::tx::decode_stored(&raw, 1, None).unwrap();
            (decoded, max_gas)
        };

        // 1. Exploit case: max_fee == max_gas * base (zero real tip), high nominal max_priority_fee.
        let (_, max_gas) = make_frame(U256::ZERO, U256::ZERO);
        let (zero_tip_tx, _) = make_frame(U256::from(max_gas) * base, gwei(500));
        assert_eq!(
            tx_effective_tip(&zero_tip_tx, Some(base), U256::ZERO),
            U256::ZERO
        );
        assert_eq!(tx_effective_price(&zero_tip_tx, base, U256::ZERO), base);

        // 2. Partial real tip: max_fee funds 2 gwei/gas above base while max_priority_fee is 500 gwei.
        let (two_gwei_tx, _) = make_frame(U256::from(max_gas) * (base + gwei(2)), gwei(500));
        assert_eq!(
            tx_effective_tip(&two_gwei_tx, Some(base), U256::ZERO),
            gwei(2)
        );
        assert_eq!(
            tx_effective_price(&two_gwei_tx, base, U256::ZERO),
            base + gwei(2)
        );

        // 3. Priority-fee-capped real tip: max_fee funds 10 gwei/gas above base, cap is 3 gwei.
        let (three_gwei_tx, _) = make_frame(U256::from(max_gas) * (base + gwei(10)), gwei(3));
        assert_eq!(
            tx_effective_tip(&three_gwei_tx, Some(base), U256::ZERO),
            gwei(3)
        );
        assert_eq!(
            tx_effective_price(&three_gwei_tx, base, U256::ZERO),
            base + gwei(3)
        );
    }

    #[test]
    fn oracle_settings_change_the_suggestion() {
        // block n carries one tip of n gwei
        let per_block = |n: u64| Ok(vec![gwei(n), gwei(n)]);
        assert_eq!(tip_from(100, gwei(1), &D, per_block).unwrap(), gwei(92));
        let fewer = GasOracle { blocks: 5, ..D };
        assert_eq!(tip_from(100, gwei(1), &fewer, per_block).unwrap(), gwei(98));
        let low = GasOracle { percentile: 0, ..D };
        assert_eq!(tip_from(100, gwei(1), &low, per_block).unwrap(), gwei(81));
        let capped = GasOracle {
            max_price: 50_000_000_000,
            ..D
        };
        assert_eq!(
            tip_from(100, gwei(1), &capped, per_block).unwrap(),
            gwei(50)
        );
        let tips = vec![(gwei(1), Address::ZERO), (gwei(3), Address::ZERO)];
        let ignore = U256::from(2_000_000_000u64);
        assert_eq!(
            block_tips(tips, Address::repeat_byte(9), ignore),
            vec![gwei(3)]
        );
    }

    fn gwei(n: u64) -> U256 {
        U256::from(n) * U256::from(1_000_000_000u64)
    }

    #[test]
    fn empty_blocks_fall_back_to_the_last_price() {
        let p = tip_from(100, gwei(3), &D, |_| Ok(vec![])).unwrap();
        assert_eq!(p, gwei(3));
        // no blocks at all (genesis head)
        assert_eq!(
            tip_from(0, gwei(3), &D, |_| unreachable!()).unwrap(),
            gwei(3)
        );
    }

    #[test]
    fn zero_fee_special_and_coinbase_transactions_and_outliers_do_not_distort() {
        let (coinbase, user) = (Address::repeat_byte(1), Address::repeat_byte(2));
        // a block of zero-fee special transactions and the coinbase's own: no samples
        let special: Vec<(U256, Address)> = (0..50)
            .map(|_| (U256::ZERO, user))
            .chain([(gwei(900), coinbase)])
            .collect();
        assert!(block_tips(special, coinbase, TWO).is_empty());
        // only the three lowest of a block count: one huge outlier never reaches the sample
        let block = vec![
            (gwei(1), user),
            (gwei(2), user),
            (gwei(1_000_000), user),
            (gwei(2), user),
        ];
        assert_eq!(
            block_tips(block.clone(), coinbase, TWO),
            vec![gwei(1), gwei(2), gwei(2)]
        );
        let p = tip_from(100, gwei(5), &D, |_| {
            Ok(block_tips(block.clone(), coinbase, TWO))
        })
        .unwrap();
        assert_eq!(p, gwei(2));
        // and the result is capped at 500 gwei
        let p = tip_from(100, gwei(5), &D, |_| Ok(vec![gwei(10_000)])).unwrap();
        assert_eq!(p, gwei(500));
    }

    #[test]
    fn a_new_head_or_a_reorg_samples_again() {
        let cache = std::sync::Mutex::new(None);
        let (a, b) = (B256::repeat_byte(0xa), B256::repeat_byte(0xb));
        let mut runs = 0;
        let mut sample = |_last: U256, price: U256| {
            runs += 1;
            Ok::<_, RpcError>(price)
        };
        assert_eq!(
            cached_tip(&cache, a, |l| sample(l, gwei(7))).unwrap(),
            gwei(7)
        );
        // same head: the cached price, no sampling
        assert_eq!(
            cached_tip(&cache, a, |_| panic!("sampled twice")).unwrap(),
            gwei(7)
        );
        // another head (a reorg to b): sampled again, with a's price as the empty-block stand-in
        let got = cached_tip(&cache, b, |last| {
            assert_eq!(last, gwei(7));
            sample(last, gwei(4))
        })
        .unwrap();
        assert_eq!(got, gwei(4));
        assert_eq!(runs, 2);
        // the first sampling of a fresh node uses geth's start price
        let fresh = std::sync::Mutex::new(None);
        cached_tip(&fresh, a, |last| {
            assert_eq!(last, U256::from(START_TIP));
            Ok(last)
        })
        .unwrap();
    }
}

#[cfg(test)]
mod multi_proof_tests {
    use super::*;
    use alloy_primitives::{Address, B256};
    use xone_state::trie::{
        proof_budget, ProofError, MAX_MULTI_PROOF_ACCOUNTS, MAX_MULTI_PROOF_SLOTS,
    };

    fn p<'a>(v: &'a [Value]) -> Params<'a> {
        Params {
            v,
            head: 1,
            head_hash: B256::ZERO,
            finalized: None,
            safe: None,
            earliest: 0.into(),
        }
    }

    #[test]
    fn parse_targets_and_reject_a_budget_violation() {
        let addr = format!("{:#x}", Address::repeat_byte(1));
        let args = [json!([{
            "address": addr,
            "storageKeys": ["0x1", "0x2"],
        }])];
        let targets = parse_multi_proof_targets(&p(&args)).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].1.len(), 2);
        assert!(proof_budget(&targets).is_ok());

        let too_many: Vec<_> = (0..MAX_MULTI_PROOF_ACCOUNTS + 1)
            .map(|i| (Address::repeat_byte(u8::try_from(i).unwrap()), Vec::new()))
            .collect();
        assert_eq!(proof_budget(&too_many), Err(ProofError::Budget));
        let too_slots = vec![(
            Address::repeat_byte(1),
            vec![B256::ZERO; MAX_MULTI_PROOF_SLOTS + 1],
        )];
        assert_eq!(proof_budget(&too_slots), Err(ProofError::Budget));

        let bad = [json!("not-an-array")];
        assert!(parse_multi_proof_targets(&p(&bad)).is_err());
    }
}

#[cfg(test)]
mod fork_gate_tests {
    use super::*;
    use xone_chainspec::ForkBlock;

    /// the geth refusals for fork-inactive fields and an empty blob hash list.
    #[test]
    fn fork_inactive_call_fields_are_refused() {
        let mut spec = xone_chainspec::Network::Net2040.spec();
        spec.berlin = ForkBlock::At(100);
        spec.london = ForkBlock::At(200);
        let req = |o: &Value| {
            crate::call_args::parse(o.as_object().unwrap(), 0, spec.chain_id, true).unwrap()
        };
        let check = |n: u64, o: Value| {
            call_fork_check(&spec, n, o.as_object().unwrap(), &req(&o)).map_err(|e| e.message)
        };
        let al = json!({"accessList": []});
        assert_eq!(
            check(99, al.clone()),
            Err("transaction type not supported".into())
        );
        assert_eq!(check(100, al), Ok(()));
        let fee = json!({"maxFeePerGas": "0x0", "maxPriorityFeePerGas": "0x0"});
        let msg = "maxFeePerGas and maxPriorityFeePerGas are not valid before London is active";
        assert_eq!(check(199, fee.clone()), Err(msg.into()));
        assert_eq!(
            check(199, json!({"maxPriorityFeePerGas": "0x1"})),
            Err(msg.into())
        );
        assert_eq!(check(200, fee), Ok(()));
        assert_eq!(
            check(500, json!({"blobVersionedHashes": []})),
            Err("blob transaction missing blob hashes".into())
        );
        assert_eq!(check(50, json!({"to": null})), Ok(()));
    }
}

#[cfg(test)]
mod packed_len_tests {
    use super::packed_logs_with_proof_len;
    use serde_json::{json, Value};

    #[test]
    fn running_size_matches_the_packed_result() {
        let item = |i: usize| json!({"n": i, "s": "x".repeat(i)});
        for (nl, np) in [(0, 0), (1, 0), (0, 1), (1, 1), (3, 2), (7, 5)] {
            let logs: Vec<Value> = (0..nl).map(item).collect();
            let proofs: Vec<Value> = (0..np).map(|i| item(i + 9)).collect();
            let items: usize = logs
                .iter()
                .chain(&proofs)
                .map(|v| serde_json::to_vec(v).unwrap().len())
                .sum();
            let packed = serde_json::to_vec(&json!({"logs": logs, "receiptProofs": proofs}))
                .unwrap()
                .len();
            assert_eq!(
                packed_logs_with_proof_len(items, nl, np),
                packed,
                "{nl} {np}"
            );
        }
    }
}
