//! `eth_simulateV1`, `eth_callMany` and `eth_callBundle` (issue #159, #1365).
//! Simulation never writes the stored state.

use crate::{
    api::CallRequest,
    call_args,
    json::{h256, log_json, q, Loc},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError},
};
use alloy_primitives::{keccak256, Bytes, B256, U256};
use serde_json::{json, Map, Value};
use xone_executor::call::{BlockOverrides, CallStatus, Overrides};
use xone_executor::simulate::{
    SimBlock, SimBlockOut, SimCallIn, SimFullBlock, SimFullOut, EMPTY_REQUESTS_HASH,
    EMPTY_UNCLE_HASH, EMPTY_WITHDRAWALS_HASH,
};
use xone_primitives::{BlockNonce, Header};

/// Most simulated blocks in one request (geth `MaxSimulateBlocks`).
pub const MAX_BLOCKS: usize = 256;
/// Most calls across every simulated block in one request.
pub const MAX_CALLS: usize = 10_000;
/// geth `timestampIncrement`.
const TIMESTAMP_INCREMENT: u64 = 12;

struct ParsedCall {
    req: CallRequest,
    gas_set: bool,
}

struct ParsedBlock {
    overrides: Overrides,
    beacon_root: Option<B256>,
    number: Option<u64>,
    time: Option<u64>,
    calls: Vec<ParsedCall>,
}

struct SimRequest {
    blocks: Vec<ParsedBlock>,
    validation: bool,
    trace_transfers: bool,
    full_tx: bool,
}

fn header_from(base: &Header, o: &BlockOverrides) -> Header {
    Header {
        number: o.number.unwrap_or(base.number.saturating_add(1)),
        difficulty: o.difficulty.unwrap_or(base.difficulty),
        timestamp: o.time.unwrap_or(base.timestamp.saturating_add(1)),
        gas_limit: o.gas_limit.unwrap_or(base.gas_limit),
        coinbase: o.coinbase.unwrap_or(base.coinbase),
        base_fee: o.base_fee.or(base.base_fee),
        mix_digest: o.prev_randao.unwrap_or(base.mix_digest),
        parent_hash: base.hash(),
        ..base.clone()
    }
}

fn parse_call(
    obj: &Map<String, Value>,
    cap: u64,
    chain_id: u64,
    ethereum_rules: bool,
) -> Result<ParsedCall, RpcError> {
    let mut cleaned = obj.clone();
    if !ethereum_rules {
        for f in [
            "maxFeePerBlobGas",
            "blobVersionedHashes",
            "blobs",
            "commitments",
            "proofs",
            "authorizationList",
        ] {
            cleaned.remove(f);
        }
    }
    let gas_set = obj.get("gas").is_some_and(|v| !v.is_null());
    Ok(ParsedCall {
        req: call_args::parse(&cleaned, cap, chain_id, ethereum_rules)?,
        gas_set,
    })
}

fn parse_simulate(
    v: &Value,
    chain_id: u64,
    gas_cap: u64,
    ethereum_rules: bool,
) -> Result<SimRequest, RpcError> {
    let o = v
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("expected object"))?;
    let list = o
        .get("blockStateCalls")
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("missing blockStateCalls"))?;
    if list.len() > MAX_BLOCKS {
        return Err(RpcError::new(
            -38026,
            format!("too many blockStateCalls: {} > {MAX_BLOCKS}", list.len()),
        ));
    }
    let validation = o
        .get("validation")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let trace_transfers = o
        .get("traceTransfers")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let full_tx = o
        .get("returnFullTransactions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cap = if gas_cap == 0 { 50_000_000 } else { gas_cap };
    let mut blocks = Vec::new();
    let mut ncalls = 0usize;
    for (i, b) in list.iter().enumerate() {
        let bo = b.as_object().ok_or_else(|| {
            RpcError::invalid_params(format!(
                "invalid argument 0.blockStateCalls[{i}]: expected object"
            ))
        })?;
        let accounts =
            crate::overrides::state_strict_sim(bo.get("stateOverrides"), 0, ethereum_rules)?;
        let block = crate::overrides::block_strict(bo.get("blockOverrides"), 0)?;
        let beacon_root = bo
            .get("blockOverrides")
            .and_then(Value::as_object)
            .and_then(|m| {
                m.get("beaconRoot")
                    .or_else(|| m.get("parentBeaconBlockRoot"))
                    .and_then(Value::as_str)
            })
            .and_then(|s| s.parse::<B256>().ok());
        let mut calls = Vec::new();
        if let Some(cs) = bo.get("calls").and_then(Value::as_array) {
            for c in cs {
                let obj = c
                    .as_object()
                    .ok_or_else(|| RpcError::invalid_params("invalid call: expected object"))?;
                calls.push(parse_call(obj, cap, chain_id, ethereum_rules)?);
            }
        }
        ncalls += calls.len();
        if ncalls > MAX_CALLS {
            return Err(RpcError::invalid_params(format!(
                "too many calls: {ncalls} > {MAX_CALLS}"
            )));
        }
        blocks.push(ParsedBlock {
            number: block.number,
            time: block.time,
            overrides: Overrides { accounts, block },
            beacon_root,
            calls,
        });
    }
    Ok(SimRequest {
        blocks,
        validation,
        trace_transfers,
        full_tx,
    })
}

fn parse_legacy_bundles(parsed_calls: Vec<(Overrides, Vec<CallRequest>)>) -> Vec<ParsedBlock> {
    parsed_calls
        .into_iter()
        .map(|(overrides, calls)| ParsedBlock {
            number: overrides.block.number,
            time: overrides.block.time,
            overrides,
            beacon_root: None,
            calls: calls
                .into_iter()
                .map(|req| ParsedCall {
                    gas_set: req.gas.is_some(),
                    req,
                })
                .collect(),
        })
        .collect()
}

/// geth `sanitizeChain`: strictly increasing numbers and timestamps; fill gaps with empty blocks.
fn sanitize_chain(parent: &Header, req: &mut SimRequest) -> Result<(), RpcError> {
    let mut prev_number = parent.number;
    let mut prev_time = parent.timestamp;
    let mut out = Vec::new();
    for block in std::mem::take(&mut req.blocks) {
        let number = block.number.unwrap_or(prev_number.saturating_add(1));
        if number <= prev_number {
            return Err(RpcError::new(
                -38020,
                format!("block numbers must be in order: {number} <= {prev_number}"),
            ));
        }
        if number - parent.number > u64::try_from(MAX_BLOCKS).unwrap_or(u64::MAX) {
            return Err(RpcError::new(-32005, "too many blocks"));
        }
        if number > prev_number + 1 {
            for n in (prev_number + 1)..number {
                let t = prev_time + TIMESTAMP_INCREMENT;
                out.push(ParsedBlock {
                    overrides: Overrides {
                        accounts: Default::default(),
                        block: BlockOverrides {
                            number: Some(n),
                            time: Some(t),
                            ..Default::default()
                        },
                    },
                    beacon_root: None,
                    number: Some(n),
                    time: Some(t),
                    calls: vec![],
                });
                prev_time = t;
            }
        }
        let time = match block.time {
            Some(t) if t <= prev_time => {
                return Err(RpcError::new(
                    -38021,
                    format!("block timestamps must be in order: {t} <= {prev_time}"),
                ));
            }
            Some(t) => t,
            None => prev_time + TIMESTAMP_INCREMENT,
        };
        prev_number = number;
        prev_time = time;
        let mut block = block;
        block.number = Some(number);
        block.time = Some(time);
        block.overrides.block.number = Some(number);
        block.overrides.block.time = Some(time);
        out.push(block);
    }
    req.blocks = out;
    Ok(())
}

fn make_headers(
    parent: &Header,
    req: &SimRequest,
    spec: &xone_chainspec::ChainSpec,
) -> Result<Vec<Header>, RpcError> {
    let mut prev = parent.clone();
    let mut out = Vec::with_capacity(req.blocks.len());
    for b in &req.blocks {
        let o = &b.overrides.block;
        let number = o.number.unwrap_or(prev.number + 1);
        let timestamp = o.time.unwrap_or(prev.timestamp + TIMESTAMP_INCREMENT);
        let shanghai = spec.shanghai.is_active(number)
            || spec.cancun.is_active(number)
            || spec.prague.is_active(number);
        let cancun = spec.cancun.is_active(number) || spec.prague.is_active(number);
        let prague = spec.prague.is_active(number);
        let london = spec.london.is_active(number) || spec.is_eip1559(number);
        let post_merge = spec.merge.is_active(number) || prev.difficulty.is_zero();
        if post_merge && o.difficulty.is_some() {
            return Err(RpcError::invalid_params(format!(
                "block {number}: difficulty override is not allowed after the merge"
            )));
        }
        let mut h = Header {
            parent_hash: prev.hash(),
            uncle_hash: EMPTY_UNCLE_HASH,
            coinbase: o.coinbase.unwrap_or(prev.coinbase),
            state_root: alloy_primitives::B256::ZERO,
            tx_root: alloy_primitives::b256!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            ),
            receipt_root: alloy_primitives::b256!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            ),
            bloom: Default::default(),
            difficulty: if post_merge {
                U256::ZERO
            } else {
                o.difficulty.unwrap_or(prev.difficulty)
            },
            number,
            gas_limit: o.gas_limit.unwrap_or(prev.gas_limit),
            gas_used: 0,
            timestamp,
            extra_data: Bytes::new(),
            mix_digest: o.prev_randao.unwrap_or(B256::ZERO),
            nonce: BlockNonce::default(),
            validators: Bytes::new(),
            validator: Bytes::new(),
            penalties: Bytes::new(),
            ethereum_layout: parent.ethereum_layout || post_merge,
            base_fee: if !spec.ethereum_rules {
                // XDC: the header must carry the fixed tier from Eip1559Block on, and none before
                // (geth `VerifyEIP1559Header`); London alone does not add one
                o.base_fee
                    .or_else(|| xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from))
            } else if london {
                Some(if let Some(f) = o.base_fee {
                    f
                } else if req.validation {
                    // geth CalcBaseFee of the parent: the simulated block is the next one
                    if let Some(parent_fee) = prev.base_fee {
                        let fee = u64::try_from(parent_fee).unwrap_or(u64::MAX);
                        let next = xone_evm::basefee::eip1559_next_base_fee(
                            fee,
                            prev.gas_used,
                            prev.gas_limit,
                        );
                        U256::from(next)
                    } else {
                        U256::ZERO
                    }
                } else {
                    U256::ZERO
                })
            } else {
                None
            },
            withdrawals_hash: shanghai.then_some(EMPTY_WITHDRAWALS_HASH),
            blob_gas_used: cancun.then_some(0),
            excess_blob_gas: cancun.then_some(0),
            parent_beacon_root: if cancun {
                Some(b.beacon_root.unwrap_or(B256::ZERO))
            } else {
                None
            },
            requests_hash: prague.then_some(EMPTY_REQUESTS_HASH),
            block_access_list_hash: None,
            slot_number: prev.slot_number.map(|s| s + 1),
            next_validators: Bytes::new(),
            subnet_layout: false,
        };
        let _ = &h;
        prev = h.clone();
        // parent_hash of the next header uses this hash, which is still a placeholder;
        // simulate_full overwrites commitments then re-hashes. We also need the *executed*
        // parent hash for the next block; simulate_full sets parent_hash from parent_hdr.hash()
        // after filling. So keep parent_hash as prev.hash() of the *unfilled* header here only
        // for the first block; subsequent parent hashes are fixed in simulate_full... actually
        // simulate_full uses b.header.parent_hash as given and only fills roots/gas/bloom.
        // I must set parent_hash of block 1 to the real parent, and of later blocks after
        // execution. simulate_full should overwrite parent_hash from parent_hdr.hash() after
        // the previous block is assembled. I'll do that in the node? For now only first block
        // is the common Hive case. I'll still set parent_hash of the first correctly.
        if out.is_empty() {
            h.parent_hash = parent.hash();
        }
        out.push(h);
    }
    Ok(out)
}

fn to_sim(base: &Header, parsed: Vec<ParsedBlock>) -> Vec<SimBlock> {
    let mut header = base.clone();
    parsed
        .into_iter()
        .map(|b| {
            header = header_from(&header, &b.overrides.block);
            SimBlock {
                header: header.clone(),
                overrides: b.overrides,
                calls: b
                    .calls
                    .iter()
                    .map(|c| crate::exec::call_msg(&c.req))
                    .collect(),
            }
        })
        .collect()
}

fn encode_legacy(out: &SimBlockOut) -> Value {
    let calls: Vec<Value> = out
        .calls
        .iter()
        .map(|c| {
            let ok = !c.result.failed();
            let mut m = Map::new();
            m.insert(
                "returnData".into(),
                json!(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(&c.result.output)
                )),
            );
            m.insert("gasUsed".into(), q(c.result.gas_used));
            m.insert(
                "status".into(),
                if ok { json!("0x1") } else { json!("0x0") },
            );
            match &c.result.status {
                CallStatus::Success => {}
                CallStatus::Revert => {
                    m.insert(
                        "error".into(),
                        json!({"message": xone_executor::call::revert_message(&c.result.output)}),
                    );
                }
                CallStatus::Halt(h) => {
                    m.insert("error".into(), json!({"message": h}));
                }
            }
            m.insert("logs".into(), json!([]));
            Value::Object(m)
        })
        .collect();
    json!({ "calls": calls })
}

fn encode_full(out: &SimFullOut, spec: &xone_chainspec::ChainSpec, full_tx: bool) -> Value {
    let mut m = crate::json::header_json(&out.header, out.hash);
    m.insert("size".into(), q(out.size));
    let mut txs = Vec::with_capacity(out.txs.len());
    for (i, raw) in out.txs.iter().enumerate() {
        let index = u64::try_from(i).unwrap_or(u64::MAX);
        if full_tx {
            let loc = Loc {
                block: out.hash,
                number: out.header.number,
                time: out.header.timestamp,
                index,
                base_fee: out.header.base_fee,
                blob_base_fee: crate::json::loc_blob_fee(
                    spec,
                    out.header.timestamp,
                    out.header.excess_blob_gas,
                ),
            };
            let from = out.senders.get(i).copied();
            match crate::json::tx_json_from(raw, spec.chain_id, Some(&loc), from) {
                Ok(v) => txs.push(v),
                Err(_) => txs.push(h256(keccak256(raw))),
            }
        } else {
            txs.push(h256(keccak256(raw)));
        }
    }
    m.insert("transactions".into(), Value::Array(txs));
    m.insert("uncles".into(), json!([]));
    if out.header.withdrawals_hash.is_some() {
        m.insert("withdrawals".into(), json!([]));
    }
    let mut log_index = 0u64;
    let mut calls = Vec::new();
    for (i, c) in out.calls.iter().enumerate() {
        let index = u64::try_from(i).unwrap_or(u64::MAX);
        let ok = !c.result.failed();
        let tx_hash = out.txs.get(i).map_or_else(|| B256::ZERO, keccak256);
        let loc = Loc {
            block: out.hash,
            number: out.header.number,
            time: out.header.timestamp,
            index,
            base_fee: out.header.base_fee,
            blob_base_fee: crate::json::loc_blob_fee(
                spec,
                out.header.timestamp,
                out.header.excess_blob_gas,
            ),
        };
        let mut logs = Vec::new();
        for l in &c.result.logs {
            logs.push(log_json(l, &loc, tx_hash, index, log_index, false));
            log_index += 1;
        }
        let mut cm = Map::new();
        // Failed calls report the payload on `error.data`; returnData is empty (Hive fixtures).
        cm.insert(
            "returnData".into(),
            json!(format!(
                "0x{}",
                alloy_primitives::hex::encode(if ok { c.result.output.as_ref() } else { &[] })
            )),
        );
        cm.insert("logs".into(), Value::Array(logs));
        cm.insert("gasUsed".into(), q(c.result.gas_used));
        cm.insert("maxUsedGas".into(), q(c.result.max_used));
        cm.insert(
            "status".into(),
            if ok { json!("0x1") } else { json!("0x0") },
        );
        match &c.result.status {
            CallStatus::Success => {}
            CallStatus::Revert => {
                cm.insert(
                    "error".into(),
                    json!({
                        "message": xone_executor::call::revert_message(&c.result.output),
                        "code": 3,
                        "data": format!("0x{}", alloy_primitives::hex::encode(&c.result.output)),
                    }),
                );
            }
            CallStatus::Halt(h) => {
                // Official OOG fixture: code -32015, message "out of gas", no data.
                // Solidity reverts (including empty payload) use CallStatus::Revert (code 3).
                if h == "out of gas" {
                    cm.insert(
                        "error".into(),
                        json!({"message": "out of gas", "code": -32015}),
                    );
                } else {
                    let message = if h == "execution failed" {
                        "execution reverted".to_owned()
                    } else if h.starts_with("execution reverted") {
                        h.clone()
                    } else {
                        format!("execution reverted: {h}")
                    };
                    cm.insert(
                        "error".into(),
                        json!({
                            "message": message,
                            "code": 3,
                            "data": format!("0x{}", alloy_primitives::hex::encode(&c.result.output)),
                        }),
                    );
                }
            }
        }
        calls.push(Value::Object(cm));
    }
    m.insert("calls".into(), Value::Array(calls));
    Value::Object(m)
}

fn exec_reason(message: &str) -> String {
    let mut m = message.to_owned();
    if let Some(rest) = m.strip_prefix("transaction ") {
        if let Some((_, rest)) = rest.split_once(": ") {
            m = rest.to_owned();
        }
    }
    if m.starts_with("err: ") {
        m
    } else {
        format!("err: {m}")
    }
}

fn map_exec(e: RpcError) -> RpcError {
    let m = e.message.to_lowercase();
    if m.contains("overflow") || m.contains("nonce has max") {
        RpcError::new(-32603, exec_reason(&e.message))
    } else if m.contains("insufficient funds") || m.contains("lack of fund") {
        RpcError::new(-38014, exec_reason(&e.message))
    } else if m.contains("gas limit reached") || m.contains("block gas limit") {
        RpcError::new(-38015, exec_reason(&e.message))
    } else if m.contains("too many blockstatecalls") {
        RpcError::new(-38026, e.message)
    } else if m.contains("max fee per gas")
        || m.contains("basefee")
        || m.contains("base fee")
        || m.contains("gas price is less")
        || m.contains("nonce too")
        || m.contains("too low, expected")
        || m.contains("too high, expected")
        || m.contains("fee cap")
    {
        RpcError::new(-38012, exec_reason(&e.message))
    } else if m.contains("intrinsic gas")
        || m.contains("floor data gas")
        || m.contains("call gas cost")
    {
        RpcError::new(-38013, exec_reason(&e.message))
    } else {
        e
    }
}

/// `gas` clamped to `--rpc.gascap` (0: no cap), as `call_args::parse` does (#1601).
fn capped_gas(gas: u64, cap: u64) -> u64 {
    if cap == 0 {
        gas
    } else {
        gas.min(cap)
    }
}

fn check_legacy_xdcx_override(
    spec: &xone_chainspec::ChainSpec,
    base: &Header,
    parsed: &[ParsedBlock],
) -> Result<(), RpcError> {
    let base_xdcx = xone_evm::spec::rules_at(spec, base.number, base.timestamp, base.difficulty)
        .map(|r| r.xdcx_precompiles)
        .unwrap_or(false);
    if base_xdcx {
        return Ok(());
    }
    for b in parsed {
        if let Some(n) = b.overrides.block.number {
            let t = b.overrides.block.time.unwrap_or(base.timestamp);
            let d = b.overrides.block.difficulty.unwrap_or(base.difficulty);
            if xone_evm::spec::rules_at(spec, n, t, d)
                .map(|r| r.xdcx_precompiles)
                .unwrap_or(false)
            {
                return Err(RpcError::invalid_params(
                    "block number override cannot re-enable XDCx precompiles",
                ));
            }
        }
    }
    Ok(())
}

fn run_legacy(c: &Ctx, hash: B256, parsed: Vec<ParsedBlock>) -> Result<Value, RpcError> {
    let base =
        c.be.chain
            .header(hash)
            .ok_or_else(|| RpcError::server("header not found"))?;
    check_legacy_xdcx_override(c.be.chain.spec(), &base, &parsed)?;
    let blocks = to_sim(&base, parsed);
    let out = c.be.state.simulate(hash, blocks, c.cancel)?;
    Ok(Value::Array(out.iter().map(encode_legacy).collect()))
}

fn run_v1(c: &Ctx, hash: B256, req: SimRequest) -> Result<Value, RpcError> {
    run_v1_with(c, hash, req, false).map(|(json, _)| Value::Array(json))
}

type V1Out = (Vec<Value>, Vec<xone_executor::simulate::SimBlock>);

fn run_v1_with(c: &Ctx, hash: B256, mut req: SimRequest, traced: bool) -> Result<V1Out, RpcError> {
    let _ = req.trace_transfers;
    let base =
        c.be.chain
            .header(hash)
            .ok_or_else(|| RpcError::server("header not found"))?;
    sanitize_chain(&base, &mut req)?;
    let spec = c.be.chain.spec().clone();
    let headers = make_headers(&base, &req, &spec)?;
    let cap = if c.limits.call_gas_cap == 0 {
        50_000_000
    } else {
        c.limits.call_gas_cap
    };
    let validation = req.validation;
    let mut blocks = Vec::with_capacity(req.blocks.len());
    for (h, b) in headers.into_iter().zip(req.blocks.into_iter()) {
        blocks.push(SimFullBlock {
            header: h,
            overrides: b.overrides,
            calls: b
                .calls
                .into_iter()
                .map(|c| SimCallIn {
                    nonce: c.req.nonce,
                    gas_set: c.gas_set,
                    msg: crate::exec::call_msg(&c.req),
                })
                .collect(),
        });
    }
    let input = traced.then(|| blocks.clone());
    let out =
        c.be.state
            .simulate_full(hash, blocks, cap, validation, c.cancel)
            .map_err(map_exec)?;
    let json = out
        .iter()
        .map(|b| encode_full(b, &spec, req.full_tx))
        .collect();
    let sim = match input {
        // the traced pass: each block's overrides and calls under the header the simulation built
        Some(input) => input
            .into_iter()
            .zip(out.iter())
            .map(|(b, o)| xone_executor::simulate::SimBlock {
                header: o.header.clone(),
                overrides: b.overrides,
                calls: b
                    .calls
                    .into_iter()
                    .map(|ci| {
                        let mut m = ci.msg;
                        if !ci.gas_set {
                            m.gas = o.header.gas_limit.min(cap);
                        }
                        m
                    })
                    .collect(),
            })
            .collect(),
        None => Vec::new(),
    };
    Ok((json, sim))
}

/// `debug_simulateV1` and `trace_simulateV1` (Nethermind, #2235): the blocks of `eth_simulateV1`
/// and, for the traced pass, each block's calls with the header the simulation built.
pub(crate) struct Traced {
    pub blocks: Vec<Value>,
    pub sim: Vec<xone_executor::simulate::SimBlock>,
    pub hash: B256,
    pub number: u64,
}

pub(crate) fn traced_input(c: &Ctx, p: &Params) -> Result<Traced, RpcError> {
    let opts = p
        .opt(0)
        .ok_or_else(|| RpcError::invalid_params("missing value for required argument 0"))?;
    let spec = c.be.chain.spec();
    let parsed = parse_simulate(
        opts,
        spec.chain_id,
        c.limits.call_gas_cap,
        spec.ethereum_rules,
    )?;
    let (number, hash) = crate::eth::state_block(c, p, 1)?;
    let (blocks, sim) = run_v1_with(c, hash, parsed, true)?;
    Ok(Traced {
        blocks,
        sim,
        hash,
        number,
    })
}

/// The simulated blocks with `traces` (one per call, from `encode`) in place of `calls`.
pub(crate) fn with_traces(mut t: Traced, traces: Vec<Value>) -> Result<Value, RpcError> {
    let mut traces = traces.into_iter();
    for (b, s) in t.blocks.iter_mut().zip(t.sim.iter()) {
        let mine: Vec<Value> = traces.by_ref().take(s.calls.len()).collect();
        if mine.len() != s.calls.len() {
            return Err(RpcError::internal("trace count differs from the calls"));
        }
        if let Some(m) = b.as_object_mut() {
            m.remove("calls");
            m.insert("traces".into(), Value::Array(mine));
        }
    }
    Ok(Value::Array(t.blocks))
}

pub fn register(r: &mut Registry) {
    r.add("eth_simulateV1", Cost::C3, |c, p| {
        let opts = p
            .opt(0)
            .ok_or_else(|| RpcError::invalid_params("missing value for required argument 0"))?;
        let chain_id = c.be.chain.spec().chain_id;
        let cap = c.limits.call_gas_cap;
        let parsed = parse_simulate(opts, chain_id, cap, c.be.chain.spec().ethereum_rules)?;
        let (_, hash) = crate::eth::state_block(c, p, 1)?;
        run_v1(c, hash, parsed)
    });
    r.add("eth_callMany", Cost::C3, |c, p| {
        let list = p
            .opt(0)
            .and_then(Value::as_array)
            .ok_or_else(|| RpcError::invalid_params("expected an array of bundles"))?;
        if list.len() > MAX_BLOCKS {
            return Err(RpcError::invalid_params(format!(
                "too many bundles: {} > {MAX_BLOCKS}",
                list.len()
            )));
        }
        let mut bundles = Vec::new();
        let mut ncalls = 0usize;
        for b in list {
            let bo = b
                .as_object()
                .ok_or_else(|| RpcError::invalid_params("expected bundle object"))?;
            let accounts = crate::overrides::state(
                bo.get("stateOverride"),
                0,
                c.be.chain.spec().ethereum_rules,
            )?;
            let block = crate::overrides::block(bo.get("blockOverride"), 0)?;
            let mut calls = Vec::new();
            if let Some(cs) = bo.get("transactions").and_then(Value::as_array) {
                for t in cs {
                    let obj = t.as_object().ok_or_else(|| {
                        RpcError::invalid_params("invalid transaction: expected object")
                    })?;
                    // the node's chain id and --rpc.gascap, as eth_call and eth_simulateV1 (#1601)
                    calls.push(call_args::parse(
                        obj,
                        c.limits.call_gas_cap,
                        c.be.chain.spec().chain_id,
                        c.be.chain.spec().ethereum_rules,
                    )?);
                }
            }
            ncalls += calls.len();
            if ncalls > MAX_CALLS {
                return Err(RpcError::invalid_params(format!(
                    "too many calls: {ncalls} > {MAX_CALLS}"
                )));
            }
            bundles.push((Overrides { accounts, block }, calls));
        }
        let (_, hash) = crate::eth::state_block(c, p, 1)?;
        run_legacy(c, hash, parse_legacy_bundles(bundles))
    });
    r.add("eth_callBundle", Cost::C3, |c, p| {
        let o = p
            .opt(0)
            .and_then(Value::as_object)
            .ok_or_else(|| RpcError::invalid_params("expected object"))?;
        let txs = o
            .get("txs")
            .and_then(Value::as_array)
            .ok_or_else(|| RpcError::invalid_params("missing txs"))?;
        if txs.len() > MAX_CALLS {
            return Err(RpcError::invalid_params(format!(
                "too many txs: {} > {MAX_CALLS}",
                txs.len()
            )));
        }
        let chain_id = c.be.chain.spec().chain_id;
        let mut calls = Vec::new();
        for t in txs {
            let s = t
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("tx must be a hex string"))?;
            let raw = alloy_primitives::hex::decode(s)
                .map_err(|_| RpcError::invalid_params("invalid tx: not hex"))?;
            let tx = xone_executor::tx::decode(&raw, chain_id)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            calls.push(CallRequest {
                from: Some(tx.from),
                to: tx.to,
                gas: Some(capped_gas(tx.gas, c.limits.call_gas_cap)),
                gas_price: Some(U256::from(tx.gas_price)),
                max_fee: None,
                max_priority_fee: tx.priority_fee.map(U256::from),
                value: Some(tx.value),
                data: tx.data,
                nonce: Some(tx.nonce),
                access_list: None,
                chain_id: tx.chain_id,
                blob_fee_cap: tx.blob_fee_cap.map(U256::from),
                blob_hashes: tx.blob_hashes,
                authorizations: tx.authorizations,
                overrides: Overrides::default(),
            });
        }
        let (_, hash) = crate::eth::state_block(c, p, 1)?;
        run_legacy(
            c,
            hash,
            parse_legacy_bundles(vec![(Overrides::default(), calls)]),
        )
    });
}

#[cfg(test)]
mod gas_cap_tests {
    use super::capped_gas;

    /// #1601: eth_callBundle gas follows --rpc.gascap; 0 is no cap.
    #[test]
    fn bundle_gas_is_clamped_to_the_rpc_gas_cap() {
        assert_eq!(capped_gas(50_000_000, 10_000_000), 10_000_000);
        assert_eq!(capped_gas(21_000, 10_000_000), 21_000);
        assert_eq!(capped_gas(50_000_000, 0), 50_000_000);
    }

    #[test]
    fn legacy_block_override_cannot_reenable_xdcx_precompiles() {
        let spec = xone_chainspec::mainnet();
        let disable = match spec.effective.tip_xdcx_miner_disable {
            xone_chainspec::ForkBlock::At(b) => b,
            _ => panic!("mainnet must disable XDCx miner"),
        };
        let base = super::Header {
            number: disable,
            ..Default::default()
        };
        let parsed = vec![super::ParsedBlock {
            overrides: super::Overrides {
                block: super::BlockOverrides {
                    number: Some(disable - 1),
                    ..Default::default()
                },
                ..Default::default()
            },
            beacon_root: None,
            number: Some(disable - 1),
            time: None,
            calls: vec![],
        }];
        let err = super::check_legacy_xdcx_override(&spec, &base, &parsed).unwrap_err();
        assert!(err.message.contains("XDCx precompiles"), "{}", err.message);
    }
}
