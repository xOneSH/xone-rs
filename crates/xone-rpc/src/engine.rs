//! Engine API on authrpc.
//!
//! Under Ethereum rules, `newPayload` executes and stores a block without setting the
//! head; `forkchoiceUpdated` adopts it (including a side-chain reorg), sets `safe` /
//! `finalized`, and may start payload building. XDC fork choice and import are unchanged.

use crate::{
    api::{EngineAttrs, EngineBuilt, EngineNewPayload, EngineStatus},
    json::h256,
    server::{Cost, Ctx, Registry},
    types::{parse_address, parse_hash, parse_quantity, RpcError},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use alloy_rlp::Encodable;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use xone_primitives::Header;

pub fn register(r: &mut Registry) {
    // witness variants, hasBlobs, transition configuration, Reth's engine extensions
    crate::engine_ext::register(r);
    r.add("engine_forkchoiceUpdatedV1", Cost::C0, |c, p| {
        forkchoice(c, p, 1)
    });
    r.add("engine_forkchoiceUpdatedV2", Cost::C0, |c, p| {
        forkchoice(c, p, 2)
    });
    r.add("engine_forkchoiceUpdatedV3", Cost::C0, |c, p| {
        forkchoice(c, p, 3)
    });
    r.add("engine_forkchoiceUpdatedV4", Cost::C0, |c, p| {
        forkchoice(c, p, 4)
    });
    r.add("engine_forkchoiceUpdatedV5", Cost::C0, |c, p| {
        forkchoice(c, p, 5)
    });
    r.add("engine_getInclusionListV1", Cost::C1, get_inclusion_list);
    r.add("engine_newPayloadV6", Cost::C3, |c, p| new_payload(c, p, 6));
    r.add("engine_newPayloadV1", Cost::C3, |c, p| new_payload(c, p, 1));
    r.add("engine_newPayloadV2", Cost::C3, |c, p| new_payload(c, p, 2));
    r.add("engine_newPayloadV3", Cost::C3, |c, p| new_payload(c, p, 3));
    r.add("engine_newPayloadV4", Cost::C3, |c, p| new_payload(c, p, 4));
    r.add("engine_newPayloadV5", Cost::C3, |c, p| new_payload(c, p, 5));
    r.add("engine_getPayloadV1", Cost::C1, |c, p| get_payload(c, p, 1));
    r.add("engine_getPayloadV2", Cost::C1, |c, p| get_payload(c, p, 2));
    r.add("engine_getPayloadV3", Cost::C1, |c, p| get_payload(c, p, 3));
    r.add("engine_getPayloadV4", Cost::C1, |c, p| get_payload(c, p, 4));
    r.add("engine_getPayloadV5", Cost::C1, |c, p| get_payload(c, p, 5));
    r.add("engine_getPayloadV6", Cost::C1, |c, p| get_payload(c, p, 6));
    r.add("engine_getPayloadBodiesByHashV1", Cost::C1, |c, p| {
        payload_bodies_by_hash(c, p, 1)
    });
    r.add("engine_getPayloadBodiesByHashV2", Cost::C1, |c, p| {
        payload_bodies_by_hash(c, p, 2)
    });
    r.add("engine_getPayloadBodiesByRangeV1", Cost::C1, |c, p| {
        payload_bodies_by_range(c, p, 1)
    });
    r.add("engine_getPayloadBodiesByRangeV2", Cost::C1, |c, p| {
        payload_bodies_by_range(c, p, 2)
    });
    r.add(
        "engine_exchangeCapabilities",
        Cost::C0,
        exchange_capabilities,
    );
    r.add("engine_getClientVersionV1", Cost::C0, client_version);
    r.add("engine_getBlobsV1", Cost::C1, |c, p| get_blobs(c, p, 1));
    r.add("engine_getBlobsV2", Cost::C1, |c, p| get_blobs(c, p, 2));
    r.add("engine_getBlobsV3", Cost::C1, |c, p| get_blobs(c, p, 3));
    r.add("engine_getBlobsV4", Cost::C1, |c, p| get_blobs(c, p, 4));
}

const CAPABILITIES: &[&str] = &[
    "engine_forkchoiceUpdatedV1",
    "engine_forkchoiceUpdatedV2",
    "engine_forkchoiceUpdatedV3",
    "engine_forkchoiceUpdatedV4",
    "engine_newPayloadV1",
    "engine_newPayloadV2",
    "engine_newPayloadV3",
    "engine_newPayloadV4",
    "engine_newPayloadV5",
    "engine_forkchoiceUpdatedV5",
    "engine_getInclusionListV1",
    "engine_newPayloadV6",
    "engine_getPayloadV1",
    "engine_getPayloadV2",
    "engine_getPayloadV3",
    "engine_getPayloadV4",
    "engine_getPayloadV5",
    "engine_getPayloadV6",
    "engine_getPayloadBodiesByHashV1",
    "engine_getPayloadBodiesByHashV2",
    "engine_getPayloadBodiesByRangeV1",
    "engine_getPayloadBodiesByRangeV2",
    "engine_exchangeCapabilities",
    "engine_getClientVersionV1",
    "engine_getBlobsV1",
    "engine_getBlobsV2",
    "engine_getBlobsV3",
    "engine_getBlobsV4",
];

/// `engine_getBlobsV1` ends with Osaka (`osaka.md`); `get_blobs` answers -38005 outside the window.
fn get_blobs_fork_ok(f: Fork, version: u8) -> bool {
    version >= 2 || f < Fork::Osaka
}

/// The capabilities at fork `f`: all of [`CAPABILITIES`] but the methods whose window has closed.
/// The Bogota methods (EIP-7805) are offered only on a chain that schedules Bogota (`bogota`).
fn capabilities_at(f: Fork, bogota: bool) -> impl Iterator<Item = &'static str> {
    CAPABILITIES.iter().copied().filter(move |m| {
        (*m != "engine_getBlobsV1" || get_blobs_fork_ok(f, 1)) && (bogota || !BOGOTA.contains(m))
    })
}

/// The methods EIP-7805 adds.
const BOGOTA: &[&str] = &[
    "engine_forkchoiceUpdatedV5",
    "engine_getInclusionListV1",
    "engine_newPayloadV6",
];

fn head_fork(c: &Ctx) -> Fork {
    let chain = &c.be.chain;
    if !chain.spec().ethereum_rules {
        return Fork::Paris;
    }
    match chain.header(chain.head().1) {
        Some(h) => fork_of(chain.spec(), h.number, h.timestamp),
        None => Fork::Paris,
    }
}

fn exchange_capabilities(c: &Ctx, _p: &crate::types::Params) -> Result<Value, RpcError> {
    Ok(Value::Array(
        capabilities_at(
            head_fork(c),
            c.be.chain.spec().time_fork("bogota").is_some(),
        )
        .map(|s| Value::String(s.to_owned()))
        .collect(),
    ))
}

/// 4-byte Engine API `commit` as `0x` plus eight hex characters.
fn four_byte_hex(s: &str) -> String {
    let h = s.strip_prefix("0x").unwrap_or(s);
    let mut out = String::with_capacity(8);
    for c in h.chars() {
        if out.len() == 8 {
            break;
        }
        if c.is_ascii_hexdigit() {
            out.push(c.to_ascii_lowercase());
        }
    }
    while out.len() < 8 {
        out.push('0');
    }
    format!("0x{out}")
}

/// Two-letter Engine API `ClientCode` (execution-apis identification.md).
/// `XO` (xOneRS) collides with no code in the list; the spec allows any unused two-letter code.
/// Earlier builds, v0.2.11 included, answer `XR`.
const CLIENT_CODE: &str = "XO";

fn client_version(_c: &Ctx, _p: &crate::types::Params) -> Result<Value, RpcError> {
    Ok(json!([{
        "code": CLIENT_CODE,
        "name": "xone",
        "version": env!("CARGO_PKG_VERSION"),
        "commit": four_byte_hex(option_env!("XONE_GIT_SHA").unwrap_or("")),
    }]))
}

pub(crate) fn payload_status(s: EngineStatus) -> Value {
    match s {
        EngineStatus::Valid { latest_valid } => json!({
            "status": "VALID",
            "latestValidHash": h256(latest_valid),
            "validationError": Value::Null,
        }),
        EngineStatus::Invalid {
            latest_valid,
            error,
        } => json!({
            "status": "INVALID",
            "latestValidHash": latest_valid.map(h256).unwrap_or(Value::Null),
            "validationError": error,
        }),
        EngineStatus::Syncing => json!({
            "status": "SYNCING",
            "latestValidHash": Value::Null,
            "validationError": Value::Null,
        }),
        EngineStatus::Accepted => json!({
            "status": "ACCEPTED",
            "latestValidHash": Value::Null,
            "validationError": Value::Null,
        }),
    }
}

/// `PayloadStatusV2` (Bogota): the V1 status plus `inclusionListSatisfied`, a boolean for VALID and
/// `null` otherwise.
fn payload_status_v2(s: EngineStatus, satisfied: Option<bool>) -> Value {
    let valid = matches!(s, EngineStatus::Valid { .. });
    let mut o = payload_status(s);
    o["inclusionListSatisfied"] = match satisfied {
        Some(b) if valid => Value::Bool(b),
        _ => Value::Null,
    };
    o
}

/// Whether block `hash` satisfies `list` (EIP-7805), judged on the state after the block's
/// transactions and before its withdrawals, with `size` its `payload_size`. A block the node
/// cannot read is not judged (`None`).
fn il_satisfied(c: &Ctx, hash: B256, list: &[Bytes], size: usize) -> Option<bool> {
    let b = c.be.chain.block(hash)?;
    let h = &b.header;
    let spec = c.be.chain.spec();
    let rules = xone_evm::spec::rules_at(spec, h.number, h.timestamp, h.difficulty).ok()?;
    let gas = xone_evm::gas::IntrinsicTables::new(&rules);
    // EIP-3860, and EIP-7954 from Amsterdam
    let max_initcode = if spec.is_amsterdam_at(h.number, h.timestamp) {
        2 * 65_536
    } else {
        2 * 24_576
    };
    let withdrawn: Vec<(Address, U256)> = b
        .withdrawals
        .iter()
        .flatten()
        .filter_map(decode_withdrawal)
        .map(|w| {
            (
                w.address,
                U256::from(w.amount) * U256::from(1_000_000_000u64),
            )
        })
        .collect();
    let sender = |a: Address| {
        let acct = c.be.state.query(hash, |s| s.account(a)).ok().flatten()?;
        let paid: U256 = withdrawn.iter().filter(|w| w.0 == a).map(|w| w.1).sum();
        let has_code = acct.code_hash != alloy_primitives::KECCAK256_EMPTY
            && c.be
                .state
                .code(acct.code_hash)
                .is_none_or(|code| !(code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00])));
        Some(crate::focil::Sender {
            nonce: acct.nonce,
            balance: acct.balance.low().saturating_sub(paid),
            has_code,
        })
    };
    // the header holds max(execution, state) gas only; the node keeps the two counters of the
    // blocks it executed recently, and the header value stands in for both when it has none
    let room = crate::focil::Room::of(
        h.gas_limit,
        h.gas_used,
        c.be.chain.block_gas_dims(hash),
        h.base_fee?,
        size,
    );
    Some(crate::focil::satisfied(
        list,
        &b.txs,
        &room,
        |r| crate::focil::decode(r, spec.chain_id, &rules, &gas, max_initcode),
        sender,
    ))
}

/// `engine_getInclusionListV1()`: transactions from the pool for the next block. -38005 unless
/// Bogota is scheduled and already on by the clock.
fn get_inclusion_list(c: &Ctx, _p: &crate::types::Params) -> Result<Value, RpcError> {
    let spec = c.be.chain.spec();
    if !spec.ethereum_rules {
        return Err(RpcError::method_not_found("engine_getInclusionListV1"));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    check_fork(spec.is_bogota_at(c.be.chain.head().0.saturating_add(1), now))?;
    let chain_id = spec.chain_id;
    // the lowest-nonce pending transaction of each sender: each entry is valid on its own
    let pending: Vec<Bytes> =
        c.be.pool
            .content()
            .0
            .into_values()
            .filter_map(|v| v.into_iter().next())
            .collect();
    // --engine.vops-profiles (devnets only, off by default): drop what EIP-8369 Profile 1 does not
    // cover, judged on the node's own state at the head. Off: the list is as before.
    let vops = c.limits.vops_profiles;
    let (_, head_hash) = c.be.chain.head();
    let head_base_fee = c.be.chain.block(head_hash).and_then(|b| b.header.base_fee);
    let list = crate::focil::build(pending, |r| {
        let t = xone_executor::tx::decode_stored(r, chain_id, None).ok()?;
        let mut skip = crate::focil::skipped(t.ty, t.blob_hashes.len());
        if vops && !skip {
            let sender =
                c.be.state
                    .query(head_hash, |s| s.account(t.from))
                    .ok()
                    .flatten()
                    .map(|acct| crate::focil::Sender {
                        nonce: acct.nonce,
                        balance: acct.balance.low(),
                        has_code: acct.code_hash != alloy_primitives::KECCAK256_EMPTY
                            && c.be.state.code(acct.code_hash).is_none_or(|code| {
                                !(code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]))
                            }),
                    });
            let cand = crate::vops::Candidate {
                ty: t.ty,
                blob_hashes: t.blob_hashes.len(),
                nonce: t.nonce,
                cost: U256::from(t.gas)
                    .saturating_mul(t.gas_price)
                    .saturating_add(t.value),
                fee_cap: t.gas_price,
            };
            skip = !crate::vops::keep(&cand, sender, head_base_fee);
        }
        Some((t.gas_price_u128(), skip))
    });
    Ok(Value::Array(
        list.iter()
            .map(|r| Value::String(format!("0x{}", alloy_primitives::hex::encode(r))))
            .collect(),
    ))
}

pub(crate) fn forkchoice(
    c: &Ctx,
    p: &crate::types::Params,
    version: u8,
) -> Result<Value, RpcError> {
    let obj = p.obj(0)?;
    let field = |k: &str| -> Result<B256, RpcError> {
        let v = obj
            .get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))?;
        parse_hash(v)
    };
    let head = field("headBlockHash")?;
    let safe = field("safeBlockHash")?;
    let finalized = field("finalizedBlockHash")?;
    let (attrs, mut deferred_err) = match p.opt(1) {
        None | Some(Value::Null) => (None, None),
        Some(v) => match parse_attrs(v, version) {
            Ok(a) => (Some(a), None),
            // Engine API: -38003 is returned only after checking SYNCING/INVALID and applying forkchoice.
            Err(e) if e.code == -38003 => (None, Some(e)),
            Err(e) => return Err(e),
        },
    };
    let mut custody = None;
    if version >= 4 {
        // `custodyColumns` (amsterdam.md): `null` or 16 bytes, else -32602.
        match p.opt(2) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                custody = decode_bytes(s)
                    .ok()
                    .and_then(|b| <[u8; 16]>::try_from(&b[..]).ok());
                if custody.is_none() {
                    return Err(RpcError::invalid_params("custodyColumns must be 16 bytes"));
                }
            }
            Some(_) => return Err(RpcError::invalid_params("custodyColumns must be 16 bytes")),
        }
    }
    if !c.be.chain.spec().ethereum_rules {
        if let Some(e) = deferred_err {
            return Err(e);
        }
        // Keep the historical stub for any unexpected XDC authrpc caller: VALID only
        // when the hashes are already canonical, otherwise SYNCING, no payloadId.
        return legacy_forkchoice(c, head, safe, finalized);
    }
    if deferred_err.is_none() {
        if let (Some(a), Some(h)) = (&attrs, c.be.chain.engine_header(head)) {
            let spec = c.be.chain.spec();
            if let Err(e) = check_fork(fcu_fork_ok(
                fork_of(spec, h.number.saturating_add(1), a.timestamp),
                version,
            )) {
                deferred_err = Some(e);
            }
        }
    }
    // EIP-8070: adopt the set; a null value keeps the old one and never fails the update.
    if let Some(m) = custody {
        c.be.chain.engine_set_custody(m);
    }
    let send_attrs = if deferred_err.is_some() { None } else { attrs };
    let (status, payload_id) =
        c.be.chain
            .engine_forkchoice(head, safe, finalized, send_attrs)?;
    if let Some(e) = deferred_err {
        if matches!(status, EngineStatus::Valid { .. }) {
            return Err(e);
        }
    }
    let status_json = if version >= 5 {
        // a VALID head answers whether its payload satisfied the list it came with (a payload
        // seen without one has nothing to satisfy)
        let sat = match &status {
            EngineStatus::Valid { latest_valid } => Some(
                crate::focil::retained(*latest_valid)
                    .and_then(|(l, n)| il_satisfied(c, *latest_valid, &l, n))
                    .unwrap_or(true),
            ),
            _ => None,
        };
        payload_status_v2(status, sat)
    } else {
        payload_status(status)
    };
    let mut out = json!({ "payloadStatus": status_json, "payloadId": Value::Null });
    if let Some(id) = payload_id {
        out["payloadId"] = Value::String(format!("0x{}", alloy_primitives::hex::encode(id)));
    }
    Ok(out)
}

fn legacy_forkchoice(c: &Ctx, head: B256, safe: B256, finalized: B256) -> Result<Value, RpcError> {
    let canonical = |h: B256| {
        c.be.chain
            .header(h)
            .is_some_and(|hdr| c.be.chain.hash_by_number(hdr.number) == Some(h))
    };
    let syncing = json!({
        "payloadStatus": payload_status(EngineStatus::Syncing),
        "payloadId": Value::Null,
    });
    if !canonical(head) {
        return Ok(syncing);
    }
    for h in [safe, finalized] {
        if !h.is_zero() && !canonical(h) {
            return Ok(syncing);
        }
    }
    let number = |h: B256| {
        if h.is_zero() {
            None
        } else {
            c.be.chain.header(h).map(|hdr| hdr.number)
        }
    };
    c.be.chain
        .set_engine_forkchoice(number(safe), number(finalized));
    Ok(json!({
        "payloadStatus": payload_status(EngineStatus::Valid { latest_valid: head }),
        "payloadId": Value::Null,
    }))
}

pub(crate) fn new_payload(
    c: &Ctx,
    p: &crate::types::Params,
    version: u8,
) -> Result<Value, RpcError> {
    if !c.be.chain.spec().ethereum_rules {
        return Err(RpcError::method_not_found("engine_newPayload"));
    }
    let payload = parse_payload(p, version)?;
    let h = &payload.header;
    let spec = c.be.chain.spec();
    let f = fork_of(spec, h.number, h.timestamp);
    check_fork(new_payload_fork_ok(f, version))?;
    if spec.ethereum_rules {
        if f < Fork::Shanghai && payload.withdrawals.is_some() {
            return Err(RpcError::invalid_params(
                "withdrawals are not allowed before Shanghai",
            ));
        }
        if f >= Fork::Shanghai && payload.withdrawals.is_none() {
            return Err(RpcError::invalid_params(
                "Shanghai+ payload requires withdrawals",
            ));
        }
    }
    // amsterdam.md: a `blockAccessList` that is not the RLP of a block access list is INVALID.
    if payload
        .block_access_list
        .as_ref()
        .is_some_and(|b| !xone_executor::is_block_access_list(b))
    {
        return Ok(payload_status(EngineStatus::Invalid {
            latest_valid: None,
            error: "invalid block access list".into(),
        }));
    }
    let (hash, list) = (payload.claimed_hash, payload.inclusion_list.clone());
    let size = crate::focil::payload_size(
        &payload.transactions,
        payload.block_access_list.as_ref(),
        payload.execution_requests.as_deref().unwrap_or(&[]),
    );
    let status = c.be.chain.engine_new_payload(payload)?;
    if version < 6 {
        return Ok(payload_status(status));
    }
    // EIP-7805: keep the list of a payload we hold, and judge a VALID one against it
    let held = matches!(status, EngineStatus::Valid { .. } | EngineStatus::Accepted);
    let list = list.unwrap_or_else(Vec::new);
    let sat = match status {
        EngineStatus::Valid { .. } => il_satisfied(c, hash, &list, size),
        _ => None,
    };
    if held {
        crate::focil::retain(hash, list, size);
    }
    Ok(payload_status_v2(status, sat))
}

fn get_payload(c: &Ctx, p: &crate::types::Params, version: u8) -> Result<Value, RpcError> {
    let id = parse_payload_id(p.str(0)?)?;
    let built = c.be.chain.engine_get_payload(id)?;
    let h = &built.header;
    check_fork(get_payload_fork_ok(
        fork_of(c.be.chain.spec(), h.number, h.timestamp),
        version,
    ))?;
    let exec = execution_payload_json(&built);
    let mut envelope = match version {
        1 => return Ok(exec),
        2 => json!({ "executionPayload": exec, "blockValue": qty_u256(built.block_value) }),
        _ => {
            let mut o = json!({
                "executionPayload": exec,
                "blockValue": qty_u256(built.block_value),
                "blobsBundle": {
                    "commitments": hex_list(&built.blobs_bundle.commitments),
                    "proofs": hex_list(&built.blobs_bundle.proofs),
                    "blobs": hex_list(&built.blobs_bundle.blobs),
                },
                "shouldOverrideBuilder": false,
            });
            if version >= 4 {
                o["executionRequests"] = hex_list(&built.requests);
            }
            o
        }
    };
    // geth `forkchoiceUpdatedWithWitness*`
    crate::engine_ext::attach_witness(c, p.str(0)?, &built, &mut envelope)?;
    Ok(envelope)
}

fn hex_list(v: &[alloy_primitives::Bytes]) -> Value {
    Value::Array(
        v.iter()
            .map(|b| Value::String(format!("0x{}", alloy_primitives::hex::encode(b))))
            .collect(),
    )
}

fn payload_bodies_by_hash(
    c: &Ctx,
    p: &crate::types::Params,
    version: u8,
) -> Result<Value, RpcError> {
    let arr = p
        .opt(0)
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("expected an array of hashes"))?;
    if arr.len() > MAX_BODIES {
        return Err(too_large());
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut bals = BAL_PER_REQUEST;
    for v in arr {
        let h = parse_hash(
            v.as_str()
                .ok_or_else(|| RpcError::invalid_params("expected a hash"))?,
        )?;
        out.push(body_item(c, h, version, &mut bals));
    }
    Ok(Value::Array(out))
}

fn payload_bodies_by_range(
    c: &Ctx,
    p: &crate::types::Params,
    version: u8,
) -> Result<Value, RpcError> {
    let start = parse_quantity_value(p.opt(0).unwrap_or(&Value::Null))?;
    let count = parse_quantity_value(p.opt(1).unwrap_or(&Value::Null))?;
    if start == 0 || count == 0 {
        return Err(RpcError::invalid_params("start and count must be > 0"));
    }
    if count > 1024 {
        return Err(too_large());
    }
    let (head, _) = c.be.chain.head();
    let mut out = Vec::new();
    let mut bals = BAL_PER_REQUEST;
    for n in start..start.saturating_add(count) {
        if n > head {
            break;
        }
        let Some(h) = c.be.chain.hash_by_number(n) else {
            out.push(Value::Null);
            continue;
        };
        out.push(body_item(c, h, version, &mut bals));
    }
    Ok(Value::Array(out))
}

/// execution-apis `common.md`: at most 1024 bodies per `getPayloadBodies*` request.
const MAX_BODIES: usize = 1024;

/// execution-apis `common.md` error codes.
const TOO_LARGE_REQUEST: i64 = -38004;
const UNSUPPORTED_FORK: i64 = -38005;

/// Block access lists are not stored: a V2 body re-executes its block to rebuild one. A request
/// rebuilds at most this many; later Amsterdam bodies answer `blockAccessList: null`, which
/// `amsterdam.md` allows for data that is not available.
const BAL_PER_REQUEST: usize = 16;

fn too_large() -> RpcError {
    RpcError::new(TOO_LARGE_REQUEST, "Too large request")
}

/// The Engine API fork of a payload, from its number and timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fork {
    Paris,
    Shanghai,
    Cancun,
    Prague,
    /// Osaka and its BPO forks.
    Osaka,
    Amsterdam,
    /// EIP-7805 inclusion lists.
    Bogota,
}

pub(crate) fn fork_of(spec: &xone_chainspec::ChainSpec, n: u64, time: u64) -> Fork {
    if spec.is_bogota_at(n, time) {
        Fork::Bogota
    } else if spec.is_amsterdam_at(n, time) {
        Fork::Amsterdam
    } else if spec.is_osaka_at(n, time) {
        Fork::Osaka
    } else if spec.is_prague_at(n, time) {
        Fork::Prague
    } else if spec.is_cancun_at(n, time) {
        Fork::Cancun
    } else if spec.is_shanghai_at(n, time) {
        Fork::Shanghai
    } else {
        Fork::Paris
    }
}

/// `newPayloadVn` fork windows (execution-apis cancun/prague/amsterdam `.md`): V2 before Cancun,
/// V3 in Cancun, V4 in Prague and Osaka, V5 in Amsterdam and Bogota, V6 in Bogota. V1 is left to the
/// field checks (a Shanghai payload fails on its withdrawals with -32602, as geth). V5 stays open in
/// Bogota because the Bogota devnets run the EL frame-transaction fork under a consensus client that is
/// still on Gloas: it sends `newPayloadV5` for every payload after the EL fork time, and V6 only comes
/// with inclusion lists (EIP-7805) on the consensus side.
pub(crate) fn new_payload_fork_ok(f: Fork, version: u8) -> bool {
    match version {
        1 => true,
        2 => f < Fork::Cancun,
        3 => f == Fork::Cancun,
        4 => matches!(f, Fork::Prague | Fork::Osaka),
        5 => matches!(f, Fork::Amsterdam | Fork::Bogota),
        _ => f == Fork::Bogota,
    }
}

/// `forkchoiceUpdatedVn` attribute fork windows: V2 before Cancun (cancun.md), V3 in Cancun,
/// Prague and Osaka (prague.md, amsterdam.md), V4 in Amsterdam and Bogota (same reason as
/// `newPayloadV5`), V5 in Bogota (bogota.md). V1 is left to the field checks.
pub(crate) fn fcu_fork_ok(f: Fork, version: u8) -> bool {
    match version {
        1 => true,
        2 => f < Fork::Cancun,
        3 => matches!(f, Fork::Cancun | Fork::Prague | Fork::Osaka),
        4 => matches!(f, Fork::Amsterdam | Fork::Bogota),
        _ => f == Fork::Bogota,
    }
}

/// `getPayloadVn` fork windows: V3 in Cancun, V4 in Prague, V5 in Osaka, V6 from Amsterdam (cancun/prague/osaka/amsterdam
/// `.md`; bogota.md defines no newer getter); V2 before Cancun (cancun.md); V1 keeps answering.
fn get_payload_fork_ok(f: Fork, version: u8) -> bool {
    match version {
        1 => true,
        2 => f < Fork::Cancun,
        3 => f == Fork::Cancun,
        4 => f == Fork::Prague,
        5 => f == Fork::Osaka,
        _ => f >= Fork::Amsterdam,
    }
}

pub(crate) fn check_fork(ok: bool) -> Result<(), RpcError> {
    if ok {
        Ok(())
    } else {
        Err(RpcError::new(UNSUPPORTED_FORK, "Unsupported fork"))
    }
}

fn get_blobs(c: &Ctx, p: &crate::types::Params, version: u8) -> Result<Value, RpcError> {
    let arr = p
        .opt(0)
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("expected an array of versioned hashes"))?;
    if arr.len() > MAX_BLOB_HASHES {
        return Err(RpcError::new(-38004, "Too large request"));
    }
    let hashes = arr
        .iter()
        .map(|v| v.as_str().and_then(|s| s.parse::<B256>().ok()))
        .collect::<Option<Vec<B256>>>()
        .ok_or_else(|| RpcError::invalid_params("expected an array of versioned hashes"))?;
    // geth `GetBlobsV1` / `GetBlobsV2`: V1 until Osaka, V2 and V3 from Osaka, at the head.
    let (n, head) = c.be.chain.head();
    let time = c.be.chain.header(head).map_or(0, |h| h.timestamp);
    let osaka = c.be.chain.spec().is_osaka_at(n, time);
    check_fork((version == 1) != osaka)?;
    if version == 4 {
        return get_blobs_v4(c, p, &hashes);
    }
    let items = blob_items(version, c.be.pool.blobs(&hashes));
    let hit = items.iter().filter(|v| !v.is_null()).count();
    let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
    GET_BLOBS[0].fetch_add(n(hit), Relaxed);
    GET_BLOBS[1].fetch_add(n(items.len() - hit), Relaxed);
    Ok(collapse(version, items))
}

/// `engine_getBlobsV4` (`amsterdam.md`): per hash, the cells at the set bits of the 16-byte
/// `indices_bitarray` (bit `i` is byte `i / 8`, bit `i % 8`, least significant first, as the eth/72
/// custody bitmap) with their cell proofs, in ascending index order. A hash without a full
/// sidecar is null; the whole answer is null while syncing.
fn get_blobs_v4(c: &Ctx, p: &crate::types::Params, hashes: &[B256]) -> Result<Value, RpcError> {
    let want = parse_cell_mask(p.opt(1))?;
    if c.be.chain.syncing().is_some() {
        return Ok(Value::Null);
    }
    let mut out = Vec::with_capacity(hashes.len());
    let (mut hit, mut miss) = (0u64, 0u64);
    for found in c.be.pool.blobs(hashes) {
        let item = found.and_then(|(blob, proofs)| cells_item(&blob, &proofs, &want));
        if item.is_some() {
            hit += 1;
        } else {
            miss += 1;
        }
        out.push(item.unwrap_or(Value::Null));
    }
    GET_BLOBS[0].fetch_add(hit, Relaxed);
    GET_BLOBS[1].fetch_add(miss, Relaxed);
    Ok(Value::Array(out))
}

/// The cell indices set in a 16-byte `indices_bitarray`, ascending.
fn parse_cell_mask(v: Option<&Value>) -> Result<Vec<usize>, RpcError> {
    let mask = v
        .and_then(Value::as_str)
        .and_then(|s| alloy_primitives::hex::decode(s).ok())
        .filter(|b| b.len() == 16)
        .ok_or_else(|| RpcError::invalid_params("expected a 16-byte indices bitarray"))?;
    Ok((0..xone_evm::kzg::CELLS_PER_EXT_BLOB)
        .filter(|i| (mask[i / 8] >> (i % 8)) & 1 == 1)
        .collect())
}

/// `BlobCellsAndProofsV1` for the `want` cells of one pooled blob; `None` without a full cell-proof
/// vector or when the cells cannot be computed.
fn cells_item(blob: &[u8], proofs: &[Bytes], want: &[usize]) -> Option<Value> {
    if proofs.len() != xone_evm::kzg::CELLS_PER_EXT_BLOB {
        return None;
    }
    let cells = xone_evm::kzg::compute_cells(blob).ok()?;
    let hex = |b: &[u8]| Value::String(format!("0x{}", alloy_primitives::hex::encode(b)));
    Some(json!({
        "blob_cells": want.iter().map(|&i| hex(&cells[i])).collect::<Vec<_>>(),
        "proofs": want.iter().map(|&i| hex(&proofs[i])).collect::<Vec<_>>(),
    }))
}

/// Versioned hashes `engine_getBlobs*` found with a full sidecar, and missed.
static GET_BLOBS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// `(hit, miss)` of `engine_getBlobs*` per versioned hash since start.
pub fn get_blobs_counts() -> (u64, u64) {
    (GET_BLOBS[0].load(Relaxed), GET_BLOBS[1].load(Relaxed))
}

/// execution-apis `cancun.md` / `osaka.md`: at most 128 versioned hashes per `getBlobs` call.
const MAX_BLOB_HASHES: usize = 128;

/// The `getBlobs` answer from the pool's `(blob, proofs)` per hash. V1 is `{blob, proof}` or a
/// null per blob; V2 is all or nothing, `{blob, proofs}` with the cell proofs, so one missing blob
/// makes the whole result null (`osaka.md`; Lighthouse refuses a V2 array that holds a null);
/// V3 is V2 with a null per missing blob. A sidecar of the other version is missing.
#[cfg(test)]
fn blobs_json(version: u8, found: Vec<Option<(Bytes, Vec<Bytes>)>>) -> Value {
    collapse(version, blob_items(version, found))
}

/// One answer item per hash: the sidecar, or null when it is missing or of the other version.
fn blob_items(version: u8, found: Vec<Option<(Bytes, Vec<Bytes>)>>) -> Vec<Value> {
    let hex = |b: &Bytes| Value::String(format!("0x{}", alloy_primitives::hex::encode(b)));
    let per = if version == 1 {
        1
    } else {
        xone_evm::kzg::CELLS_PER_EXT_BLOB
    };
    found
        .into_iter()
        .map(|f| match f {
            Some((blob, proofs)) if proofs.len() == per => {
                if version == 1 {
                    json!({"blob": hex(&blob), "proof": hex(&proofs[0])})
                } else {
                    json!({"blob": hex(&blob), "proofs": proofs.iter().map(hex).collect::<Vec<_>>()})
                }
            }
            _ => Value::Null,
        })
        .collect()
}

/// V2 is all or nothing: one missing blob makes the whole answer null.
fn collapse(version: u8, items: Vec<Value>) -> Value {
    if version == 2 && items.iter().any(Value::is_null) {
        return Value::Null;
    }
    Value::Array(items)
}

/// One `getPayloadBodiesBy*` item. V2 adds `blockAccessList`: the RLP for an Amsterdam block,
/// null before the fork or when `budget` rebuilds are spent or the rebuild fails.
fn body_item(c: &Ctx, h: B256, version: u8, budget: &mut usize) -> Value {
    let o = body_json(c.be.chain.engine_payload_body(h));
    if version < 2 || o.is_null() {
        return o;
    }
    let amsterdam =
        c.be.chain
            .header(h)
            .is_some_and(|x| c.be.chain.spec().is_amsterdam_at(x.number, x.timestamp));
    with_bal(o, amsterdam, budget, || {
        c.be.state.raw_block_access_list(h, c.cancel).ok().flatten()
    })
}

/// Adds `blockAccessList` to a body: `fetch()` for an Amsterdam block while `budget` lasts. A
/// backend that keeps recent lists answers `fetch` without re-execution; one that does not costs a
/// re-execution, which is what `budget` bounds.
fn with_bal(
    mut body: Value,
    amsterdam: bool,
    budget: &mut usize,
    fetch: impl FnOnce() -> Option<Bytes>,
) -> Value {
    body["blockAccessList"] = Value::Null;
    if amsterdam && *budget > 0 {
        *budget -= 1;
        if let Some(raw) = fetch() {
            body["blockAccessList"] =
                Value::String(format!("0x{}", alloy_primitives::hex::encode(raw)));
        }
    }
    body
}

fn body_json(body: Option<(Vec<Bytes>, Option<Vec<Bytes>>)>) -> Value {
    let Some((txs, withdrawals)) = body else {
        return Value::Null;
    };
    let tx = |b: &Bytes| Value::String(format!("0x{}", alloy_primitives::hex::encode(b)));
    let mut o = json!({ "transactions": txs.iter().map(tx).collect::<Vec<_>>() });
    o["withdrawals"] = match withdrawals {
        None => Value::Null,
        Some(w) => Value::Array(w.iter().filter_map(decode_withdrawal_json).collect()),
    };
    o
}

fn parse_payload_id(s: &str) -> Result<[u8; 8], RpcError> {
    let raw =
        crate::types::parse_bytes(s).map_err(|_| RpcError::invalid_params("invalid payload id"))?;
    if raw.len() != 8 {
        return Err(RpcError::invalid_params("payload id must be 8 bytes"));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&raw);
    Ok(id)
}

/// Public for the `engine_payload` fuzz target.
pub fn parse_attrs(v: &Value, version: u8) -> Result<EngineAttrs, RpcError> {
    let o = v
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("payloadAttributes must be an object"))?;
    let str_field = |k: &str| -> Result<&str, RpcError> {
        o.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))
    };
    let withdrawals = match o.get("withdrawals") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_withdrawals(v)?),
    };
    if version == 1 && withdrawals.is_some() {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    let parent_beacon_root = match o.get("parentBeaconBlockRoot") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(parse_hash(s)?),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "parentBeaconBlockRoot must be a hash",
            ));
        }
    };
    if version <= 2 && parent_beacon_root.is_some() {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    if version >= 3 && (withdrawals.is_none() || parent_beacon_root.is_none()) {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    // `PayloadAttributesV4` (amsterdam.md) carries both new fields; a missing one is -38003.
    let slot_number = opt_qty(o.get("slotNumber"))?;
    let target_gas_limit = opt_qty(o.get("targetGasLimit"))?;
    if version >= 4 && (slot_number.is_none() || target_gas_limit.is_none()) {
        return Err(RpcError::new(-38003, "Invalid payload attributes"));
    }
    // `PayloadAttributesV5` (bogota.md): `inclusionListTransactions` is required.
    let inclusion_list = if version >= 5 {
        match o.get("inclusionListTransactions") {
            Some(v) => Some(
                parse_il(Some(v))
                    .map_err(|_| RpcError::new(-38003, "Invalid payload attributes"))?,
            ),
            None => return Err(RpcError::new(-38003, "Invalid payload attributes")),
        }
    } else {
        None
    };
    Ok(EngineAttrs {
        inclusion_list,
        slot_number,
        target_gas_limit,
        timestamp: parse_quantity(str_field("timestamp")?)?,
        prev_randao: parse_hash(str_field("prevRandao")?)?,
        suggested_fee_recipient: parse_address(str_field("suggestedFeeRecipient")?)?,
        withdrawals,
        parent_beacon_root,
    })
}

/// Public for the `engine_payload` fuzz target.
pub fn parse_payload(p: &crate::types::Params, version: u8) -> Result<EngineNewPayload, RpcError> {
    let obj = p.obj(0)?;
    let s = |k: &str| -> Result<&str, RpcError> {
        obj.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))
    };
    let transactions = match obj.get("transactions") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                let t = v
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params("transaction must be hex"))?;
                let raw = crate::types::parse_bytes(t)?;
                Ok(Bytes::from(raw))
            })
            .collect::<Result<Vec<_>, RpcError>>()?,
        _ => return Err(RpcError::invalid_params("missing transactions")),
    };
    let withdrawals = match obj.get("withdrawals") {
        None | Some(Value::Null) => {
            if version >= 2 {
                // V2+ may still omit withdrawals pre-Shanghai; the backend checks the fork.
                None
            } else {
                None
            }
        }
        Some(v) => Some(parse_withdrawals(v)?),
    };
    if version == 1 && withdrawals.is_some() {
        return Err(RpcError::invalid_params(
            "withdrawals are not allowed in newPayloadV1",
        ));
    }
    let blob_gas_used = opt_qty(obj.get("blobGasUsed"))?;
    let excess_blob_gas = opt_qty(obj.get("excessBlobGas"))?;
    if version < 3 && (blob_gas_used.is_some() || excess_blob_gas.is_some()) {
        return Err(RpcError::invalid_params(
            "blob fields are not allowed before newPayloadV3",
        ));
    }
    if version >= 3 && (blob_gas_used.is_none() || excess_blob_gas.is_none()) {
        return Err(RpcError::invalid_params(
            "newPayloadV3 requires blobGasUsed and excessBlobGas",
        ));
    }
    let versioned_hashes = if version >= 3 {
        let arr = p
            .opt(1)
            .and_then(Value::as_array)
            .ok_or_else(|| RpcError::invalid_params("missing versionedHashes"))?;
        Some(
            arr.iter()
                .map(|v| {
                    parse_hash(
                        v.as_str()
                            .ok_or_else(|| RpcError::invalid_params("versioned hash"))?,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
        )
    } else {
        None
    };
    let parent_beacon = if version >= 3 {
        let s = p
            .opt(2)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("missing parentBeaconBlockRoot"))?;
        Some(parse_hash(s)?)
    } else {
        None
    };
    let execution_requests = if version >= 4 {
        let arr = p
            .opt(3)
            .and_then(Value::as_array)
            .ok_or_else(|| RpcError::invalid_params("missing executionRequests"))?;
        Some(
            arr.iter()
                .map(|v| {
                    let t = v
                        .as_str()
                        .ok_or_else(|| RpcError::invalid_params("request must be hex"))?;
                    let raw = crate::types::parse_bytes(t)?;
                    Ok(Bytes::from(raw))
                })
                .collect::<Result<Vec<_>, RpcError>>()
                .and_then(check_request_order)?,
        )
    } else {
        None
    };
    // `ExecutionPayloadV4` (amsterdam.md): `blockAccessList` is required, its keccak is the header
    // commitment; `slotNumber` is required.
    let block_access_list = if version >= 5 {
        Some(decode_bytes(s("blockAccessList")?)?)
    } else if obj.contains_key("blockAccessList") {
        // a field of a later payload version is a malformed payload (-32602), not an ignored key
        return Err(RpcError::invalid_params("unexpected blockAccessList"));
    } else {
        None
    };
    if version < 5 && obj.contains_key("slotNumber") {
        // EIP-7843: `slotNumber` belongs to the Amsterdam payload only; earlier versions reject it
        return Err(RpcError::invalid_params("unexpected slotNumber"));
    }
    let slot_number = if version >= 5 {
        Some(
            opt_qty(obj.get("slotNumber"))?
                .ok_or_else(|| RpcError::invalid_params("missing slotNumber"))?,
        )
    } else {
        None
    };
    // `newPayloadV6` (bogota.md): `inclusionList` is the fifth parameter, an array of DATA.
    let inclusion_list = if version >= 6 {
        Some(parse_il(p.opt(4))?)
    } else {
        None
    };
    let bloom = decode_bloom(s("logsBloom")?)?;
    let extra = decode_bytes(s("extraData")?)?;
    let number = parse_quantity(s("blockNumber")?)?;
    let mut header = Header {
        parent_hash: parse_hash(s("parentHash")?)?,
        uncle_hash: xone_executor::simulate::EMPTY_UNCLE_HASH,
        coinbase: parse_address(s("feeRecipient")?)?,
        state_root: parse_hash(s("stateRoot")?)?,
        tx_root: B256::ZERO, // filled after we know txs; payload does not carry tx root
        receipt_root: parse_hash(s("receiptsRoot")?)?,
        bloom,
        difficulty: U256::ZERO,
        number,
        gas_limit: parse_quantity(s("gasLimit")?)?,
        gas_used: parse_quantity(s("gasUsed")?)?,
        timestamp: parse_quantity(s("timestamp")?)?,
        extra_data: extra,
        mix_digest: parse_hash(s("prevRandao")?)?,
        nonce: Default::default(),
        validators: Bytes::new(),
        validator: Bytes::new(),
        penalties: Bytes::new(),
        layout: xone_primitives::HeaderLayout::Ethereum,
        base_fee: Some(parse_u256(s("baseFeePerGas")?)?),
        withdrawals_hash: withdrawals.as_ref().map(|w| withdrawals_root(w)),
        blob_gas_used,
        excess_blob_gas,
        parent_beacon_root: parent_beacon,
        requests_hash: execution_requests.as_ref().map(|r| requests_hash(r)),
        block_access_list_hash: block_access_list.as_ref().map(keccak256),
        slot_number,
        next_validators: Bytes::new(),
    };
    // Recompute the tx root from the provided transactions so hash checks use the body.
    header.tx_root = tx_root(&transactions);
    let claimed_hash = parse_hash(s("blockHash")?)?;
    Ok(EngineNewPayload {
        header,
        claimed_hash,
        transactions,
        withdrawals,
        versioned_hashes,
        execution_requests,
        block_access_list,
        inclusion_list,
    })
}

/// An inclusion list: an array of hex strings. An entry need not be a valid transaction (EIP-7805),
/// but it must be DATA.
fn parse_il(v: Option<&Value>) -> Result<Vec<Bytes>, RpcError> {
    v.and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("missing inclusionList"))?
        .iter()
        .map(|v| {
            decode_bytes(
                v.as_str()
                    .ok_or_else(|| RpcError::invalid_params("inclusion list entry must be hex"))?,
            )
        })
        .collect()
}

fn execution_payload_json(b: &EngineBuilt) -> Value {
    let hex = |b: &[u8]| format!("0x{}", alloy_primitives::hex::encode(b));
    let mut o = json!({
        "parentHash": h256(b.header.parent_hash),
        "feeRecipient": format!("{:#x}", b.header.coinbase),
        "stateRoot": h256(b.header.state_root),
        "receiptsRoot": h256(b.header.receipt_root),
        "logsBloom": hex(b.header.bloom.as_slice()),
        "prevRandao": h256(b.header.mix_digest),
        "blockNumber": qty(b.header.number),
        "gasLimit": qty(b.header.gas_limit),
        "gasUsed": qty(b.header.gas_used),
        "timestamp": qty(b.header.timestamp),
        "extraData": hex(&b.header.extra_data),
        "baseFeePerGas": qty_u256(b.header.base_fee.unwrap_or(U256::ZERO)),
        "blockHash": h256(b.header.hash()),
        "transactions": b.transactions.iter().map(|t| Value::String(hex(t))).collect::<Vec<_>>(),
    });
    if let Some(w) = &b.withdrawals {
        o["withdrawals"] = Value::Array(w.iter().filter_map(decode_withdrawal_json).collect());
    }
    if let Some(v) = b.header.blob_gas_used {
        o["blobGasUsed"] = Value::String(qty(v));
    }
    if let Some(v) = b.header.excess_blob_gas {
        o["excessBlobGas"] = Value::String(qty(v));
    }
    if let Some(bal) = &b.block_access_list {
        o["blockAccessList"] = Value::String(hex(bal));
    }
    if let Some(v) = b.header.slot_number {
        o["slotNumber"] = Value::String(qty(v));
    }
    o
}

fn parse_withdrawals(v: &Value) -> Result<Vec<Bytes>, RpcError> {
    let arr = v
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("withdrawals must be an array"))?;
    arr.iter()
        .map(|el| {
            let o = el
                .as_object()
                .ok_or_else(|| RpcError::invalid_params("withdrawal must be an object"))?;
            let qty_of = |k: &str| -> Result<u64, RpcError> {
                let s = o
                    .get(k)
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))?;
                parse_quantity(s)
            };
            let addr = o
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::invalid_params("missing address"))?;
            Ok(encode_withdrawal(
                qty_of("index")?,
                qty_of("validatorIndex")?,
                parse_address(addr)?,
                qty_of("amount")?,
            ))
        })
        .collect()
}

pub(crate) fn encode_withdrawal(
    index: u64,
    validator_index: u64,
    address: Address,
    amount: u64,
) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct W {
        index: u64,
        validator_index: u64,
        address: Address,
        amount: u64,
    }
    let mut out = Vec::new();
    W {
        index,
        validator_index,
        address,
        amount,
    }
    .encode(&mut out);
    Bytes::from(out)
}

#[derive(alloy_rlp::RlpDecodable)]
struct Withdrawal {
    index: u64,
    validator_index: u64,
    address: Address,
    /// Gwei.
    amount: u64,
}

fn decode_withdrawal(raw: &Bytes) -> Option<Withdrawal> {
    Withdrawal::decode(&mut raw.as_ref()).ok()
}

fn decode_withdrawal_json(raw: &Bytes) -> Option<Value> {
    let w = decode_withdrawal(raw)?;
    Some(json!({
        "index": qty(w.index),
        "validatorIndex": qty(w.validator_index),
        "address": format!("{:#x}", w.address),
        "amount": qty(w.amount),
    }))
}

pub(crate) fn withdrawals_root(w: &[Bytes]) -> B256 {
    alloy_trie::root::ordered_trie_root_encoded(w)
}

pub(crate) fn tx_root(txs: &[Bytes]) -> B256 {
    alloy_trie::root::ordered_trie_root_encoded(txs)
}

/// `engine_newPayloadV4` rule 3 (prague.md), kept by V5: -32602 when an `executionRequests`
/// element is 1 byte or shorter, or the type bytes are not strictly ascending (out of order or a
/// repeated type). Without this a malformed list only surfaces later as a block hash mismatch.
fn check_request_order(requests: Vec<Bytes>) -> Result<Vec<Bytes>, RpcError> {
    let mut last: Option<u8> = None;
    for r in &requests {
        if r.len() <= 1 {
            return Err(RpcError::invalid_params(
                "execution request with empty data",
            ));
        }
        if last.is_some_and(|t| r[0] <= t) {
            return Err(RpcError::invalid_params(
                "execution requests not in strictly ascending type order",
            ));
        }
        last = Some(r[0]);
    }
    Ok(requests)
}

fn requests_hash(requests: &[Bytes]) -> B256 {
    xone_executor::requests::requests_hash(requests)
}

fn parse_u256(s: &str) -> Result<U256, RpcError> {
    let s = s.trim();
    if matches!(s, "" | "0x" | "0X") {
        return Ok(U256::ZERO);
    }
    crate::types::parse_u256_hex(s).ok_or_else(|| RpcError::invalid_params("expected a quantity"))
}

fn parse_quantity_value(v: &Value) -> Result<u64, RpcError> {
    match v {
        Value::String(s) => parse_quantity(s),
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("expected a quantity")),
        _ => Err(RpcError::invalid_params("expected a quantity")),
    }
}

fn opt_qty(v: Option<&Value>) -> Result<Option<u64>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_quantity(s)?)),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| RpcError::invalid_params("expected a quantity")),
        Some(_) => Err(RpcError::invalid_params("expected a quantity")),
    }
}

pub(crate) fn decode_bytes(s: &str) -> Result<Bytes, RpcError> {
    let raw = crate::types::parse_bytes(s)?;
    Ok(Bytes::from(raw))
}

pub(crate) fn decode_bloom(s: &str) -> Result<alloy_primitives::Bloom, RpcError> {
    let raw =
        crate::types::parse_bytes(s).map_err(|_| RpcError::invalid_params("invalid logsBloom"))?;
    if raw.len() != 256 {
        return Err(RpcError::invalid_params("logsBloom must be 256 bytes"));
    }
    Ok(alloy_primitives::Bloom::from_slice(&raw))
}

fn qty(n: u64) -> String {
    format!("0x{n:x}")
}

fn qty_u256(n: U256) -> String {
    format!("0x{n:x}")
}

/// Deterministic 8-byte payload id for a head and its attributes.
pub fn payload_id(head: B256, a: &EngineAttrs) -> [u8; 8] {
    let mut buf = Vec::with_capacity(32 + 8 + 32 + 20);
    buf.extend_from_slice(head.as_slice());
    buf.extend_from_slice(&a.timestamp.to_be_bytes());
    buf.extend_from_slice(a.prev_randao.as_slice());
    buf.extend_from_slice(a.suggested_fee_recipient.as_slice());
    if let Some(w) = &a.withdrawals {
        buf.extend_from_slice(withdrawals_root(w).as_slice());
    }
    if let Some(b) = a.parent_beacon_root {
        buf.extend_from_slice(b.as_slice());
    }
    for v in [a.slot_number, a.target_gas_limit].into_iter().flatten() {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    if let Some(l) = &a.inclusion_list {
        for t in l {
            buf.extend_from_slice(keccak256(t).as_slice());
        }
    }
    let h = keccak256(&buf);
    let mut id = [0u8; 8];
    id.copy_from_slice(&h[..8]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    /// each method version answers only in its fork window.
    #[test]
    fn fork_windows_follow_the_execution_apis() {
        use Fork::*;
        assert!(new_payload_fork_ok(Shanghai, 2) && new_payload_fork_ok(Paris, 2));
        assert!(!new_payload_fork_ok(Cancun, 2));
        assert!(new_payload_fork_ok(Cancun, 3) && !new_payload_fork_ok(Prague, 3));
        assert!(new_payload_fork_ok(Osaka, 4) && !new_payload_fork_ok(Amsterdam, 4));
        assert!(new_payload_fork_ok(Amsterdam, 5) && !new_payload_fork_ok(Osaka, 5));
        assert!(new_payload_fork_ok(Prague, 1));
        assert!(get_payload_fork_ok(Cancun, 3) && !get_payload_fork_ok(Prague, 3));
        assert!(get_payload_fork_ok(Prague, 4) && !get_payload_fork_ok(Osaka, 4));
        assert!(get_payload_fork_ok(Osaka, 5) && !get_payload_fork_ok(Prague, 5));
        assert!(!get_payload_fork_ok(Amsterdam, 5));
        assert!(get_payload_fork_ok(Amsterdam, 6) && !get_payload_fork_ok(Osaka, 6));
        // cancun.md: getPayloadV2 / forkchoiceUpdatedV2 stop at Cancun
        assert!(get_payload_fork_ok(Shanghai, 2) && !get_payload_fork_ok(Cancun, 2));
        assert!(fcu_fork_ok(Shanghai, 2) && fcu_fork_ok(Paris, 2) && !fcu_fork_ok(Cancun, 2));
        // prague.md / amsterdam.md: forkchoiceUpdatedV3 spans Cancun to Osaka
        assert!(fcu_fork_ok(Cancun, 3) && fcu_fork_ok(Prague, 3) && fcu_fork_ok(Osaka, 3));
        assert!(!fcu_fork_ok(Shanghai, 3) && !fcu_fork_ok(Amsterdam, 3));
        // amsterdam.md / bogota.md: V4 in Amsterdam and Bogota (a Gloas consensus client under the EL
        // Bogota fork), V5 only in Bogota
        assert!(fcu_fork_ok(Amsterdam, 4) && !fcu_fork_ok(Osaka, 4) && fcu_fork_ok(Bogota, 4));
        assert!(fcu_fork_ok(Bogota, 5) && !fcu_fork_ok(Amsterdam, 5));
        assert!(fcu_fork_ok(Amsterdam, 1));
        let mut spec = xone_chainspec::apothem().with_ethereum_rules();
        let cfg = serde_json::json!({"shanghaiTime": 0, "cancunTime": 10, "pragueTime": 20});
        spec.eip7910 = xone_chainspec::eip7910::from_config(cfg.as_object().unwrap());
        assert_eq!(fork_of(&spec, 1, 9), Shanghai);
        assert_eq!(fork_of(&spec, 1, 10), Cancun);
        assert_eq!(fork_of(&spec, 1, 25), Prague);
        assert_eq!(check_fork(false).unwrap_err().code, -38005);
        assert_eq!(too_large().code, -38004);
    }

    #[test]
    fn get_blobs_v2_is_null_when_a_blob_is_missing() {
        assert_eq!(blobs_json(1, vec![None, None]), json!([null, null]));
        assert_eq!(blobs_json(2, vec![None, None]), Value::Null);
        assert_eq!(blobs_json(2, vec![]), json!([]));
    }

    /// blobs are served per version; fails on main (every answer was null).
    #[test]
    fn get_blobs_shapes_pool_sidecars_per_version() {
        let blob = Bytes::from(vec![1u8, 2]);
        let p = Bytes::from(vec![3u8]);
        let v0 = Some((blob.clone(), vec![p.clone()]));
        let v1 = Some((blob.clone(), vec![p.clone(); 128]));
        assert_eq!(
            blobs_json(1, vec![v0.clone(), None, v1.clone()]),
            json!([{"blob": "0x0102", "proof": "0x03"}, null, null])
        );
        let two = blobs_json(2, vec![v1.clone(), v1.clone()]);
        assert_eq!(two[1]["blob"], "0x0102");
        assert_eq!(two[1]["proofs"].as_array().unwrap().len(), 128);
        assert_eq!(blobs_json(2, vec![v1.clone(), v0.clone()]), Value::Null);
        let three = blobs_json(3, vec![None, v1]);
        assert!(three[0].is_null() && three[1]["proofs"][127] == "0x03");
        assert!(CAPABILITIES.contains(&"engine_getBlobsV3"));
        // getBlobs hit/miss: per hash, before V2 folds a miss into one null
        let items = blob_items(2, vec![Some((blob.clone(), vec![p.clone(); 128])), None]);
        assert_eq!(items.iter().filter(|v| !v.is_null()).count(), 1);
        assert_eq!(collapse(2, items), Value::Null);
    }

    /// no getBlobsV1 after Osaka, in the capability list.
    #[test]
    fn body_v2_adds_the_access_list_only_for_amsterdam_blocks_within_budget() {
        let body = || json!({"transactions": [], "withdrawals": []});
        let raw = || Some(Bytes::from_static(&[0xc0]));
        let mut budget = 2;
        let v = with_bal(body(), true, &mut budget, raw);
        assert_eq!(v["blockAccessList"], "0xc0");
        assert_eq!(v["transactions"], json!([]));
        assert_eq!(budget, 1);
        // before Amsterdam: null, no fetch, no budget spent
        let v = with_bal(body(), false, &mut budget, || {
            panic!("no fetch before the fork")
        });
        assert!(v["blockAccessList"].is_null() && budget == 1);
        // a miss is null and still costs a rebuild
        let v = with_bal(body(), true, &mut budget, || None);
        assert!(v["blockAccessList"].is_null() && budget == 0);
        // budget spent: null without a fetch
        let v = with_bal(body(), true, &mut budget, || panic!("budget is spent"));
        assert!(v["blockAccessList"].is_null());
    }

    #[test]
    fn blobs_v4_mask_is_lsb_first_and_exactly_16_bytes() {
        let m = |s: &str| parse_cell_mask(Some(&json!(s)));
        assert_eq!(
            m(&format!("0x{}", "00".repeat(16))).unwrap(),
            Vec::<usize>::new()
        );
        assert_eq!(m(&format!("0x01{}", "00".repeat(15))).unwrap(), vec![0]);
        assert_eq!(m(&format!("0x02{}", "00".repeat(15))).unwrap(), vec![1]);
        assert_eq!(m(&format!("0x{}80", "00".repeat(15))).unwrap(), vec![127]);
        assert_eq!(m(&format!("0x{}", "ff".repeat(16))).unwrap().len(), 128);
        for bad in [
            json!("0x00"),
            json!(5),
            json!(format!("0x{}", "00".repeat(17))),
        ] {
            assert_eq!(parse_cell_mask(Some(&bad)).unwrap_err().code, -32602);
        }
        assert_eq!(parse_cell_mask(None).unwrap_err().code, -32602);
    }

    #[test]
    fn blobs_v4_item_carries_only_the_wanted_cells_and_proofs() {
        let blob = vec![0u8; 131_072];
        let proofs: Vec<Bytes> = (0..128u8).map(|i| Bytes::from(vec![i])).collect();
        let cells = xone_evm::kzg::compute_cells(&blob).unwrap();
        let item = cells_item(&blob, &proofs, &[3, 9]).unwrap();
        assert_eq!(item["blob_cells"].as_array().unwrap().len(), 2);
        assert_eq!(item["proofs"], json!(["0x03", "0x09"]));
        assert_eq!(
            item["blob_cells"][1],
            Value::String(format!("0x{}", alloy_primitives::hex::encode(&cells[9])))
        );
        // a v0 sidecar (one proof) or a bad blob has no cells
        assert!(cells_item(&blob, &proofs[..1], &[0]).is_none());
        assert!(cells_item(&[1, 2], &proofs, &[0]).is_none());
        assert!(CAPABILITIES.contains(&"engine_getBlobsV4"));
        assert!(CAPABILITIES.contains(&"engine_getPayloadBodiesByHashV2"));
        assert!(CAPABILITIES.contains(&"engine_getPayloadBodiesByRangeV2"));
    }

    #[test]
    fn get_blobs_v1_ends_with_osaka() {
        use Fork::*;
        assert!(capabilities_at(Prague, false).any(|m| m == "engine_getBlobsV1"));
        assert!(!capabilities_at(Osaka, false).any(|m| m == "engine_getBlobsV1"));
        assert!(capabilities_at(Osaka, false).any(|m| m == "engine_getBlobsV2"));
        assert!(get_blobs_fork_ok(Prague, 1) && !get_blobs_fork_ok(Osaka, 1));
        assert!(get_blobs_fork_ok(Osaka, 2));
    }

    #[test]
    fn capabilities_include_the_required_methods() {
        for m in [
            "engine_newPayloadV3",
            "engine_forkchoiceUpdatedV3",
            "engine_getPayloadV3",
            "engine_exchangeCapabilities",
            "engine_getClientVersionV1",
            "engine_getPayloadBodiesByHashV1",
        ] {
            assert!(CAPABILITIES.contains(&m), "{m}");
        }
    }

    #[test]
    fn payload_ids_differ_when_attributes_differ() {
        let head = B256::repeat_byte(1);
        let mut a = EngineAttrs {
            timestamp: 10,
            prev_randao: B256::repeat_byte(2),
            suggested_fee_recipient: Address::ZERO,
            withdrawals: None,
            parent_beacon_root: None,
            slot_number: None,
            target_gas_limit: None,
            inclusion_list: None,
        };
        let x = payload_id(head, &a);
        a.timestamp = 11;
        let y = payload_id(head, &a);
        assert_ne!(x, y);
        a.timestamp = 10;
        assert_eq!(x, payload_id(head, &a));
    }

    fn params(v: &[Value]) -> crate::types::Params<'_> {
        crate::types::Params {
            v,
            head: 0,
            head_hash: B256::ZERO,
            finalized: None,
            safe: None,
            earliest: 0.into(),
        }
    }

    fn payload_json(extra: Value) -> Value {
        let mut o = json!({
            "parentHash": h256(B256::repeat_byte(1)),
            "feeRecipient": format!("{:#x}", Address::repeat_byte(2)),
            "stateRoot": h256(B256::repeat_byte(3)),
            "receiptsRoot": h256(B256::repeat_byte(4)),
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "prevRandao": h256(B256::repeat_byte(5)),
            "blockNumber": "0x5", "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": "0x9",
            "extraData": "0x", "baseFeePerGas": "0x7", "blockHash": h256(B256::ZERO),
            "transactions": [], "withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0",
        });
        for (k, v) in extra.as_object().unwrap() {
            o[k] = v.clone();
        }
        o
    }

    /// `newPayloadV5` reads `blockAccessList` and `slotNumber`; the keccak of the list is the
    /// header commitment, so the claimed block hash covers both.
    #[test]
    fn new_payload_v5_carries_the_access_list_and_slot() {
        let args = |o: Value| vec![o, json!([]), json!(h256(B256::repeat_byte(6))), json!([])];
        let bal = "0xc0";
        let v = args(payload_json(
            json!({"blockAccessList": bal, "slotNumber": "0x2a"}),
        ));
        let p = parse_payload(&params(&v), 5).unwrap();
        assert_eq!(p.header.slot_number, Some(42));
        assert_eq!(p.header.block_access_list_hash, Some(keccak256([0xc0])));
        assert_eq!(
            p.block_access_list.as_ref().map(|b| b.as_ref()),
            Some(&[0xc0u8][..])
        );
        // missing fields are -32602
        for o in [
            json!({"slotNumber": "0x1"}),
            json!({"blockAccessList": bal}),
        ] {
            let v = args(payload_json(o));
            assert_eq!(parse_payload(&params(&v), 5).unwrap_err().code, -32602);
        }
        // V4 has neither
        let v = args(payload_json(json!({})));
        let p = parse_payload(&params(&v), 4).unwrap();
        assert!(p.header.slot_number.is_none() && p.block_access_list.is_none());
        // a `blockAccessList` in a V4 payload is -32602 (Hive `bal_invalid_engine_payload_field_before_fork`)
        let v = args(payload_json(json!({"blockAccessList": bal})));
        assert_eq!(parse_payload(&params(&v), 4).unwrap_err().code, -32602);
        // so is a `slotNumber` (EEST `test_invalid_pre_fork_block_with_slot_number`)
        let v = args(payload_json(json!({"slotNumber": "0x1"})));
        assert_eq!(parse_payload(&params(&v), 4).unwrap_err().code, -32602);
    }

    /// `newPayloadV6` takes `inclusionList` as its fifth parameter (DATA entries, any bytes);
    /// V5 has none.
    #[test]
    fn new_payload_v6_carries_the_inclusion_list() {
        let o = payload_json(json!({"blockAccessList": "0xc0", "slotNumber": "0x2a"}));
        let args = |il: Value| {
            vec![
                o.clone(),
                json!([]),
                json!(h256(B256::repeat_byte(6))),
                json!([]),
                il,
            ]
        };
        // a malformed transaction is DATA all the same
        let v = args(json!(["0x01", "0xdeadbeef"]));
        let p = parse_payload(&params(&v), 6).unwrap();
        assert_eq!(p.inclusion_list.as_ref().map(Vec::len), Some(2));
        assert!(parse_payload(&params(&v), 5)
            .unwrap()
            .inclusion_list
            .is_none());
        // a missing list, a non-array, a non-hex entry: -32602
        for bad in [Value::Null, json!("0x01"), json!([1]), json!(["0xzz"])] {
            let v = args(bad);
            assert_eq!(parse_payload(&params(&v), 6).unwrap_err().code, -32602);
        }
    }

    /// `PayloadAttributesV5` needs `inclusionListTransactions` (-38003), and the payload id
    /// depends on the list.
    #[test]
    fn attributes_v5_need_the_inclusion_list() {
        let mut v = json!({
            "timestamp": "0xa", "prevRandao": h256(B256::repeat_byte(2)),
            "suggestedFeeRecipient": format!("{:#x}", Address::ZERO),
            "withdrawals": [], "parentBeaconBlockRoot": h256(B256::repeat_byte(3)),
            "slotNumber": "0x8", "targetGasLimit": "0x2faf080",
        });
        assert!(parse_attrs(&v, 4).unwrap().inclusion_list.is_none());
        assert_eq!(parse_attrs(&v, 5).unwrap_err().code, -38003);
        v["inclusionListTransactions"] = json!("0x01");
        assert_eq!(parse_attrs(&v, 5).unwrap_err().code, -38003);
        v["inclusionListTransactions"] = json!(["0x0102"]);
        let a = parse_attrs(&v, 5).unwrap();
        assert_eq!(a.inclusion_list.as_ref().map(Vec::len), Some(1));
        let mut b = a.clone();
        b.inclusion_list = Some(vec![]);
        assert_ne!(payload_id(B256::ZERO, &a), payload_id(B256::ZERO, &b));
    }

    /// V5 is Amsterdam and Bogota, V6 is Bogota only; the Bogota methods are offered only where
    /// Bogota is scheduled; `inclusionListSatisfied` is a boolean for VALID and `null` otherwise.
    #[test]
    fn bogota_windows_capabilities_and_status() {
        assert!(new_payload_fork_ok(Fork::Amsterdam, 5) && new_payload_fork_ok(Fork::Bogota, 5));
        assert!(!new_payload_fork_ok(Fork::Osaka, 5));
        assert!(new_payload_fork_ok(Fork::Bogota, 6) && !new_payload_fork_ok(Fork::Amsterdam, 6));
        assert!(Fork::Bogota > Fork::Amsterdam);
        let on = |b| {
            capabilities_at(Fork::Amsterdam, b)
                .filter(|m| BOGOTA.contains(m))
                .count()
        };
        assert_eq!((on(false), on(true)), (0, 3));
        for m in BOGOTA {
            assert!(CAPABILITIES.contains(m), "{m}");
        }
        let valid = EngineStatus::Valid {
            latest_valid: B256::ZERO,
        };
        assert_eq!(
            payload_status_v2(valid, Some(false))["inclusionListSatisfied"],
            json!(false)
        );
        let valid = EngineStatus::Valid {
            latest_valid: B256::ZERO,
        };
        assert_eq!(
            payload_status_v2(valid, Some(true))["inclusionListSatisfied"],
            json!(true)
        );
        for s in [EngineStatus::Syncing, EngineStatus::Accepted] {
            assert_eq!(
                payload_status_v2(s, Some(true))["inclusionListSatisfied"],
                Value::Null
            );
        }
    }

    /// The PQ devnet call set (Gloas on the beacon side, Amsterdam on the EL side, Bogota not
    /// scheduled) is offered, and none of it is gated on Bogota.
    #[test]
    fn pq_devnet_call_set_is_offered_without_bogota() {
        let offered: Vec<_> = capabilities_at(Fork::Amsterdam, false).collect();
        for m in [
            "engine_exchangeCapabilities",
            "engine_getClientVersionV1",
            "engine_forkchoiceUpdatedV4",
            "engine_newPayloadV5",
            "engine_getPayloadV6",
            "engine_getBlobsV2",
        ] {
            assert!(offered.contains(&m), "{m} not offered at Amsterdam");
            assert!(!BOGOTA.contains(&m), "{m} gated on Bogota");
        }
    }

    /// `PayloadAttributesV4` needs `slotNumber` and `targetGasLimit` (-38003 otherwise); the
    /// payload id depends on both.
    #[test]
    fn attributes_v4_need_slot_and_target_gas_limit() {
        let base = json!({
            "timestamp": "0xa", "prevRandao": h256(B256::repeat_byte(2)),
            "suggestedFeeRecipient": format!("{:#x}", Address::ZERO),
            "withdrawals": [], "parentBeaconBlockRoot": h256(B256::repeat_byte(3)),
        });
        assert!(parse_attrs(&base, 3).is_ok());
        assert_eq!(parse_attrs(&base, 2).unwrap_err().code, -38003);
        let mut missing_root = base.clone();
        missing_root["parentBeaconBlockRoot"] = Value::Null;
        assert_eq!(parse_attrs(&missing_root, 3).unwrap_err().code, -38003);
        let mut v1_wd = base.clone();
        v1_wd
            .as_object_mut()
            .unwrap()
            .remove("parentBeaconBlockRoot");
        assert_eq!(parse_attrs(&v1_wd, 1).unwrap_err().code, -38003);
        assert_eq!(parse_attrs(&base, 4).unwrap_err().code, -38003);
        let mut v4 = base.clone();
        v4["slotNumber"] = json!("0x8");
        assert_eq!(parse_attrs(&v4, 4).unwrap_err().code, -38003);
        v4["targetGasLimit"] = json!("0x2faf080");
        let a = parse_attrs(&v4, 4).unwrap();
        assert_eq!(
            (a.slot_number, a.target_gas_limit),
            (Some(8), Some(50_000_000))
        );
        let mut b = a.clone();
        b.slot_number = Some(9);
        assert_ne!(payload_id(B256::ZERO, &a), payload_id(B256::ZERO, &b));
    }

    /// the built payload shows `blockAccessList` and `slotNumber`; `getPayloadV6` is listed.
    #[test]
    fn built_payload_shows_the_access_list_and_slot() {
        let header = Header {
            slot_number: Some(7),
            ..Header::default()
        };
        let built = EngineBuilt {
            header,
            transactions: vec![],
            withdrawals: None,
            block_value: U256::ZERO,
            requests: vec![],
            blobs_bundle: Default::default(),
            block_access_list: Some(Bytes::from_static(&[0xc0])),
        };
        let j = execution_payload_json(&built);
        assert_eq!(
            (j["blockAccessList"].as_str(), j["slotNumber"].as_str()),
            (Some("0xc0"), Some("0x7"))
        );
        assert!(CAPABILITIES.contains(&"engine_getPayloadV6"));
    }

    /// PayloadStatusV1: VALID names the payload, INVALID names the latest valid ancestor or null
    /// (a bad block hash), SYNCING and ACCEPTED leave both fields null.
    #[test]
    fn payload_status_reports_latest_valid_hash_and_validation_error() {
        let payload = B256::repeat_byte(1);
        let parent = B256::repeat_byte(2);
        let valid = payload_status(EngineStatus::Valid {
            latest_valid: payload,
        });
        assert_eq!(valid["status"], "VALID");
        assert_eq!(valid["latestValidHash"], h256(payload));
        assert!(valid["validationError"].is_null());

        let invalid = payload_status(EngineStatus::Invalid {
            latest_valid: Some(parent),
            error: "invalid state root".into(),
        });
        assert_eq!(invalid["status"], "INVALID");
        assert_eq!(invalid["latestValidHash"], h256(parent));
        assert_eq!(invalid["validationError"], "invalid state root");

        let bad_hash = payload_status(EngineStatus::Invalid {
            latest_valid: None,
            error: "blockhash mismatch".into(),
        });
        assert_eq!(bad_hash["status"], "INVALID");
        assert!(bad_hash["latestValidHash"].is_null());
        assert_eq!(bad_hash["validationError"], "blockhash mismatch");

        for (status, name) in [
            (EngineStatus::Syncing, "SYNCING"),
            (EngineStatus::Accepted, "ACCEPTED"),
        ] {
            let v = payload_status(status);
            assert_eq!(v["status"], name);
            assert!(v["latestValidHash"].is_null() && v["validationError"].is_null());
        }
    }

    fn paris_payload(extra: Value) -> Value {
        let mut o = json!({
            "parentHash": h256(B256::repeat_byte(1)),
            "feeRecipient": format!("{:#x}", Address::repeat_byte(2)),
            "stateRoot": h256(B256::repeat_byte(3)),
            "receiptsRoot": h256(B256::repeat_byte(4)),
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "prevRandao": h256(B256::repeat_byte(5)),
            "blockNumber": "0x1", "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": "0x9",
            "extraData": "0x", "baseFeePerGas": "0x7", "blockHash": h256(B256::ZERO),
            "transactions": [],
        });
        if let Some(map) = extra.as_object() {
            for (k, v) in map {
                o[k] = v.clone();
            }
        }
        o
    }

    /// V1 is Paris (no withdrawals). V2 carries withdrawals. V3 binds `versionedHashes` and
    /// `parentBeaconBlockRoot` into the header hash. V4 binds `executionRequests` the same way.
    #[test]
    fn new_payload_v1_to_v4_bind_the_fork_fields_into_the_header() {
        let v1 = vec![paris_payload(json!({}))];
        let p = parse_payload(&params(&v1), 1).unwrap();
        assert!(p.withdrawals.is_none() && p.header.withdrawals_hash.is_none());
        assert!(p.versioned_hashes.is_none() && p.header.parent_beacon_root.is_none());
        assert!(p.execution_requests.is_none() && p.header.requests_hash.is_none());
        let with_wd = vec![paris_payload(json!({"withdrawals": []}))];
        assert_eq!(
            parse_payload(&params(&with_wd), 1).unwrap_err().code,
            -32602
        );

        let v2 = vec![paris_payload(json!({"withdrawals": []}))];
        let p = parse_payload(&params(&v2), 2).unwrap();
        assert!(p.withdrawals.is_some() && p.header.withdrawals_hash.is_some());
        let blobs = vec![paris_payload(
            json!({"withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0"}),
        )];
        assert_eq!(parse_payload(&params(&blobs), 2).unwrap_err().code, -32602);

        let beacon = B256::repeat_byte(6);
        let cancun = paris_payload(json!({
            "withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0",
        }));
        let v3 = vec![cancun.clone(), json!([]), json!(h256(beacon))];
        let p = parse_payload(&params(&v3), 3).unwrap();
        assert_eq!(p.header.parent_beacon_root, Some(beacon));
        assert_eq!(p.versioned_hashes.as_deref(), Some(&[][..]));
        assert!(p.execution_requests.is_none() && p.header.requests_hash.is_none());
        let other = B256::repeat_byte(7);
        let v3b = vec![cancun.clone(), json!([]), json!(h256(other))];
        let q = parse_payload(&params(&v3b), 3).unwrap();
        assert_ne!(p.header.hash(), q.header.hash());
        assert_eq!(
            parse_payload(&params(&[cancun.clone(), json!([]), Value::Null]), 3)
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            parse_payload(
                &params(&[cancun.clone(), Value::Null, json!(h256(beacon))]),
                3
            )
            .unwrap_err()
            .code,
            -32602
        );

        let req = Bytes::from_static(&[0x00, 0x01]);
        let v4 = vec![
            cancun.clone(),
            json!([]),
            json!(h256(beacon)),
            json!(["0x0001"]),
        ];
        let p = parse_payload(&params(&v4), 4).unwrap();
        assert_eq!(p.execution_requests.as_deref(), Some(&[req.clone()][..]));
        assert_eq!(
            p.header.requests_hash,
            Some(xone_executor::requests::requests_hash(&[req]))
        );
        let empty = vec![cancun, json!([]), json!(h256(beacon)), json!([])];
        let q = parse_payload(&params(&empty), 4).unwrap();
        assert_ne!(p.header.hash(), q.header.hash());
        assert_eq!(
            parse_payload(&params(&empty[..3]), 4).unwrap_err().code,
            -32602
        );
    }

    /// prague.md `engine_newPayloadV4` rule 3, kept by V5: requests 1 byte or shorter, out of
    /// order, or with a repeated type are -32602; strictly ascending types such as the Amsterdam
    /// builder deposit (0x03) and exit (0x04) pass.
    #[test]
    fn new_payload_rejects_short_unordered_or_repeated_requests() {
        let cancun = paris_payload(json!({
            "withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0",
        }));
        let beacon = json!(h256(B256::repeat_byte(6)));
        let with = |reqs: Value| vec![cancun.clone(), json!([]), beacon.clone(), reqs];
        for ok in [
            json!([]),
            json!(["0x00aa", "0x01bb", "0x02cc", "0x03dd", "0x04ee"]),
        ] {
            assert!(parse_payload(&params(&with(ok.clone())), 4).is_ok(), "{ok}");
        }
        for bad in [
            json!(["0x00"]),
            json!(["0x"]),
            json!(["0x00aa", "0x02"]),
            json!(["0x01aa", "0x00bb"]),
            json!(["0x04aa", "0x03bb"]),
            json!(["0x00aa", "0x00bb"]),
            json!(["0x03aa", "0x03bb"]),
        ] {
            let e = parse_payload(&params(&with(bad.clone())), 4).unwrap_err();
            assert_eq!(e.code, -32602, "{bad}");
        }
    }

    #[test]
    fn client_version_code_and_commit_are_four_byte_hex() {
        assert_eq!(CLIENT_CODE, "XO");
        assert_eq!(four_byte_hex(""), "0x00000000");
        assert_eq!(four_byte_hex("unknown"), "0x00000000");
        assert_eq!(four_byte_hex("abcdef1"), "0xabcdef10");
        assert_eq!(four_byte_hex("0xC0FFEEABDEAD"), "0xc0ffeeab");
    }

    #[test]
    fn withdrawals_round_trip_json() {
        let raw = encode_withdrawal(1, 2, Address::repeat_byte(0x11), 100);
        let v = decode_withdrawal_json(&raw).expect("json");
        assert_eq!(v["index"], "0x1");
        assert_eq!(v["validatorIndex"], "0x2");
        assert_eq!(v["amount"], "0x64");
    }

    /// geth `hexutil` takes one `0x` and hex digits only: no `0x0x`, no `+`.
    #[test]
    fn engine_hex_decoders_are_strict() {
        assert!(decode_bytes("0x0xdead").is_err());
        assert!(decode_bytes("0xdead").is_ok());
        assert!(parse_payload_id("0x0x0102030405060708").is_err());
        assert!(parse_payload_id("0x0102030405060708").is_ok());
        assert!(parse_address(&format!("0x0x{}", "11".repeat(20))).is_err());
        assert!(decode_bloom(&format!("0x0x{}", "00".repeat(256))).is_err());
        assert!(parse_u256("0x+1").is_err());
        assert!(parse_u256("0x0x1").is_err());
        assert_eq!(parse_u256("0x1f").unwrap(), U256::from(31));
    }

    /// P1c: the Engine API method windows equal the version tables of execution-apis
    /// (paris/shanghai/cancun/prague/amsterdam/bogota `.md`), for every fork and method version.
    /// The model is a table of the forks each version serves, not the `match` under test; the
    /// Bogota rows follow the Gloas-consensus-client note on `new_payload_fork_ok`.
    mod windows {
        use super::super::{fcu_fork_ok, new_payload_fork_ok, Fork};
        use proptest::prelude::*;

        const ALL: [Fork; 7] = [
            Fork::Paris,
            Fork::Shanghai,
            Fork::Cancun,
            Fork::Prague,
            Fork::Osaka,
            Fork::Amsterdam,
            Fork::Bogota,
        ];

        /// `newPayloadVn`: the forks that serve version `n`; V1 is left to the field checks.
        fn new_payload_forks(n: u8) -> &'static [Fork] {
            use Fork::*;
            match n {
                1 => &ALL,
                2 => &[Paris, Shanghai],
                3 => &[Cancun],
                4 => &[Prague, Osaka],
                5 => &[Amsterdam, Bogota],
                _ => &[Bogota],
            }
        }

        /// `forkchoiceUpdatedVn` attributes.
        fn fcu_forks(n: u8) -> &'static [Fork] {
            use Fork::*;
            match n {
                1 => &ALL,
                2 => &[Paris, Shanghai],
                3 => &[Cancun, Prague, Osaka],
                4 => &[Amsterdam, Bogota],
                _ => &[Bogota],
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1_000))]

            #[test]
            fn engine_windows_follow_the_version_tables(i in 0..ALL.len(), version in 1u8..=7) {
                let f = ALL[i];
                prop_assert_eq!(
                    new_payload_fork_ok(f, version),
                    new_payload_forks(version).contains(&f),
                    "newPayloadV{} at {:?}", version, f
                );
                prop_assert_eq!(
                    fcu_fork_ok(f, version),
                    fcu_forks(version).contains(&f),
                    "forkchoiceUpdatedV{} at {:?}", version, f
                );
            }
        }
    }
}
