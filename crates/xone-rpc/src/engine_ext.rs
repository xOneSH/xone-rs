//! Engine API additions of geth, Nethermind, Besu and Reth.
//!
//! - `engine_newPayloadWithWitnessV1`..`V6` (geth, Nethermind): `engine_newPayloadV*`, and on a
//!   VALID payload the stateless witness of the block in geth's `witness` field: the RLP of
//!   `stateless.ExtWitness` (headers oldest first, then the codes and the parent-state trie nodes,
//!   each sorted), the same material `debug_executionWitness` serves.
//! - `engine_hasBlobs(hashes)` (geth, Reth): whether the blob pool holds each versioned hash.
//! - `engine_exchangeTransitionConfigurationV1` (geth, Nethermind, Besu): geth's checks of the
//!   consensus client's terminal total difficulty and terminal block.
//! - `reth_newPayload(block, waitForPersistence?, waitForCaches?)` and
//!   `reth_forkchoiceUpdated(state)` (Reth's engine-port extensions): a block given as RLP runs
//!   through the `engine_newPayload` path, and the answer adds Reth's timing fields; the
//!   forkchoice update carries no payload attributes. Registered with the `engine` namespace, so
//!   they sit behind the JWT of the auth port, as in Reth.
//! - `engine_forkchoiceUpdatedWithWitnessV1`..`V4` (geth): `engine_forkchoiceUpdatedV*`; a payload
//!   built for it carries its witness in the `getPayloadV2`+ envelope's `witness` field (V1 answers
//!   the bare payload, as geth).
//! - `engine_executeStatelessPayloadV1`..`V5` (geth): the payload runs on the witness alone
//!   ([`xone_executor::stateless`]); the answer is geth's `StatelessPayloadStatusV1`.
//! - `engine_signalSuperchainV1` (Nethermind, OP Stack): refused, this is not an OP Stack node.

use crate::{
    server::{Cost, Ctx, Registry},
    types::{parse_hash, Params, RpcError, R},
};
use alloy_primitives::{Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use serde_json::{json, Value};

/// geth `stateless.ExtWitness` RLP: `[headers, codes, state]`. `headers` arrive parent first
/// and are written oldest first, as `ToExtWitness` reverses them; codes and nodes are sorted.
pub fn ext_witness_rlp(w: &crate::exec_witness::ExecutionWitness) -> Vec<u8> {
    let mut headers: Vec<&Bytes> = w.headers.iter().collect();
    headers.reverse();
    let mut codes = w.codes.clone();
    codes.sort();
    let mut state = w.state.clone();
    state.sort();
    let raw_list = |items: &[&Bytes]| -> Vec<u8> {
        let len: usize = items.iter().map(|b| b.len()).sum();
        let mut out = Vec::with_capacity(len + 9);
        alloy_rlp::Header {
            list: true,
            payload_length: len,
        }
        .encode(&mut out);
        for b in items {
            out.extend_from_slice(b);
        }
        out
    };
    let mut parts = raw_list(&headers);
    codes.encode(&mut parts);
    state.encode(&mut parts);
    let mut out = Vec::with_capacity(parts.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: parts.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&parts);
    out
}

/// Payload ids whose build was asked with a witness, newest last; geth keeps the flag with the
/// payload. Bounded: the oldest is dropped past [`WITNESS_IDS_MAX`].
static WITNESS_IDS: std::sync::Mutex<std::collections::VecDeque<String>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());
const WITNESS_IDS_MAX: usize = 64;

fn forkchoice_with_witness(c: &Ctx, p: &Params, version: u8) -> R {
    let out = crate::engine::forkchoice(c, p, version)?;
    if let Some(id) = out["payloadId"].as_str() {
        let mut ids = WITNESS_IDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ids.push_back(id.to_ascii_lowercase());
        while ids.len() > WITNESS_IDS_MAX {
            ids.pop_front();
        }
    }
    Ok(out)
}

/// `getPayloadV2`+: the envelope of a payload built with a witness gets geth's `witness` field.
pub(crate) fn attach_witness(
    c: &Ctx,
    id: &str,
    built: &crate::api::EngineBuilt,
    envelope: &mut Value,
) -> Result<(), RpcError> {
    let wanted = WITNESS_IDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&id.to_ascii_lowercase());
    if wanted {
        let w = c.be.state.payload_witness(built, c.cancel)?;
        envelope["witness"] = crate::json::hex(&ext_witness_rlp(&w));
    }
    Ok(())
}

/// geth `StatelessPayloadStatusV1`.
fn stateless_status(r: Result<(B256, B256), String>) -> Value {
    match r {
        Ok((state, receipts)) => json!({
            "status": "VALID",
            "stateRoot": format!("{state:#x}"),
            "receiptsRoot": format!("{receipts:#x}"),
            "validationError": null,
        }),
        Err(e) => json!({
            "status": "INVALID",
            "stateRoot": format!("{:#x}", B256::ZERO),
            "receiptsRoot": format!("{:#x}", B256::ZERO),
            "validationError": e,
        }),
    }
}

/// `engine_executeStatelessPayloadV1`..`V5`: `newPayloadV*`'s parameters, then the opaque witness.
/// Parameter errors are -32602 as in `newPayload`; a payload or witness that does not decode or
/// execute is INVALID with geth's `validationError`. Nothing is stored.
fn execute_stateless(c: &Ctx, p: &Params, version: u8) -> R {
    let spec = c.be.chain.spec();
    if !spec.ethereum_rules {
        return Err(RpcError::method_not_found(&format!(
            "engine_executeStatelessPayloadV{version}"
        )));
    }
    let at = match version {
        1 | 2 => 1,
        3 => 3,
        _ => 4,
    };
    let raw = p
        .opt(at)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("missing witness"))
        .and_then(crate::engine::decode_bytes)?;
    let payload = crate::engine::parse_payload(p, version)?;
    let h = &payload.header;
    crate::engine::check_fork(crate::engine::new_payload_fork_ok(
        crate::engine::fork_of(spec, h.number, h.timestamp),
        version,
    ))?;
    if let Some(want) = &payload.versioned_hashes {
        let mut got = Vec::new();
        for raw in &payload.transactions {
            let profile = xone_evm::spec::frame_profile(spec, h.number, h.timestamp);
            if let Ok(tx) = xone_executor::tx::decode_in(raw, spec.chain_id, None, true, profile) {
                got.extend(tx.blob_hashes);
            }
        }
        if &got != want {
            return Ok(stateless_status(Err("invalid versioned hashes".into())));
        }
    }
    let run = xone_executor::stateless::decode(&raw).and_then(|w| {
        let body = xone_consensus::verify::Body {
            transactions: payload.transactions.clone(),
            uncles: vec![],
            withdrawals: payload.withdrawals.clone(),
        };
        xone_executor::stateless::execute(spec, h, &body, &w)
            .map(|out| (out.state_root, out.receipt_root))
    });
    Ok(stateless_status(run))
}

fn new_payload_with_witness(c: &Ctx, p: &Params, version: u8) -> R {
    let mut out = crate::engine::new_payload(c, p, version)?;
    if out["status"] != "VALID" {
        return Ok(out);
    }
    // A VALID payload is not canonical until a forkchoice update names it, so the witness comes
    // from the payload itself run on its parent state, not from a stored block.
    let payload = crate::engine::parse_payload(p, version)?;
    let built = crate::api::EngineBuilt {
        header: payload.header,
        transactions: payload.transactions,
        withdrawals: payload.withdrawals,
        block_value: U256::ZERO,
        requests: vec![],
        blobs_bundle: crate::api::BlobsBundle::default(),
        block_access_list: payload.block_access_list,
    };
    let w = c.be.state.payload_witness(&built, c.cancel)?;
    out["witness"] = crate::json::hex(&ext_witness_rlp(&w));
    Ok(out)
}

fn has_blobs(c: &Ctx, p: &Params) -> R {
    let hashes = p
        .opt(0)
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("expected an array of versioned hashes"))?
        .iter()
        .map(|v| v.as_str().and_then(|s| s.parse::<B256>().ok()))
        .collect::<Option<Vec<B256>>>()
        .ok_or_else(|| RpcError::invalid_params("expected an array of versioned hashes"))?;
    let found: Vec<bool> =
        c.be.pool
            .blobs(&hashes)
            .iter()
            .map(Option::is_some)
            .collect();
    Ok(json!(found))
}

/// geth `ExchangeTransitionConfigurationV1`.
fn exchange_transition_configuration(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    let ttd = o
        .get("terminalTotalDifficulty")
        .and_then(Value::as_str)
        .and_then(crate::types::parse_u256_hex)
        .ok_or_else(|| RpcError::server("invalid terminal total difficulty"))?;
    let ours =
        c.be.chain
            .spec()
            .eip7910
            .as_ref()
            .and_then(|i| i.terminal_total_difficulty);
    let Some(ours) = ours.filter(|t| *t == ttd) else {
        let execution = ours.map_or("<nil>".to_string(), |t| t.to_string());
        return Err(RpcError::server(format!(
            "invalid ttd: execution {execution} consensus {ttd}"
        )));
    };
    let block_hash = match o.get("terminalBlockHash") {
        Some(Value::String(s)) => parse_hash(s)?,
        _ => B256::ZERO,
    };
    let block_number = match o.get("terminalBlockNumber") {
        Some(Value::String(s)) => crate::types::parse_quantity(s)?,
        _ => 0,
    };
    if block_hash != B256::ZERO {
        if c.be.chain.hash_by_number(block_number) != Some(block_hash) {
            return Err(RpcError::server("invalid terminal block hash"));
        }
        return Ok(json!({
            "terminalTotalDifficulty": format!("{ours:#x}"),
            "terminalBlockHash": crate::json::h256(block_hash),
            "terminalBlockNumber": format!("{block_number:#x}"),
        }));
    }
    Ok(json!({
        "terminalTotalDifficulty": format!("{ours:#x}"),
        "terminalBlockHash": crate::json::h256(B256::ZERO),
        "terminalBlockNumber": "0x0",
    }))
}

/// Header, EIP-2718 transactions, withdrawal RLPs.
type BlockParts = (xone_primitives::Header, Vec<Bytes>, Option<Vec<Bytes>>);

/// A block's RLP as the parts of an Engine payload: the header, the EIP-2718 transactions and the
/// RLP of each withdrawal.
fn block_parts(raw: &[u8]) -> Result<BlockParts, String> {
    let mut buf = raw;
    let outer = alloy_rlp::Header::decode(&mut buf).map_err(|e| e.to_string())?;
    if !outer.list || buf.len() < outer.payload_length {
        return Err("block RLP is not a list".into());
    }
    let mut body = &buf[..outer.payload_length];
    let header = xone_primitives::Header::decode(&mut body).map_err(|e| format!("header: {e}"))?;
    // the items of the next list, each as its own encoding; a typed transaction's string is
    // unwrapped to its envelope
    let mut items = |unwrap_strings: bool| -> Result<Option<Vec<Bytes>>, String> {
        if body.is_empty() {
            return Ok(None);
        }
        let h = alloy_rlp::Header::decode(&mut body).map_err(|e| e.to_string())?;
        if !h.list || body.len() < h.payload_length {
            return Err("expected a list".into());
        }
        let (mut list, rest) = body.split_at(h.payload_length);
        body = rest;
        let mut v = Vec::new();
        while !list.is_empty() {
            let start = list;
            let ih = alloy_rlp::Header::decode(&mut list).map_err(|e| e.to_string())?;
            if list.len() < ih.payload_length {
                return Err("truncated item".into());
            }
            let head_len = start.len() - list.len();
            let item = if ih.list || !unwrap_strings {
                &start[..head_len + ih.payload_length]
            } else {
                &list[..ih.payload_length]
            };
            v.push(Bytes::copy_from_slice(item));
            list = &list[ih.payload_length..];
        }
        Ok(Some(v))
    };
    let txs = items(true)?.ok_or("block RLP has no transaction list")?;
    let _uncles = items(false)?;
    let withdrawals = items(false)?;
    Ok((header, txs, withdrawals))
}

fn reth_new_payload(c: &Ctx, p: &Params) -> R {
    if !c.be.chain.spec().ethereum_rules {
        return Err(RpcError::method_not_found("reth_newPayload"));
    }
    let (raw, bal) = match p.opt(0) {
        Some(Value::String(s)) => (crate::types::parse_bytes(s)?, None),
        Some(Value::Object(o)) if o.contains_key("block") => {
            let block = o
                .get("block")
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::invalid_params("block must be hex RLP"))?;
            let bal = match o.get("bal") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(Bytes::from(crate::types::parse_bytes(s)?)),
                Some(_) => return Err(RpcError::invalid_params("bal must be hex RLP")),
            };
            (crate::types::parse_bytes(block)?, bal)
        }
        _ => {
            return Err(RpcError::invalid_params(
                "pass the block as RLP (a hex string or {block, bal}); the ExecutionData form is served by engine_newPayloadV*",
            ))
        }
    };
    let wait_caches = p.bool_or(2, true)?;
    let (header, transactions, withdrawals) =
        block_parts(&raw).map_err(|e| RpcError::invalid_params(format!("block RLP: {e}")))?;
    let started = std::time::Instant::now();
    let status =
        c.be.chain
            .engine_new_payload(crate::api::EngineNewPayload {
                claimed_hash: header.hash(),
                header,
                transactions,
                withdrawals,
                versioned_hashes: None,
                execution_requests: None,
                block_access_list: bal,
                inclusion_list: None,
            })?;
    let us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut out = crate::engine::payload_status(status);
    out["latency_us"] = json!(us);
    // this node has no separate persistence queue or cache locks to wait on
    out["persistence_wait_us"] = json!(0);
    if wait_caches {
        out["execution_cache_wait_us"] = json!(0);
        out["sparse_trie_wait_us"] = json!(0);
    }
    Ok(out)
}

pub fn register(r: &mut Registry) {
    r.add("engine_newPayloadWithWitnessV1", Cost::C3, |c, p| {
        new_payload_with_witness(c, p, 1)
    });
    r.add("engine_newPayloadWithWitnessV2", Cost::C3, |c, p| {
        new_payload_with_witness(c, p, 2)
    });
    r.add("engine_newPayloadWithWitnessV3", Cost::C3, |c, p| {
        new_payload_with_witness(c, p, 3)
    });
    r.add("engine_newPayloadWithWitnessV4", Cost::C3, |c, p| {
        new_payload_with_witness(c, p, 4)
    });
    r.add("engine_newPayloadWithWitnessV5", Cost::C3, |c, p| {
        new_payload_with_witness(c, p, 5)
    });
    r.add("engine_newPayloadWithWitnessV6", Cost::C3, |c, p| {
        new_payload_with_witness(c, p, 6)
    });
    r.add("engine_forkchoiceUpdatedWithWitnessV1", Cost::C0, |c, p| {
        forkchoice_with_witness(c, p, 1)
    });
    r.add("engine_forkchoiceUpdatedWithWitnessV2", Cost::C0, |c, p| {
        forkchoice_with_witness(c, p, 2)
    });
    r.add("engine_forkchoiceUpdatedWithWitnessV3", Cost::C0, |c, p| {
        forkchoice_with_witness(c, p, 3)
    });
    r.add("engine_forkchoiceUpdatedWithWitnessV4", Cost::C0, |c, p| {
        forkchoice_with_witness(c, p, 4)
    });
    for v in 1u8..=5 {
        let name = match v {
            1 => "engine_executeStatelessPayloadV1",
            2 => "engine_executeStatelessPayloadV2",
            3 => "engine_executeStatelessPayloadV3",
            4 => "engine_executeStatelessPayloadV4",
            _ => "engine_executeStatelessPayloadV5",
        };
        let f: fn(&Ctx, &Params) -> R = match v {
            1 => |c, p| execute_stateless(c, p, 1),
            2 => |c, p| execute_stateless(c, p, 2),
            3 => |c, p| execute_stateless(c, p, 3),
            4 => |c, p| execute_stateless(c, p, 4),
            _ => |c, p| execute_stateless(c, p, 5),
        };
        r.add(name, Cost::C3, f);
    }
    r.add("engine_hasBlobs", Cost::C1, has_blobs);
    r.add(
        "engine_exchangeTransitionConfigurationV1",
        Cost::C0,
        exchange_transition_configuration,
    );
    r.add("engine_signalSuperchainV1", Cost::C0, |_, _| {
        Err(RpcError::server(
            "engine_signalSuperchainV1 is not supported: this is not an OP Stack node",
        ))
    });
    r.add("reth_newPayload", Cost::C3, reth_new_payload);
    r.add("reth_forkchoiceUpdated", Cost::C0, |c, p| {
        crate::engine::forkchoice(c, p, 1)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_witness_is_headers_oldest_first_then_sorted_codes_and_nodes() {
        let h = |n: u8| {
            let mut b = Vec::new();
            vec![Bytes::from(vec![n])].encode(&mut b);
            Bytes::from(b)
        };
        let w = crate::exec_witness::ExecutionWitness {
            state: vec![Bytes::from(vec![9]), Bytes::from(vec![3])],
            codes: vec![Bytes::from(vec![7, 7]), Bytes::from(vec![1])],
            keys: vec![],
            // parent first, as the node assembles them
            headers: vec![h(2), h(1)],
            xdpos: None,
        };
        let raw = ext_witness_rlp(&w);
        let mut buf = raw.as_slice();
        let outer = alloy_rlp::Header::decode(&mut buf).expect("outer");
        assert!(outer.list && outer.payload_length == buf.len());
        let hl = alloy_rlp::Header::decode(&mut buf).expect("headers");
        let (headers, mut rest) = buf.split_at(hl.payload_length);
        assert_eq!(headers, [h(1).as_ref(), h(2).as_ref()].concat().as_slice());
        let codes = Vec::<Bytes>::decode(&mut rest).expect("codes");
        let state = Vec::<Bytes>::decode(&mut rest).expect("state");
        assert_eq!(codes, vec![Bytes::from(vec![1]), Bytes::from(vec![7, 7])]);
        assert_eq!(state, vec![Bytes::from(vec![3]), Bytes::from(vec![9])]);
        assert!(rest.is_empty());
    }

    #[test]
    fn block_rlp_splits_into_envelopes_and_withdrawal_items() {
        let header = xone_primitives::Header::default();
        let legacy: Vec<u8> = {
            let mut b = Vec::new();
            vec![Bytes::from(vec![1u8]), Bytes::from(vec![2u8])].encode(&mut b);
            b
        };
        let typed = vec![0x02u8, 0xc1, 0x05];
        let withdrawal: Vec<u8> = {
            let mut b = Vec::new();
            vec![Bytes::from(vec![4u8])].encode(&mut b);
            b
        };
        let mut payload = Vec::new();
        header.encode(&mut payload);
        // transactions: the legacy list as is, the typed envelope as a string
        let mut txs = legacy.clone();
        Bytes::from(typed.clone()).encode(&mut txs);
        alloy_rlp::Header {
            list: true,
            payload_length: txs.len(),
        }
        .encode(&mut payload);
        payload.extend_from_slice(&txs);
        alloy_rlp::Header {
            list: true,
            payload_length: 0,
        }
        .encode(&mut payload);
        alloy_rlp::Header {
            list: true,
            payload_length: withdrawal.len(),
        }
        .encode(&mut payload);
        payload.extend_from_slice(&withdrawal);
        let mut raw = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut raw);
        raw.extend_from_slice(&payload);
        let (h, t, w) = block_parts(&raw).expect("parts");
        assert_eq!(h.hash(), header.hash());
        assert_eq!(t, vec![Bytes::from(legacy), Bytes::from(typed)]);
        assert_eq!(w, Some(vec![Bytes::from(withdrawal)]));
        assert!(block_parts(&[0x80]).is_err());
    }
}
