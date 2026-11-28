//! `testing_buildBlockV1` and `testing_commitBlockV1` (Hive rpc-compat, #1383).
//! Served only under `ethereum_rules`. These are testing-namespace methods, not the Engine API.

use crate::{
    api::{TestingAttrs, TestingBuilt},
    json::{addr, h256, hex, q, qu},
    server::{Cost, Ctx, Registry},
    types::RpcError,
};
use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Map, Value};

fn parse_hash(v: &Value, name: &str) -> Result<B256, RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be a hash")))?;
    s.parse::<B256>()
        .map_err(|_| RpcError::invalid_params(format!("invalid {name}")))
}

fn parse_addr(v: &Value, name: &str) -> Result<Address, RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be an address")))?;
    s.parse::<Address>()
        .map_err(|_| RpcError::invalid_params(format!("invalid {name}")))
}

fn parse_u64(v: &Value, name: &str) -> Result<u64, RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be a quantity")))?;
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(s, 16).map_err(|_| RpcError::invalid_params(format!("invalid {name}")))
}

fn parse_bytes(v: &Value, name: &str) -> Result<Bytes, RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be hex")))?;
    let raw = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if raw.is_empty() {
        return Ok(Bytes::new());
    }
    alloy_primitives::hex::decode(raw)
        .map(Bytes::from)
        .map_err(|_| RpcError::invalid_params(format!("invalid {name}")))
}

pub fn parse_attrs(v: &Value) -> Result<TestingAttrs, RpcError> {
    let o = v
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("payload attributes must be an object"))?;
    let get = |k: &str| o.get(k).filter(|x| !x.is_null());
    Ok(TestingAttrs {
        parent_beacon_root: get("parentBeaconBlockRoot")
            .or_else(|| get("beaconRoot"))
            .map(|v| parse_hash(v, "parentBeaconBlockRoot"))
            .transpose()?
            .unwrap_or(B256::ZERO),
        prev_randao: get("prevRandao")
            .map(|v| parse_hash(v, "prevRandao"))
            .transpose()?
            .unwrap_or(B256::ZERO),
        slot_number: get("slotNumber")
            .map(|v| parse_u64(v, "slotNumber"))
            .transpose()?,
        fee_recipient: get("suggestedFeeRecipient")
            .or_else(|| get("feeRecipient"))
            .map(|v| parse_addr(v, "suggestedFeeRecipient"))
            .transpose()?
            .unwrap_or(Address::ZERO),
        gas_limit: get("targetGasLimit")
            .or_else(|| get("gasLimit"))
            .map(|v| parse_u64(v, "targetGasLimit"))
            .transpose()?
            .unwrap_or(0),
        timestamp: get("timestamp")
            .map(|v| parse_u64(v, "timestamp"))
            .transpose()?
            .ok_or_else(|| RpcError::invalid_params("missing timestamp"))?,
    })
}

pub fn parse_txs(v: &Value) -> Result<Option<Vec<Bytes>>, RpcError> {
    if v.is_null() {
        return Ok(None);
    }
    let arr = v
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("transactions must be an array or null"))?;
    arr.iter()
        .map(|x| parse_bytes(x, "transaction"))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn mempool_raws(c: &Ctx) -> Vec<Bytes> {
    let (pending, _) = c.be.pool.content();
    pending
        .into_values()
        .flatten()
        .map(|raw| {
            xone_executor::tx::consensus_encoding(&raw)
                .map(Bytes::from)
                .unwrap_or(raw)
        })
        .collect()
}

pub fn encode_built(b: &TestingBuilt) -> Value {
    let h = &b.header;
    let mut ep = Map::new();
    ep.insert("parentHash".into(), h256(h.parent_hash));
    ep.insert("feeRecipient".into(), addr(h.coinbase));
    ep.insert("stateRoot".into(), h256(h.state_root));
    ep.insert("receiptsRoot".into(), h256(h.receipt_root));
    ep.insert("logsBloom".into(), hex(h.bloom.as_slice()));
    ep.insert("prevRandao".into(), h256(h.mix_digest));
    ep.insert("blockNumber".into(), q(h.number));
    ep.insert("gasLimit".into(), q(h.gas_limit));
    ep.insert("gasUsed".into(), q(h.gas_used));
    ep.insert("timestamp".into(), q(h.timestamp));
    ep.insert("extraData".into(), hex(&h.extra_data));
    ep.insert("baseFeePerGas".into(), qu(h.base_fee.unwrap_or(U256::ZERO)));
    ep.insert("blockHash".into(), h256(h.hash()));
    ep.insert(
        "transactions".into(),
        Value::Array(b.txs.iter().map(|t| hex(t)).collect()),
    );
    ep.insert("withdrawals".into(), json!([]));
    if let Some(v) = h.blob_gas_used {
        ep.insert("blobGasUsed".into(), q(v));
    }
    if let Some(v) = h.excess_blob_gas {
        ep.insert("excessBlobGas".into(), q(v));
    }
    ep.insert("blockAccessList".into(), hex(&b.bal));
    if let Some(s) = h.slot_number {
        ep.insert("slotNumber".into(), q(s));
    }
    json!({
        "executionPayload": ep,
        "blockValue": qu(b.block_value),
        "blobsBundle": { "commitments": [], "proofs": [], "blobs": [] },
        "executionRequests": [],
        "shouldOverrideBuilder": false,
    })
}

fn require_eth(c: &Ctx) -> Result<(), RpcError> {
    if c.be.chain.spec().ethereum_rules {
        Ok(())
    } else {
        Err(RpcError::method_not_found("testing method"))
    }
}

pub fn register(r: &mut Registry) {
    r.add("testing_buildBlockV1", Cost::C3, |c, p| {
        require_eth(c)?;
        let parent = parse_hash(
            p.opt(0)
                .ok_or_else(|| RpcError::invalid_params("missing value for required argument 0"))?,
            "parentHash",
        )?;
        let attrs =
            parse_attrs(p.opt(1).ok_or_else(|| {
                RpcError::invalid_params("missing value for required argument 1")
            })?)?;
        // JSON null (or a JSON null slot) means "use the mempool", not a missing argument.
        let txs =
            parse_txs(p.v.get(2).ok_or_else(|| {
                RpcError::invalid_params("missing value for required argument 2")
            })?)?
            .unwrap_or_else(|| mempool_raws(c));
        let extra = parse_bytes(
            p.opt(3)
                .ok_or_else(|| RpcError::invalid_params("missing value for required argument 3"))?,
            "extraData",
        )?;
        let built = c.be.state.testing_build_block(parent, attrs, txs, extra)?;
        Ok(encode_built(&built))
    });
    r.add("testing_commitBlockV1", Cost::C3, |c, p| {
        require_eth(c)?;
        let attrs =
            parse_attrs(p.opt(0).ok_or_else(|| {
                RpcError::invalid_params("missing value for required argument 0")
            })?)?;
        let txs =
            parse_txs(p.v.get(1).ok_or_else(|| {
                RpcError::invalid_params("missing value for required argument 1")
            })?)?
            .unwrap_or_else(|| mempool_raws(c));
        let extra = parse_bytes(
            p.opt(2)
                .ok_or_else(|| RpcError::invalid_params("missing value for required argument 2"))?,
            "extraData",
        )?;
        let hash = c.be.state.testing_commit_block(attrs, txs, extra)?;
        Ok(h256(hash))
    });
}
