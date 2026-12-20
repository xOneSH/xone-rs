//! geth's JSON for headers, blocks, transactions, receipts and logs (`internal/ethapi/api.go`:
//! `RPCMarshalHeader` 996, `RPCMarshalBlock` 1048, `newRPCTransaction` 1110, `MarshalReceipt` 1612).

use crate::{api::BlockView, types::RpcError};
use alloy_primitives::{logs_bloom, Address, Bytes, Log, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use serde_json::{json, Map, Value};
use xone_consensus::verify::Receipt;
use xone_executor::tx;
use xone_primitives::{Header, WideBalance};

/// `hexutil.Uint64` and `hexutil.Big`: no leading zeros, `0x0` for zero.
pub fn q(n: u64) -> Value {
    Value::String(format!("{n:#x}"))
}
pub fn qu(n: U256) -> Value {
    Value::String(format!("{n:#x}"))
}

/// A nonnegative balance as a minimal hex quantity, including values above 2^256.
pub fn wide_q(b: &WideBalance) -> Value {
    let hex = alloy_primitives::hex::encode(b.to_be_bytes());
    let digits = hex.trim_start_matches('0');
    Value::String(format!(
        "0x{}",
        if digits.is_empty() { "0" } else { digits }
    ))
}
/// `hexutil.Bytes`.
pub fn hex(b: &[u8]) -> Value {
    Value::String(format!("0x{}", alloy_primitives::hex::encode(b)))
}
pub fn h256(h: B256) -> Value {
    Value::String(format!("{h:#x}"))
}
/// A lower-case address, as `common.Address.MarshalText` writes it.
pub fn addr(a: Address) -> Value {
    Value::String(format!("{a:#x}"))
}

/// `RPCMarshalHeader`: the XDPoS fields `validators`, `validator` and `penalties` are omitted on an Ethereum-layout header.
pub fn header_json(h: &Header, hash: B256) -> Map<String, Value> {
    let mut m = Map::new();
    let mut put = |k: &str, v: Value| {
        m.insert(k.to_owned(), v);
    };
    put("number", q(h.number));
    put("hash", h256(hash));
    put("parentHash", h256(h.parent_hash));
    put("nonce", hex(h.nonce.0.as_slice()));
    put("mixHash", h256(h.mix_digest));
    put("sha3Uncles", h256(h.uncle_hash));
    put("logsBloom", hex(h.bloom.as_slice()));
    put("stateRoot", h256(h.state_root));
    put("miner", addr(h.coinbase));
    put("difficulty", qu(h.difficulty));
    put("extraData", hex(&h.extra_data));
    put("gasLimit", q(h.gas_limit));
    put("gasUsed", q(h.gas_used));
    put("timestamp", q(h.timestamp));
    put("transactionsRoot", h256(h.tx_root));
    put("receiptsRoot", h256(h.receipt_root));
    // Hive / Ethereum fixtures have no XDPoS fields.
    if !h.is_ethereum_layout() {
        put("validators", hex(&h.validators));
        put("validator", hex(&h.validator));
        put("penalties", hex(&h.penalties));
    }
    if let Some(v) = h.base_fee {
        put("baseFeePerGas", qu(v));
    }
    if let Some(v) = h.withdrawals_hash {
        put("withdrawalsRoot", h256(v));
    }
    if let Some(v) = h.blob_gas_used {
        put("blobGasUsed", q(v));
    }
    if let Some(v) = h.excess_blob_gas {
        put("excessBlobGas", q(v));
    }
    if let Some(v) = h.parent_beacon_root {
        put("parentBeaconBlockRoot", h256(v));
    }
    if let Some(v) = h.requests_hash {
        put("requestsHash", h256(v));
    }
    if let Some(v) = h.block_access_list_hash {
        put("blockAccessListHash", h256(v));
    }
    if let Some(v) = h.slot_number {
        put("slotNumber", q(v));
    }
    m
}

/// `Header.Hash()` of the uncles, for the `uncles` field.
fn uncle_hashes(b: &BlockView) -> Value {
    Value::Array(b.uncles.iter().map(|u| h256(u.hash())).collect())
}

/// EIP-4895 withdrawal as execution-apis writes it.
fn withdrawal_json(raw: &[u8]) -> Result<Value, RpcError> {
    #[derive(alloy_rlp::RlpDecodable)]
    struct Item {
        index: u64,
        validator_index: u64,
        address: alloy_primitives::Address,
        amount: u64,
    }
    let mut s = raw;
    let w = Item::decode(&mut s).map_err(|e| RpcError::internal(e.to_string()))?;
    if !s.is_empty() {
        return Err(RpcError::internal("withdrawal trailing bytes"));
    }
    Ok(json!({
        "index": q(w.index),
        "validatorIndex": q(w.validator_index),
        "address": addr(w.address),
        "amount": q(w.amount),
    }))
}

/// `RPCMarshalBlock` with `inclTx` true. A transaction that does not decode is an error (the body
/// was verified on import, so this is a corrupt store).
pub fn block_json(
    b: &BlockView,
    full: bool,
    spec: &xone_chainspec::ChainSpec,
) -> Result<Value, RpcError> {
    let mut m = header_json(&b.header, b.hash);
    // geth-XDC (v1.17.x) leaves `totalDifficulty` out of every block object (live mainnet);
    // `b.td` stays for GraphQL, which has the field in its schema.
    m.insert(
        "size".into(),
        q(u64::try_from(b.raw.len()).unwrap_or(u64::MAX)),
    );
    let mut txs = Vec::with_capacity(b.txs.len());
    for (i, raw) in b.txs.iter().enumerate() {
        txs.push(if full {
            let loc = Loc {
                block: b.hash,
                number: b.header.number,
                time: b.header.timestamp,
                index: u64::try_from(i).unwrap_or(u64::MAX),
                base_fee: b.header.base_fee,
                blob_base_fee: crate::json::loc_blob_fee(
                    spec,
                    b.header.timestamp,
                    b.header.excess_blob_gas,
                ),
            };
            tx_json(raw, spec.chain_id, Some(&loc))?
        } else {
            h256(xone_executor::tx::tx_hash(raw))
        });
    }
    m.insert("transactions".into(), Value::Array(txs));
    m.insert("uncles".into(), uncle_hashes(b));
    // A post-Shanghai block carries a withdrawals list. XDC blocks are empty (net2040:
    // 47 of 47 `"withdrawals": []`). Ethereum-rules / Hive blocks may contain EIP-4895 items.
    if b.header.withdrawals_hash.is_some() {
        let list = match &b.withdrawals {
            Some(items) => Value::Array(
                items
                    .iter()
                    .map(|w| withdrawal_json(w))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            None => json!([]),
        };
        m.insert("withdrawals".into(), list);
    }
    Ok(Value::Object(m))
}

/// Where a mined transaction sits.
pub struct Loc {
    pub block: B256,
    pub number: u64,
    pub time: u64,
    pub index: u64,
    pub base_fee: Option<U256>,
    /// Current blob base fee of the block (EIP-4844). `None` before Cancun.
    pub blob_base_fee: Option<u64>,
}

/// `MIN_BLOB_BASE_FEE` and geth `CalcBlobFee` (`consensus/misc/eip4844`).
const MIN_BLOB_BASE_FEE: u64 = 1;
const BLOB_GAS_PER_BLOB: u64 = 1 << 17;
/// Cancun `blobSchedule.baseFeeUpdateFraction`; only the excess=0 path is needed for the
/// official Hive head (fee is 1 regardless of the fraction).
const CANCUN_BLOB_FRACTION: u64 = 3_338_477;

/// Blob base fee of a block at `time`, with the update fraction of the fork active then.
pub fn blob_base_fee(spec: &xone_chainspec::ChainSpec, time: u64, excess: u64) -> u64 {
    let p = blob_params(spec, time, true).unwrap_or(CANCUN_BLOBS);
    blob_base_fee_with(excess, &p)
}

/// EIP-7840 blob parameters of one fork: target and max blobs per block, update fraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobParams {
    pub target: u64,
    pub max: u64,
    pub fraction: u64,
    /// EIP-7918 (Osaka): the excess also grows when the execution base fee prices blobs.
    pub eip7918: bool,
}

/// Cancun's parameters, for a chain whose genesis declares no `blobSchedule`.
pub const CANCUN_BLOBS: BlobParams = BlobParams {
    target: 3,
    max: 6,
    fraction: CANCUN_BLOB_FRACTION,
    eip7918: false,
};

/// EIP-7918 `BLOB_BASE_COST`.
const BLOB_BASE_COST: u64 = 1 << 13;

/// geth `CalcBlobFee` with the fork's update fraction.
pub fn blob_base_fee_with(excess: u64, p: &BlobParams) -> u64 {
    fake_exponential(MIN_BLOB_BASE_FEE, excess, p.fraction)
}

/// The blob parameters of the fork active at `time`, if a blob fork is: the genesis
/// `blobSchedule`, else Cancun's for a header that carries `excessBlobGas`.
pub fn blob_params(
    spec: &xone_chainspec::ChainSpec,
    time: u64,
    has_excess: bool,
) -> Option<BlobParams> {
    let Some(info) = spec.eip7910.as_ref() else {
        return has_excess.then_some(CANCUN_BLOBS);
    };
    let s = xone_chainspec::eip7910::active_blob_schedule(info, time)?;
    let eip7918 = info
        .time_forks
        .iter()
        .any(|(t, name)| *t <= time && name == "osaka");
    Some(BlobParams {
        target: s.target,
        max: s.max,
        fraction: s.base_fee_update_fraction,
        eip7918,
    })
}

/// `blobGasUsed / maxBlobGasPerBlock`, the `eth_feeHistory` `blobGasUsedRatio`.
pub fn blob_gas_used_ratio(used: u64, p: &BlobParams) -> f64 {
    let max = p.max.saturating_mul(BLOB_GAS_PER_BLOB);
    if max == 0 {
        return 0.0;
    }
    let (Ok(used), Ok(max)) = (u32::try_from(used), u32::try_from(max)) else {
        return 0.0;
    };
    f64::from(used) / f64::from(max)
}

/// geth `CalcExcessBlobGas` (EIP-4844, with EIP-7918 when active) of the child of a header
/// with `excess`, `used` blob gas and execution `base_fee`.
pub fn next_excess_blob_gas(excess: u64, used: u64, base_fee: u64, p: &BlobParams) -> u64 {
    let target = p.target.saturating_mul(BLOB_GAS_PER_BLOB);
    let total = excess.saturating_add(used);
    if total < target {
        return 0;
    }
    if p.eip7918
        && u128::from(BLOB_BASE_COST) * u128::from(base_fee)
            > u128::from(BLOB_GAS_PER_BLOB) * u128::from(blob_base_fee_with(excess, p))
    {
        let grow = u128::from(used) * u128::from(p.max.saturating_sub(p.target))
            / u128::from(p.max.max(1));
        return excess.saturating_add(u64::try_from(grow).unwrap_or(u64::MAX));
    }
    total - target
}

/// The bounded EIP-4844 `fake_exponential` of the executor, capped to u64.
fn fake_exponential(factor: u64, numerator: u64, denominator: u64) -> u64 {
    u64::try_from(xone_evm::spec::fake_exponential(
        factor,
        numerator,
        denominator,
    ))
    .unwrap_or(u64::MAX)
}

pub fn loc_blob_fee(
    spec: &xone_chainspec::ChainSpec,
    time: u64,
    excess: Option<u64>,
) -> Option<u64> {
    excess.map(|e| blob_base_fee(spec, time, e))
}

/// Consensus bytes of a possibly wrapped type-3 raw (hash and signature use this).
fn consensus_raw(raw: &[u8]) -> Vec<u8> {
    tx::consensus_encoding(raw).unwrap_or_else(|_| raw.to_vec())
}

/// The last three items of an RLP list: `v` (or `yParity`), `r`, `s`, as big endian integers.
/// A type-3 network wrapper is unwrapped first so blobs/commitments/proofs are not read as v/r/s.
fn signature(raw: &[u8]) -> Option<[U256; 3]> {
    let owned = consensus_raw(raw);
    let raw = owned.as_slice();
    let mut b = match raw.first()? {
        0xc0.. => raw,
        _ => &raw[1..],
    };
    let list = alloy_rlp::Header::decode(&mut b).ok()?;
    if !list.list || list.payload_length > b.len() {
        return None;
    }
    let mut p = &b[..list.payload_length];
    let mut items = Vec::new();
    while !p.is_empty() {
        let before = p;
        let h = alloy_rlp::Header::decode(&mut p).ok()?;
        if h.payload_length > p.len() {
            return None;
        }
        let payload = &p[..h.payload_length];
        p = &p[h.payload_length..];
        items.push(if h.list { before } else { payload });
    }
    let n = items.len();
    let big = |x: &[u8]| U256::try_from_be_slice(x);
    Some([
        big(items.get(n.checked_sub(3)?)?)?,
        big(items.get(n.checked_sub(2)?)?)?,
        big(items.get(n.checked_sub(1)?)?)?,
    ])
}

/// `newRPCTransaction`. `loc` is `None` for a pool transaction.
pub fn tx_json(raw: &[u8], chain_id: u64, loc: Option<&Loc>) -> Result<Value, RpcError> {
    tx_json_from(raw, chain_id, loc, None)
}

/// [`tx_json`] with a known sender, for unsigned `eth_simulateV1` transactions
/// whose `v`/`r`/`s` are zero and cannot be recovered.
pub fn tx_json_from(
    raw: &[u8],
    chain_id: u64,
    loc: Option<&Loc>,
    from: Option<alloy_primitives::Address>,
) -> Result<Value, RpcError> {
    let enc = consensus_raw(raw);
    let t =
        tx::decode_stored(raw, chain_id, from).map_err(|e| RpcError::internal(e.to_string()))?;
    if let Some(f) = &t.frame {
        return Ok(frame_tx_json(f, xone_executor::tx::tx_hash(&enc), loc));
    }
    // a type 0x50 has no v/r/s: its signature is `auth` (`pq_json`)
    let vrs = if crate::pq_json::has_vrs(t.ty) {
        Some(signature(&enc).ok_or_else(|| RpcError::internal("transaction signature"))?)
    } else {
        None
    };
    let mut m = Map::new();
    let mut put = |k: &str, x: Value| {
        m.insert(k.to_owned(), x);
    };
    let fee_cap = t.gas_price;
    let price = match (t.ty, loc.and_then(|l| l.base_fee)) {
        // `effectiveGasPrice`: min(tip + baseFee, feeCap) once mined with a base fee.
        (ty, Some(base)) if crate::pq_json::dynamic_fee(ty) => {
            let tip = t.priority_fee.unwrap_or(t.gas_price);
            tip.saturating_add(base).min(fee_cap)
        }
        _ => fee_cap,
    };
    put("type", q(u64::from(t.ty)));
    put("from", addr(t.from));
    put("gas", q(t.gas));
    put("gasPrice", qu(price));
    put("hash", h256(xone_executor::tx::tx_hash(&enc)));
    put("input", hex(&t.data));
    put("nonce", q(t.nonce));
    put("to", t.to.map_or(Value::Null, addr));
    put("value", qu(t.value));
    if let Some([v, r, s]) = vrs {
        put("v", qu(v));
        put("r", qu(r));
        put("s", qu(s));
    }
    match loc {
        Some(l) => {
            put("blockHash", h256(l.block));
            put("blockNumber", q(l.number));
            put("blockTimestamp", q(l.time));
            put("transactionIndex", q(l.index));
        }
        None => {
            put("blockHash", Value::Null);
            put("blockNumber", Value::Null);
            put("blockTimestamp", Value::Null);
            put("transactionIndex", Value::Null);
        }
    }
    if t.ty == 0 {
        if let Some(id) = t.chain_id.filter(|c| *c != 0) {
            put("chainId", q(id));
        }
    } else {
        put("chainId", q(t.chain_id.unwrap_or(chain_id)));
        if let Some([v, ..]) = vrs {
            put("yParity", q(u64::from(!v.is_zero())));
        }
        put(
            "accessList",
            Value::Array(
                t.access_list
                    .iter()
                    .map(|a| json!({"address": addr(a.address), "storageKeys": a.keys.iter().map(|k| h256(*k)).collect::<Vec<_>>()}))
                    .collect(),
            ),
        );
    }
    if t.ty >= 2 {
        put("maxFeePerGas", qu(fee_cap));
        put(
            "maxPriorityFeePerGas",
            qu(t.priority_fee.unwrap_or(U256::ZERO)),
        );
    }
    if t.ty == 3 {
        put(
            "maxFeePerBlobGas",
            qu(U256::from(t.blob_fee_cap.unwrap_or(0))),
        );
        put(
            "blobVersionedHashes",
            Value::Array(t.blob_hashes.iter().map(|h| h256(*h)).collect()),
        );
    }
    if t.ty == 4 {
        put(
            "authorizationList",
            Value::Array(
                t.authorizations
                    .iter()
                    .map(|a| {
                        json!({
                            "chainId": qu(a.chain_id),
                            "address": addr(a.address),
                            "nonce": q(a.nonce),
                            "yParity": q(u64::from(a.y)),
                            "r": qu(a.r),
                            "s": qu(a.s),
                        })
                    })
                    .collect(),
            ),
        );
    }
    if t.ty == crate::pq_json::PQ_TX_TYPE {
        for (k, x) in crate::pq_json::tx_fields(&enc, t.from)? {
            put(k, x);
        }
    }
    Ok(Value::Object(m))
}

/// An EIP-8141 frame transaction (type 6) as the execution-apis `Transaction8141` schema writes it
/// (ethereum/execution-apis#907, open): no `gas`, `gasPrice`, `to`, `value`, `input` or `v`/`r`/`s`;
/// the frames instead. `nonceKeys` only when the transaction selects some.
pub fn frame_tx_json(f: &xone_evm::frame::FrameTx, hash: B256, loc: Option<&Loc>) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), q(6));
    m.insert("chainId".into(), q(f.chain_id));
    m.insert("nonce".into(), q(f.nonce_seq));
    if !f.nonce_keys.is_empty() {
        m.insert(
            "nonceKeys".into(),
            Value::Array(f.nonce_keys.iter().map(|k| qu(*k)).collect()),
        );
    }
    m.insert("from".into(), addr(f.sender));
    m.insert(
        "frames".into(),
        Value::Array(
            f.frames
                .iter()
                .map(|fr| {
                    json!({
                        "mode": q(u64::from(fr.mode.byte())),
                        "flags": q(u64::from(fr.flags)),
                        "target": fr.to.map_or(Value::Null, addr),
                        "executionGas": q(fr.execution_gas),
                        "stateGas": q(fr.state_gas),
                        "value": qu(fr.value),
                        "data": hex(&fr.data),
                    })
                })
                .collect(),
        ),
    );
    m.insert("maxPriorityFeePerGas".into(), qu(f.max_priority_fee()));
    m.insert("maxFee".into(), qu(f.max_fee()));
    m.insert(
        "blobVersionedHashes".into(),
        Value::Array(f.blob_hashes.iter().map(|h| h256(*h)).collect()),
    );
    m.insert("hash".into(), h256(hash));
    let (block, number, time, index) = match loc {
        Some(l) => (h256(l.block), q(l.number), q(l.time), q(l.index)),
        None => (Value::Null, Value::Null, Value::Null, Value::Null),
    };
    m.insert("blockHash".into(), block);
    m.insert("blockNumber".into(), number);
    m.insert("blockTimestamp".into(), time);
    m.insert("transactionIndex".into(), index);
    Value::Object(m)
}

/// One log as `types.Log.MarshalJSON` writes it.
pub fn log_json(
    l: &Log,
    block: &Loc,
    tx_hash: B256,
    tx_index: u64,
    log_index: u64,
    removed: bool,
) -> Value {
    json!({
        "address": addr(l.address),
        "topics": l.data.topics().iter().map(|t| h256(*t)).collect::<Vec<_>>(),
        "data": hex(&l.data.data),
        "blockNumber": q(block.number),
        "transactionHash": h256(tx_hash),
        "transactionIndex": q(tx_index),
        "blockHash": h256(block.block),
        "blockTimestamp": q(block.time),
        "logIndex": q(log_index),
        "removed": removed,
    })
}

/// `log_json` written straight to `out`: the same bytes `serde_json::to_writer` gives for it
/// (keys sorted, lower-case hex, quantities without leading zeros), with no value tree.
pub fn write_log_json(
    out: &mut Vec<u8>,
    l: &Log,
    block: &Loc,
    tx_hash: B256,
    tx_index: u64,
    log_index: u64,
    removed: bool,
) {
    use std::io::Write;
    fn hex_into(out: &mut Vec<u8>, b: &[u8]) {
        const D: &[u8; 16] = b"0123456789abcdef";
        out.reserve(2 + 2 * b.len());
        out.extend_from_slice(b"0x");
        for x in b {
            out.push(D[usize::from(x >> 4)]);
            out.push(D[usize::from(x & 15)]);
        }
    }
    // Writing to a `Vec` cannot fail.
    out.extend_from_slice(b"{\"address\":\"");
    hex_into(out, l.address.as_slice());
    out.extend_from_slice(b"\",\"blockHash\":\"");
    hex_into(out, block.block.as_slice());
    let _ = write!(out, "\",\"blockNumber\":\"{:#x}\"", block.number);
    let _ = write!(out, ",\"blockTimestamp\":\"{:#x}\"", block.time);
    out.extend_from_slice(b",\"data\":\"");
    hex_into(out, &l.data.data);
    let _ = write!(out, "\",\"logIndex\":\"{log_index:#x}\"");
    out.extend_from_slice(if removed {
        b",\"removed\":true,\"topics\":["
    } else {
        b",\"removed\":false,\"topics\":["
    });
    for (i, t) in l.data.topics().iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.push(b'"');
        hex_into(out, t.as_slice());
        out.push(b'"');
    }
    out.extend_from_slice(b"],\"transactionHash\":\"");
    hex_into(out, tx_hash.as_slice());
    let _ = write!(out, "\",\"transactionIndex\":\"{tx_index:#x}\"}}");
}

pub fn decode_receipts(raw: &[Bytes]) -> Result<Vec<Receipt>, RpcError> {
    raw.iter()
        .map(|r: &Bytes| Receipt::decode(r).map_err(|e| RpcError::internal(e.to_string())))
        .collect()
}

/// `MarshalReceipt` for transaction `i` of the block. `receipts` are all the block's receipts.
/// For a whole block use [`receipt_json_at`] with a running log count: this one sums the logs
/// of the `i` receipts before it.
pub fn receipt_json(
    raw_tx: &[u8],
    receipts: &[Receipt],
    i: usize,
    loc: &Loc,
    spec: &xone_chainspec::ChainSpec,
) -> Result<Value, RpcError> {
    let first_log = receipts
        .get(..i)
        .map_or(0, |r| r.iter().map(|r| r.logs.len()).sum());
    let sum_before = gas_sum_before(spec, loc.time, receipts, i);
    receipt_json_at(raw_tx, receipts, i, first_log, sum_before, loc, spec)
}

/// The gas one receipt used. Under EIP-8116 the stored field is already that gas. Otherwise it
/// is `cumulativeGasUsed` less the one `before` it ([`receipt_gas_used`]).
pub fn tx_gas_of_receipt(
    spec: &xone_chainspec::ChainSpec,
    number: u64,
    time: u64,
    cumulative: u64,
    before: u64,
) -> Result<u64, RpcError> {
    if spec.is_eip8116_at(time) {
        return Ok(cumulative);
    }
    receipt_gas_used(spec, number, cumulative, before)
}

/// The JSON `cumulativeGasUsed`. Under EIP-8116 `stored` is this transaction's gas and
/// `sum_before` is the sum of the stored fields before it, so the result is one addition.
/// Otherwise `stored` is already the running sum and `sum_before` is ignored.
pub fn cumulative_gas_json(
    spec: &xone_chainspec::ChainSpec,
    time: u64,
    stored: u64,
    sum_before: u64,
) -> u64 {
    if spec.is_eip8116_at(time) {
        sum_before.saturating_add(stored)
    } else {
        stored
    }
}

/// The `sum_before` argument of [`cumulative_gas_json`] for receipt `i`.
pub fn gas_sum_before(
    spec: &xone_chainspec::ChainSpec,
    time: u64,
    receipts: &[Receipt],
    i: usize,
) -> u64 {
    if i == 0 || !spec.is_eip8116_at(time) {
        return 0;
    }
    receipts[..i]
        .iter()
        .fold(0, |sum, r| sum.saturating_add(r.cumulative_gas_used))
}

/// A log index. EIP-8116 counts inside the receipt. Otherwise the index counts across the block.
pub fn log_index(
    spec: &xone_chainspec::ChainSpec,
    time: u64,
    block_index: u64,
    in_receipt: u64,
) -> u64 {
    if spec.is_eip8116_at(time) {
        in_receipt
    } else {
        block_index
    }
}

/// The gas one receipt used: its `cumulativeGasUsed` less the one `before` it, in block `number`.
/// Below `receiptGasFixBlock` the special receipt after a state-gas transaction of an Amsterdam
/// block carries less than the one before it (QNet 5051 history); that step reads as 0. From
/// the row the counter never goes down, so a step down is an error, never a wrapped value.
pub fn receipt_gas_used(
    spec: &xone_chainspec::ChainSpec,
    number: u64,
    cumulative: u64,
    before: u64,
) -> Result<u64, RpcError> {
    match cumulative.checked_sub(before) {
        Some(gas) => Ok(gas),
        None if spec.receipt_gas_fix.is_active(number) => Err(RpcError::internal(format!(
            "cumulative gas of a receipt in block {number} goes down from {before} to {cumulative}"
        ))),
        None => Ok(0),
    }
}

/// [`receipt_json`] with `first_log`, the block log index of the first log of receipt `i`, given.
pub fn receipt_json_at(
    raw_tx: &[u8],
    receipts: &[Receipt],
    i: usize,
    first_log: usize,
    sum_before: u64,
    loc: &Loc,
    spec: &xone_chainspec::ChainSpec,
) -> Result<Value, RpcError> {
    let t = tx::decode_stored(raw_tx, spec.chain_id, None)
        .map_err(|e| RpcError::internal(e.to_string()))?;
    let rc = receipts
        .get(i)
        .ok_or_else(|| RpcError::internal("receipt missing"))?;
    let before = if i == 0 {
        0
    } else {
        receipts[i - 1].cumulative_gas_used
    };
    let tx_hash = xone_executor::tx::tx_hash(raw_tx);
    let gas_used = tx_gas_of_receipt(spec, loc.number, loc.time, rc.cumulative_gas_used, before)?;
    let cumulative_json = cumulative_gas_json(spec, loc.time, rc.cumulative_gas_used, sum_before);
    let log_start = if spec.is_eip8116_at(loc.time) {
        0
    } else {
        first_log
    };
    if let (Some(f), Some(fr)) = (&t.frame, &rc.frame) {
        return Ok(frame_receipt_json(
            f,
            fr,
            gas_used,
            cumulative_json,
            tx_hash,
            log_start,
            loc,
        ));
    }
    let fee_cap = t.gas_price;
    let eff = match (t.ty, loc.base_fee) {
        (ty, Some(base)) if crate::pq_json::dynamic_fee(ty) => t
            .priority_fee
            .unwrap_or(t.gas_price)
            .saturating_add(base)
            .min(fee_cap),
        _ => fee_cap,
    };
    let logs: Vec<Value> = rc
        .logs
        .iter()
        .enumerate()
        .map(|(j, l)| {
            log_json(
                l,
                loc,
                tx_hash,
                loc.index,
                log_index(
                    spec,
                    loc.time,
                    u64::try_from(first_log + j).unwrap_or(u64::MAX),
                    u64::try_from(j).unwrap_or(u64::MAX),
                ),
                false,
            )
        })
        .collect();
    let mut m = Map::new();
    m.insert("blockHash".into(), h256(loc.block));
    m.insert("blockNumber".into(), q(loc.number));
    m.insert("transactionHash".into(), h256(tx_hash));
    m.insert("transactionIndex".into(), q(loc.index));
    m.insert("from".into(), addr(t.from));
    m.insert("to".into(), t.to.map_or(Value::Null, addr));
    m.insert("gasUsed".into(), q(gas_used));
    m.insert("cumulativeGasUsed".into(), q(cumulative_json));
    m.insert("logs".into(), Value::Array(logs));
    m.insert(
        "logsBloom".into(),
        hex(logs_bloom(rc.logs.iter()).as_slice()),
    );
    m.insert("type".into(), q(u64::from(t.ty)));
    m.insert("effectiveGasPrice".into(), qu(eff));
    if t.ty == crate::pq_json::PQ_TX_TYPE {
        for (k, x) in crate::pq_json::receipt_fields(raw_tx, t.from)? {
            m.insert(k.into(), x);
        }
    }
    if t.ty == 3 {
        if let Some(price) = loc.blob_base_fee {
            m.insert("blobGasPrice".into(), q(price));
        }
        let used = u64::try_from(t.blob_hashes.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(BLOB_GAS_PER_BLOB);
        m.insert("blobGasUsed".into(), q(used));
    }
    let ps = rc.post_state_or_status.as_ref();
    if ps.len() > 1 {
        m.insert("root".into(), hex(ps));
    } else {
        m.insert("status".into(), q(u64::from(ps == [1])));
    }
    m.insert(
        "contractAddress".into(),
        if t.to.is_none() {
            addr(t.from.create(t.nonce))
        } else {
            Value::Null
        },
    );
    Ok(Value::Object(m))
}

/// The receipt of an EIP-8141 frame transaction as the execution-apis `ReceiptInfo` schema writes it
/// (ethereum/execution-apis#907, open): `to` and `contractAddress` null, `payer`, and `frameReceipts`
/// with each frame's status, gas per dimension and logs. The top-level `logs` are every frame's logs in
/// frame order, with block-wide log indexes that the frame logs repeat. There is no transaction status
/// in the receipt encoding: `status` is 1 when every frame's status is 1, else 0. `effectiveGasPrice` is
/// the `GASPRICE` the frames saw.
fn frame_receipt_json(
    f: &xone_evm::frame::FrameTx,
    fr: &xone_evm::special::FrameTxReceipt,
    gas_used: u64,
    cumulative_json: u64,
    tx_hash: B256,
    log_start: usize,
    loc: &Loc,
) -> Value {
    let mut next = log_start;
    let mut all = Vec::new();
    let mut log_list = |logs: &[Log]| -> Value {
        Value::Array(
            logs.iter()
                .map(|l| {
                    let v = log_json(
                        l,
                        loc,
                        tx_hash,
                        loc.index,
                        u64::try_from(next).unwrap_or(u64::MAX),
                        false,
                    );
                    next += 1;
                    all.push(v.clone());
                    v
                })
                .collect(),
        )
    };
    let frames: Vec<Value> = fr
        .frames
        .iter()
        .map(|r| {
            json!({
                "status": q(u64::from(r.status)),
                "gasUsed": q(r.gas_used.execution.saturating_add(r.gas_used.state)),
                "executionGasUsed": q(r.gas_used.execution),
                "stateGasUsed": q(r.gas_used.state),
                "logs": log_list(&r.logs),
            })
        })
        .collect();
    let blob_price = U256::from(loc.blob_base_fee.unwrap_or(0));
    // a frame transaction only exists after London, so the block has a base fee
    let price = loc
        .base_fee
        .and_then(|base| f.fees(f.max_gas(), base, blob_price).ok())
        .map_or(Value::Null, |fees| qu(fees.price));
    let mut m = Map::new();
    m.insert("blockHash".into(), h256(loc.block));
    m.insert("blockNumber".into(), q(loc.number));
    m.insert("transactionHash".into(), h256(tx_hash));
    m.insert("transactionIndex".into(), q(loc.index));
    m.insert("from".into(), addr(f.sender));
    m.insert("to".into(), Value::Null);
    m.insert("gasUsed".into(), q(gas_used));
    m.insert("cumulativeGasUsed".into(), q(cumulative_json));
    m.insert(
        "logsBloom".into(),
        hex(logs_bloom(fr.frames.iter().flat_map(|r| r.logs.iter())).as_slice()),
    );
    m.insert("logs".into(), Value::Array(all));
    m.insert("type".into(), q(6));
    m.insert("effectiveGasPrice".into(), price);
    if !f.blob_hashes.is_empty() {
        if let Some(p) = loc.blob_base_fee {
            m.insert("blobGasPrice".into(), q(p));
        }
        m.insert("blobGasUsed".into(), q(f.blob_gas()));
    }
    m.insert(
        "status".into(),
        q(u64::from(fr.frames.iter().all(|r| r.status == 1))),
    );
    m.insert("contractAddress".into(), Value::Null);
    m.insert("payer".into(), addr(fr.payer));
    m.insert("frameReceipts".into(), Value::Array(frames));
    Value::Object(m)
}

/// The RLP of a header (`debug_getRawHeader`).
pub fn header_rlp(h: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    h.encode(&mut out);
    out
}

/// Per-process random marker prefix: `\u0001` plus 16 hex digits. A client cannot echo it into a
/// string it controls, because it never sees it (read from the OS).
#[allow(clippy::disallowed_types)] // R3 rule 2: one process-wide secret is the point of the marker
fn nonce() -> &'static str {
    static N: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    N.get_or_init(|| {
        let mut b = [0u8; 8];
        // ponytail: a failed OS read leaves the clock only; fine for an anti-forgery tag
        if let Err(e) = getrandom::fill(&mut b) {
            tracing::warn!("rpc: no OS randomness for the bigint mark ({e}); using the clock");
        }
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let n = u64::from_le_bytes(b) ^ t;
        format!("\u{1}{n:016x}")
    })
}

/// A `*big.Int` as geth writes it: a JSON number, however large. `serde_json::Value` cannot hold a
/// number above `u64` (its `arbitrary_precision` feature would change every crate that shares the
/// build), so a large value is a marked string that [`unmark`] rewrites to the bare digits.
pub fn bigint(v: U256) -> Value {
    u64::try_from(v).map_or_else(|_| Value::String(format!("{}{v}", nonce())), Value::from)
}

/// Rewrites each `"<nonce><digits>"` of encoded JSON (a [`bigint`] mark) to the bare digits. The
/// nonce is secret per process, so client text cannot forge a mark; the opening quote must also
/// not be escaped (an odd run of backslashes before it), as a second guard.
pub fn unmark(raw: Vec<u8>) -> Vec<u8> {
    // The nonce's `\u0001` is written escaped in encoded JSON.
    let mark = format!("\"\\u0001{}", &nonce()[1..]).into_bytes();
    let finder = memchr::memmem::Finder::new(&mark);
    let Some(mut at) = finder.find(&raw) else {
        return raw;
    };
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    loop {
        out.extend_from_slice(&raw[i..at]);
        let slashes = out.iter().rev().take_while(|b| **b == b'\\').count();
        let rest = &raw[at + mark.len()..];
        let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if slashes % 2 == 0 && n > 0 && rest.get(n) == Some(&b'"') {
            out.extend_from_slice(&rest[..n]);
            i = at + mark.len() + n + 1;
        } else {
            out.push(raw[at]);
            i = at + 1;
        }
        match finder.find(&raw[i..]) {
            Some(p) => at = i + p,
            None => break,
        }
    }
    out.extend_from_slice(&raw[i..]);
    out
}

/// `--rpc.xdc-prefix` (geth-XDC `--enable-xdc-prefix`): the Engine API and the relay/bundle
/// namespaces keep `0x`.
pub fn xdc_prefix_applies(method: &str) -> bool {
    !["engine_", "flashbots_", "mev_"]
        .iter()
        .any(|p| method.starts_with(p))
}

/// Object keys whose string values are 20-byte addresses in the result types, matched without
/// case (geth-XDC's `XDPoS_*` structs have no json tags: `Masternodes`, `CurrentSigners`, ...). A
/// key outside this list is never touched, so hashes, topics and data stay `0x`. geth-XDC rewrites
/// by Go type (`common.Address.MarshalText`, `common/types.go:342`, off `common.Enable0xPrefix`,
/// cleared by `--enable-xdc-prefix` in `cmd/XDC/config.go:160`), never `[]byte` or hex strings.
/// ponytail: key-name based, not typed (results are `serde_json::Value`).
const ADDRESS_KEYS: &[&str] = &[
    "from",
    "to",
    "miner",
    "address",
    "contractAddress",
    // an EIP-8141 frame receipt's payer
    "payer",
    "coinbase",
    "author",
    "feeRecipient",
    "signer",
    "owner",
    "validator",
    "masternodes",
    "penalty",
    "standbynodes",
    "protectornodes",
    "observernodes",
    "candidates",
    "signers",
    "currentSigners",
    "missingSigners",
    "XDCValidatorAddress",
    "RelayerRegistrationAddress",
    "XDCXListingAddress",
    "XDCZAddress",
    "LendingAddress",
];

/// How the object KEYS of a result are written. `Lower` is a `map[common.Address]T` (the keys go
/// through `MarshalText`; also the reward files, written under the same flag); `Checksum` is a key
/// geth builds with `Address.Hex()` (`txpool_content`, `api.go:208`), which is `xdc` + EIP-55.
#[derive(Clone, Copy, PartialEq)]
enum Keys {
    Keep,
    Lower,
    Checksum,
}

fn key_mode(method: &str) -> Keys {
    match method {
        "txpool_content" | "txpool_inspect" => Keys::Checksum,
        "eth_getRewardByHash"
        | "eth_getStorageValues"
        | "XDPoS_getSigningTxCountByEpoch"
        | "XDPoS_getRewardByAccount"
        // `PublicApiSnapshot` `signers` and `tally` (`utils/types.go:46-53`)
        | "XDPoS_getSnapshot"
        | "XDPoS_getSnapshotAtHash" => Keys::Lower,
        // prestate and diff tracers: `map[common.Address]*account`
        m if m.starts_with("debug_trace") => Keys::Lower,
        _ => Keys::Keep,
    }
}

fn is_hex_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn xdc_form(s: &str, how: Keys) -> String {
    match (how, s.parse::<alloy_primitives::Address>()) {
        (Keys::Checksum, Ok(a)) => format!("xdc{}", &a.to_checksum(None)[2..]),
        _ => format!("xdc{}", &s[2..]),
    }
}

/// Rewrites the address values in a result to `xdc` + 40 hex digits.
pub fn xdc_prefix_result(method: &str, v: &mut Value) {
    // results that are an address or a list of them, with no key to go by
    let key = match method {
        "eth_coinbase"
        | "eth_accounts"
        | "personal_listAccounts"
        | "eth_getOwnerByCoinbase"
        | "eth_getBlockSignersByHash"
        | "eth_getBlockSignersByNumber"
        | "XDPoS_getSigners"
        | "XDPoS_getSignersAtHash"
        | "XDPoS_getMasternodes"
        | "XDPoS_getCandidates" => "address",
        _ => "",
    };
    xdc_prefix(v, key, key_mode(method));
    // `PublicApiSnapshot.Recents` is `map[uint64]common.Address`: the values are addresses under number keys
    if method.starts_with("XDPoS_getSnapshot") {
        if let Some(Value::Object(r)) = v.get_mut("recents") {
            r.values_mut()
                .for_each(|x| xdc_prefix(x, "address", Keys::Keep));
        }
    }
}

fn xdc_prefix(v: &mut Value, key: &str, keys: Keys) {
    match v {
        Value::String(s) => {
            if ADDRESS_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key)) && is_hex_address(s) {
                s.replace_range(..2, "xdc");
            } else if keys == Keys::Checksum {
                // `txpool_inspect` lines start with the `to` address, `%s` of a `*common.Address`
                if let Some((address, suffix)) = s
                    .split_at_checked(42)
                    .filter(|(address, suffix)| is_hex_address(address) && suffix.starts_with(':'))
                {
                    *s = format!("{}{suffix}", xdc_form(address, keys));
                }
            }
        }
        // a list keeps the key of the field that holds it
        Value::Array(a) => a.iter_mut().for_each(|x| xdc_prefix(x, key, keys)),
        Value::Object(m) => {
            if keys != Keys::Keep && m.keys().any(|k| is_hex_address(k)) {
                *m = std::mem::take(m)
                    .into_iter()
                    .map(|(k, x)| {
                        (
                            if is_hex_address(&k) {
                                xdc_form(&k, keys)
                            } else {
                                k
                            },
                            x,
                        )
                    })
                    .collect();
            }
            m.iter_mut().for_each(|(k, x)| xdc_prefix(x, k, keys));
        }
        _ => {}
    }
}

#[cfg(test)]
mod xdc_prefix_tests {
    use super::*;
    use serde_json::json;

    const A: &str = "0x00000000000000000000000000000000000000ab";
    const H: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

    /// the bare lists of `getMasternodes` / `getCandidates` and every address of a
    /// snapshot (`signers` and `tally` keys, `recents` values, vote fields) take the prefix.
    #[test]
    fn masternodes_candidates_and_snapshot_take_the_prefix() {
        let x = A.replacen("0x", "xdc", 1);
        for m in ["XDPoS_getMasternodes", "XDPoS_getCandidates"] {
            let mut v = json!([A]);
            xdc_prefix_result(m, &mut v);
            assert_eq!(v, json!([x]), "{m}");
        }
        for m in ["XDPoS_getSnapshot", "XDPoS_getSnapshotAtHash"] {
            let mut v = json!({"number": 1, "hash": H, "signers": {A: {}}, "recents": {"7": A},
                "votes": [{"signer": A, "block": 1, "address": A, "authorize": true}],
                "tally": {A: {"authorize": true, "votes": 1}}});
            xdc_prefix_result(m, &mut v);
            assert_eq!(v["signers"], json!({x.clone(): {}}), "{m}");
            assert_eq!(v["recents"]["7"], x, "{m}");
            assert_eq!(v["votes"][0]["signer"], x, "{m}");
            assert_eq!(v["votes"][0]["address"], x, "{m}");
            assert_eq!(v["tally"][&x]["votes"], 1, "{m}");
            assert_eq!(v["hash"], H, "{m}");
        }
    }

    /// a `txpool_inspect` line whose multibyte `\u{d7}` straddles byte 42 is not an address
    /// line: it is left unchanged and must not panic the handler.
    #[test]
    fn xdc_prefix_txpool_inspect_survives_a_multibyte_char_at_byte_42() {
        for line in [
            "contract creation: 1000 wei + 100000 gas \u{d7} 1 wei",
            "1 frames: 1000000000000 wei + 100000 gas \u{d7} 1 wei",
        ] {
            assert!(!line.is_char_boundary(42), "{line}");
            let mut v = json!({
                "pending": { "0x1111111111111111111111111111111111111111": { "0": line } },
                "queued": {}
            });
            let r = std::panic::catch_unwind(move || {
                xdc_prefix_result("txpool_inspect", &mut v);
                v
            });
            let v =
                r.unwrap_or_else(|_| panic!("xdc_prefix panics on txpool_inspect line {line:?}"));
            assert_eq!(
                v["pending"]["xdc1111111111111111111111111111111111111111"]["0"],
                line
            );
        }
    }

    #[test]
    fn rewrites_addresses_only() {
        let mut v = json!({
            "miner": A, "hash": H, "extraData": A, "transactions": [{"from": A, "to": A, "input": A, "hash": H}],
            "logs": [{"address": A, "topics": [H, A], "data": A}],
            "masternodes": [A], "to2": null
        });
        xdc_prefix_result("eth_getBlockByNumber", &mut v);
        let x = A.replacen("0x", "xdc", 1);
        assert_eq!(v["miner"], x);
        assert_eq!(v["transactions"][0]["from"], x);
        assert_eq!(v["transactions"][0]["to"], x);
        assert_eq!(v["logs"][0]["address"], x);
        assert_eq!(v["masternodes"][0], x);
        // not addresses, or not under an address key
        assert_eq!(v["hash"], H);
        assert_eq!(v["transactions"][0]["hash"], H);
        assert_eq!(v["logs"][0]["topics"], json!([H, A]));
        assert_eq!(v["logs"][0]["data"], A);
        assert_eq!(v["extraData"], A);
        assert_eq!(v["transactions"][0]["input"], A);
        let mut c = json!(A);
        xdc_prefix_result("eth_coinbase", &mut c);
        assert_eq!(c, x);
        assert!(!xdc_prefix_applies("engine_newPayloadV3"));
        assert!(!xdc_prefix_applies("flashbots_validateBuilderSubmissionV3"));
        assert!(xdc_prefix_applies("eth_getLogs"));
    }

    // Vectors in the shape of geth-XDC's own types with `common.Enable0xPrefix` off: every
    // `common.Address` (value or map key) is `xdc` + lowercase hex (`common/types.go:342`,
    // `hexutil.Bytes.MarshalXDCText`); hashes, topics, `[]byte` and numbers stay as they are.
    const B: &str = "0x00000000000000000000000000000000000000cd";
    fn x(a: &str) -> String {
        a.replacen("0x", "xdc", 1)
    }

    #[test]
    fn geth_shapes() {
        // marshalReceipt (`api.go:1987`): from, to, contractAddress, logs[].address
        let mut r = json!({"from": A, "to": null, "contractAddress": B, "transactionHash": H,
            "logs": [{"address": B, "topics": [H], "data": "0x", "blockHash": H}], "status": "0x1"});
        xdc_prefix_result("eth_getTransactionReceipt", &mut r);
        assert_eq!(r["from"], x(A));
        assert!(r["to"].is_null());
        assert_eq!(r["contractAddress"], x(B));
        assert_eq!(r["logs"][0]["address"], x(B));
        assert_eq!(r["logs"][0]["topics"], json!([H]));
        // txpool_content: keys are `account.Hex()` (`api.go:208`), `xdc` + EIP-55
        let mut t = json!({"pending": {A: {"0": {"from": A, "to": B, "hash": H}}}, "queued": {}});
        xdc_prefix_result("txpool_content", &mut t);
        let key = format!(
            "xdc{}",
            &A.parse::<alloy_primitives::Address>()
                .unwrap()
                .to_checksum(None)[2..]
        );
        assert_eq!(t["pending"][&key]["0"]["from"], x(A));
        assert_eq!(t["pending"][&key]["0"]["to"], x(B));
        assert_eq!(t["pending"][&key]["0"]["hash"], H);
        // eth_getRewardByHash: signer and holder keys, amounts untouched
        let mut w = json!({"rewards": {A: {B: "5"}}, "signers": {A: {"reward": "1"}}});
        xdc_prefix_result("eth_getRewardByHash", &mut w);
        assert_eq!(
            w,
            json!({"rewards": {x(A): {x(B): "5"}}, "signers": {x(A): {"reward": "1"}}})
        );
        // XDPoS_getMasternodesByNumber (`MasternodesStatus`, no json tags) and
        // XDPoS_getSigningTxCountByEpoch (`map[common.Address]uint64`)
        let mut m = json!({"Number": 9, "Masternodes": [A, B], "Penalty": [], "Standbynodes": [A],
            "Round": 3});
        xdc_prefix_result("XDPoS_getMasternodesByNumber", &mut m);
        assert_eq!(m["Masternodes"], json!([x(A), x(B)]));
        assert_eq!(m["Standbynodes"], json!([x(A)]));
        let mut c = json!({A: 7});
        xdc_prefix_result("XDPoS_getSigningTxCountByEpoch", &mut c);
        assert_eq!(c, json!({x(A): 7}));
        let mut s = json!([A, B]);
        xdc_prefix_result("XDPoS_getSigners", &mut s);
        assert_eq!(s, json!([x(A), x(B)]));
        // eth_getProof `address`; a storage proof key is a hash and stays
        let mut p = json!({"address": A, "storageProof": [{"key": H, "value": "0x1"}]});
        xdc_prefix_result("eth_getProof", &mut p);
        assert_eq!(p["address"], x(A));
        assert_eq!(p["storageProof"][0]["key"], H);
        // a pushed log (`eth_subscribe`)
        let mut l = json!({"address": A, "topics": [H], "removed": false});
        xdc_prefix_result("eth_subscribe", &mut l);
        assert_eq!(l["address"], x(A));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_log_json_is_log_json() {
        use alloy_primitives::LogData;
        use proptest::prelude::*;
        let check = |l: &Log, loc: &Loc, tx: B256, ti: u64, li: u64, rm: bool| {
            let mut got = Vec::new();
            write_log_json(&mut got, l, loc, tx, ti, li, rm);
            let want = serde_json::to_vec(&log_json(l, loc, tx, ti, li, rm)).unwrap();
            assert_eq!(
                String::from_utf8(got).unwrap(),
                String::from_utf8(want).unwrap()
            );
        };
        let mk = |a: [u8; 20], tops: Vec<[u8; 32]>, d: Vec<u8>| Log {
            address: Address::from(a),
            data: LogData::new_unchecked(tops.into_iter().map(B256::from).collect(), d.into()),
        };
        let loc = |b: [u8; 32], n, t| Loc {
            block: B256::from(b),
            number: n,
            time: t,
            index: 0,
            base_fee: None,
            blob_base_fee: None,
        };
        for k in [0usize, 1, 4] {
            for rm in [false, true] {
                let l = mk([1; 20], vec![[0xab; 32]; k], vec![]);
                check(&l, &loc([2; 32], 0, 0), B256::repeat_byte(3), 0, 0, rm);
                let l = mk([0xff; 20], vec![[0; 32]; k], vec![0, 1, 0xfe]);
                check(
                    &l,
                    &loc([9; 32], u64::MAX, u64::MAX),
                    B256::ZERO,
                    u64::MAX,
                    255,
                    rm,
                );
            }
        }
        proptest!(ProptestConfig::with_cases(2_000), |(
            a in any::<[u8; 20]>(),
            tops in proptest::collection::vec(any::<[u8; 32]>(), 0..=4),
            d in proptest::collection::vec(any::<u8>(), 0..300),
            b in any::<[u8; 32]>(), tx in any::<[u8; 32]>(),
            n in any::<u64>(), t in any::<u64>(), ti in any::<u64>(), li in any::<u64>(),
            rm in any::<bool>(),
        )| {
            check(&mk(a, tops, d), &loc(b, n, t), B256::from(tx), ti, li, rm);
        });
    }

    /// `cargo test -p xone-rpc --release log_json_speed -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn log_json_speed() {
        use alloy_primitives::LogData;
        let l = Log {
            address: Address::repeat_byte(1),
            data: LogData::new_unchecked(vec![B256::repeat_byte(2); 3], vec![7u8; 64].into()),
        };
        let loc = Loc {
            block: B256::repeat_byte(4),
            number: 401,
            time: 99,
            index: 0,
            base_fee: None,
            blob_base_fee: None,
        };
        let (mut old, mut new) = (u128::MAX, u128::MAX);
        for _ in 0..9 {
            let t = std::time::Instant::now();
            let mut buf = Vec::new();
            for i in 0..100_000 {
                buf.clear();
                serde_json::to_writer(&mut buf, &log_json(&l, &loc, B256::ZERO, 1, i, false))
                    .unwrap();
            }
            old = old.min(t.elapsed().as_nanos());
            let t = std::time::Instant::now();
            for i in 0..100_000 {
                buf.clear();
                write_log_json(&mut buf, &l, &loc, B256::ZERO, 1, i, false);
            }
            new = new.min(t.elapsed().as_nanos());
        }
        println!("ns/log old {} new {}", old / 100_000, new / 100_000);
    }

    /// A signed type-2 transaction for chain 51 with the given tip and fee cap, at full width.
    #[allow(clippy::unwrap_used)] // test code
    fn signed_dynamic(tip: U256, cap: U256) -> Vec<u8> {
        let key = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let fields = |p: &mut Vec<u8>| {
            51u64.encode(p);
            0u64.encode(p);
            tip.encode(p);
            cap.encode(p);
            100_000u64.encode(p);
            alloy_primitives::TxKind::Call(Address::repeat_byte(0x42)).encode(p);
            U256::ZERO.encode(p);
            Bytes::new().encode(p);
            p.push(alloy_rlp::EMPTY_LIST_CODE);
        };
        let list = |payload: Vec<u8>| {
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: payload.len(),
            }
            .encode(&mut out);
            out.extend(payload);
            out
        };
        let mut unsigned = Vec::new();
        fields(&mut unsigned);
        let mut pre = vec![2u8];
        pre.extend(list(unsigned));
        let (sig, id) = key
            .sign_prehash_recoverable(alloy_primitives::keccak256(&pre).as_slice())
            .unwrap();
        let b = sig.to_bytes();
        let mut signed = Vec::new();
        fields(&mut signed);
        id.to_byte().encode(&mut signed);
        U256::from_be_slice(&b[..32]).encode(&mut signed);
        U256::from_be_slice(&b[32..]).encode(&mut signed);
        let mut raw = vec![2u8];
        raw.extend(list(signed));
        raw
    }

    /// A fee field wider than 128 bits (valid on a TRC21 token call) is shown at its exact value
    /// in the transaction and receipt objects: nothing is cut to 128 or 64 bits.
    #[test]
    #[allow(clippy::unwrap_used)] // test code
    fn wide_fee_fields_are_shown_whole() {
        let base = U256::from(12_500_000_000u64);
        for (tip, cap) in [
            (U256::ZERO, U256::from(1) << 130),
            (U256::from(1) << 129, U256::from(1) << 130),
            (U256::MAX, U256::MAX),
        ] {
            let raw = signed_dynamic(tip, cap);
            let loc = Loc {
                block: B256::repeat_byte(1),
                number: 100_000_000,
                time: 0,
                index: 0,
                base_fee: Some(base),
                blob_base_fee: None,
            };
            let pool = tx_json(&raw, 51, None).unwrap();
            assert_eq!(pool["maxFeePerGas"], qu(cap), "{pool}");
            assert_eq!(pool["maxPriorityFeePerGas"], qu(tip), "{pool}");
            assert_eq!(pool["gasPrice"], qu(cap), "{pool}");
            let mined = tx_json(&raw, 51, Some(&loc)).unwrap();
            let eff = tip.saturating_add(base).min(cap);
            assert_eq!(mined["maxFeePerGas"], qu(cap), "{mined}");
            assert_eq!(mined["gasPrice"], qu(eff), "{mined}");
            let rc = Receipt {
                tx_type: 2,
                post_state_or_status: Bytes::from_static(&[1]),
                cumulative_gas_used: 21_000,
                logs: vec![],
                frame: None,
            };
            let r = receipt_json(&raw, &[rc], 0, &loc, &xone_chainspec::apothem()).unwrap();
            assert_eq!(r["effectiveGasPrice"], qu(eff), "{r}");
        }
    }

    /// A receipt's `gasUsed` is the step of `cumulativeGasUsed`. QNet 5051 block 65,656 steps
    /// down from 125,977 to 97,920 at a sign receipt: below `receiptGasFixBlock` that reads as 0,
    /// from the row it is an error, never the wrapped 2^64 - 28,057.
    #[test]
    #[allow(clippy::unwrap_used)] // test code
    fn a_step_down_in_cumulative_gas_is_0_below_the_row_and_an_error_from_it() {
        let mut spec = xone_chainspec::apothem();
        spec.receipt_gas_fix = xone_chainspec::ForkBlock::At(100);
        assert_eq!(receipt_gas_used(&spec, 99, 97_920, 125_977).unwrap(), 0);
        assert!(receipt_gas_used(&spec, 100, 97_920, 125_977).is_err());
        assert!(receipt_gas_used(&spec, 101, 125_976, 125_977).is_err());
        for n in [99, 100] {
            assert_eq!(receipt_gas_used(&spec, n, 125_977, 0).unwrap(), 125_977);
            assert_eq!(receipt_gas_used(&spec, n, 125_977, 125_977).unwrap(), 0);
        }
        let raw = signed_dynamic(U256::ZERO, U256::from(1u64) << 40);
        let rc = |cumulative_gas_used| Receipt {
            tx_type: 2,
            post_state_or_status: Bytes::from_static(&[1]),
            cumulative_gas_used,
            logs: vec![],
            frame: None,
        };
        let receipts = [rc(125_977), rc(97_920)];
        let at = |number| Loc {
            block: B256::repeat_byte(1),
            number,
            time: 0,
            index: 1,
            base_fee: None,
            blob_base_fee: None,
        };
        let r = receipt_json(&raw, &receipts, 1, &at(99), &spec).unwrap();
        assert_eq!(r["gasUsed"], q(0), "{r}");
        assert_eq!(r["cumulativeGasUsed"], q(97_920), "{r}");
        assert!(receipt_json(&raw, &receipts, 1, &at(100), &spec).is_err());
        let r = receipt_json(&raw, &receipts, 0, &at(100), &spec).unwrap();
        assert_eq!(r["gasUsed"], q(125_977), "{r}");
    }

    /// geth-XDC leaves `totalDifficulty` out of block objects, whatever the node stores.
    #[test]
    fn block_json_has_no_total_difficulty() {
        let header = xone_primitives::Header::default();
        let b = BlockView {
            hash: header.hash(),
            header,
            txs: vec![],
            uncles: vec![],
            raw: alloy_primitives::Bytes::from_static(&[0xc0]),
            td: Some(alloy_primitives::U256::from(7u64)),
            withdrawals: None,
        };
        for full in [false, true] {
            let v = block_json(&b, full, &xone_chainspec::apothem()).unwrap();
            assert!(v.get("totalDifficulty").is_none(), "{v}");
        }
    }

    /// the blob fee uses the update fraction of the fork active at the block time.
    #[test]
    fn blob_fee_uses_the_fork_update_fraction() {
        let spec = xone_chainspec::EthereumNetwork::Mainnet.spec().unwrap();
        let (cancun, prague) = (1_710_338_135, 1_746_612_311);
        let excess = 50_077_160;
        assert_eq!(blob_base_fee(&spec, cancun, excess), 3_269_022);
        assert_eq!(blob_base_fee(&spec, prague, excess), 22_026);
        assert_eq!(loc_blob_fee(&spec, prague, Some(excess)), Some(22_026));
        assert_eq!(loc_blob_fee(&spec, prague, None), None);
    }

    /// geth `CalcExcessBlobGas` and `CalcBlobFee`, Cancun and with EIP-7918 (Osaka).
    #[test]
    fn blob_excess_fee_and_ratio_follow_geth() {
        let blob = BLOB_GAS_PER_BLOB;
        let c = CANCUN_BLOBS;
        assert_eq!(next_excess_blob_gas(0, blob, 7, &c), 0);
        assert_eq!(next_excess_blob_gas(0, 6 * blob, 7, &c), 3 * blob);
        assert_eq!(next_excess_blob_gas(blob, 0, 7, &c), 0);
        assert_eq!(blob_base_fee_with(10_000_000, &c), 19);
        assert_eq!(blob_base_fee_with(0, &c), 1);
        assert!((blob_gas_used_ratio(3 * blob, &c) - 0.5).abs() < 1e-12);
        let osaka = BlobParams {
            target: 6,
            max: 9,
            fraction: 5_007_716,
            eip7918: true,
        };
        // the execution base fee prices blobs above the blob fee: excess grows by used * 3 / 9
        assert_eq!(
            next_excess_blob_gas(0, 7 * blob, 1_000_000_000, &osaka),
            305_834
        );
        // a zero base fee keeps the EIP-4844 rule
        assert_eq!(next_excess_blob_gas(0, 7 * blob, 0, &osaka), blob);
        let prague = BlobParams {
            eip7918: false,
            ..osaka
        };
        assert_eq!(
            next_excess_blob_gas(0, 7 * blob, 1_000_000_000, &prague),
            blob
        );
    }

    #[test]
    fn quantities() {
        assert_eq!(q(0), "0x0");
        assert_eq!(q(255), "0xff");
        assert_eq!(qu(U256::from(4096)), "0x1000");
    }

    #[test]
    fn wide_q_is_a_minimal_quantity() {
        assert_eq!(wide_q(&WideBalance::default()), "0x0");
        assert_eq!(wide_q(&U256::from(0).into()), "0x0");
        assert_eq!(wide_q(&U256::from(1).into()), "0x1");
        let max = WideBalance::from(U256::MAX);
        assert_eq!(wide_q(&max), format!("0x{}", "ff".repeat(32)));
        let mut b = vec![1u8];
        b.extend([0u8; 32]);
        assert_eq!(
            wide_q(&WideBalance::from_be_bytes(&b)),
            format!("0x1{}", "00".repeat(32))
        );
        let fat = WideBalance::from_be_bytes(&[1u8; 40]);
        let want = format!("0x{}", "01".repeat(40).trim_start_matches('0'));
        assert_eq!(wide_q(&fat), want);
    }

    /// EIP-8116 stores each transaction's gas. The JSON cumulative value is the sum, and a log
    /// index counts inside the receipt. Off the row, the stored field stays the running sum.
    #[test]
    fn eip8116_sums_per_tx_gas_and_counts_logs_in_the_receipt() {
        let genesis = |extra: &str| {
            format!(
                r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
                "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
                "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
                "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
                "osakaTime":0,"amsterdamTime":0{extra}}},
                "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
                "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
                "baseFeePerGas":"0x7"}}"#,
                z = "0".repeat(64),
                a = "0".repeat(40),
            )
        };
        let spec =
            xone_chainspec::ChainSpec::from_genesis_json(&genesis(r#","eip8116Time":0"#)).unwrap();
        assert_eq!(
            tx_gas_of_receipt(&spec, 1, 0, 10_000, 21_000).unwrap(),
            10_000
        );
        assert_eq!(cumulative_gas_json(&spec, 0, 10_000, 21_000), 31_000);
        assert_eq!(log_index(&spec, 0, 5, 1), 1);
        let raw = signed_dynamic(U256::ZERO, U256::from(1u64) << 40);
        let log = Log {
            address: Address::repeat_byte(2),
            data: alloy_primitives::LogData::new_unchecked(vec![], Bytes::new()),
        };
        let with_log = |g| Receipt {
            tx_type: 2,
            post_state_or_status: Bytes::from_static(&[1]),
            cumulative_gas_used: g,
            logs: vec![log.clone()],
            frame: None,
        };
        let logged = vec![with_log(21_000), with_log(10_000)];
        let mut chain51 = spec.clone();
        chain51.chain_id = 51;
        let loc = Loc {
            block: B256::repeat_byte(1),
            number: 1,
            time: 0,
            index: 1,
            base_fee: None,
            blob_base_fee: None,
        };
        let body = receipt_json(&raw, &logged, 1, &loc, &chain51).unwrap();
        assert_eq!(body["cumulativeGasUsed"], q(31_000), "{body}");
        assert_eq!(body["gasUsed"], q(10_000), "{body}");
        assert_eq!(body["logs"][0]["logIndex"], q(0), "{body}");
        let off = xone_chainspec::apothem();
        assert_eq!(
            tx_gas_of_receipt(&off, 1, 0, 31_000, 21_000).unwrap(),
            10_000
        );
        assert_eq!(cumulative_gas_json(&off, 0, 10_000, 21_000), 10_000);
        assert_eq!(log_index(&off, 0, 5, 1), 5);
        assert!(!xone_chainspec::mainnet().is_eip8116_at(u64::MAX));
    }

    #[test]
    fn header_has_xdpos_fields() {
        let h = Header::default();
        let m = header_json(&h, h.hash());
        for k in ["validators", "validator", "penalties"] {
            assert!(m.contains_key(k), "{k}");
        }
        assert!(!m.contains_key("baseFeePerGas"));
    }
}
