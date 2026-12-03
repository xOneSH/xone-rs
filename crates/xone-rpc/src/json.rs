//! geth's JSON for headers, blocks, transactions, receipts and logs (`internal/ethapi/api.go`:
//! `RPCMarshalHeader` 996, `RPCMarshalBlock` 1048, `newRPCTransaction` 1110, `MarshalReceipt` 1612).

use crate::{api::BlockView, types::RpcError};
use alloy_primitives::{keccak256, logs_bloom, Address, Bytes, Log, B256, U256};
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
    if !h.ethereum_layout {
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
            h256(keccak256(raw))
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
    let t = tx::decode_from(raw, chain_id, from).map_err(|e| RpcError::internal(e.to_string()))?;
    let [v, r, s] = signature(&enc).ok_or_else(|| RpcError::internal("transaction signature"))?;
    let mut m = Map::new();
    let mut put = |k: &str, x: Value| {
        m.insert(k.to_owned(), x);
    };
    let fee_cap = t.gas_price;
    let price = match (t.ty, loc.and_then(|l| l.base_fee)) {
        // `effectiveGasPrice`: min(tip + baseFee, feeCap) once mined with a base fee.
        (2..=4, Some(base)) => {
            let tip = t.priority_fee.unwrap_or(t.gas_price);
            tip.saturating_add(base).min(fee_cap)
        }
        _ => fee_cap,
    };
    put("type", q(u64::from(t.ty)));
    put("from", addr(t.from));
    put("gas", q(t.gas));
    put("gasPrice", qu(price));
    put("hash", h256(keccak256(&enc)));
    put("input", hex(&t.data));
    put("nonce", q(t.nonce));
    put("to", t.to.map_or(Value::Null, addr));
    put("value", qu(t.value));
    put("v", qu(v));
    put("r", qu(r));
    put("s", qu(s));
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
        put("yParity", q(u64::from(!v.is_zero())));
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
    Ok(Value::Object(m))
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
    chain_id: u64,
) -> Result<Value, RpcError> {
    let first_log = receipts
        .get(..i)
        .map_or(0, |r| r.iter().map(|r| r.logs.len()).sum());
    receipt_json_at(raw_tx, receipts, i, first_log, loc, chain_id)
}

/// [`receipt_json`] with `first_log`, the block log index of the first log of receipt `i`, given.
pub fn receipt_json_at(
    raw_tx: &[u8],
    receipts: &[Receipt],
    i: usize,
    first_log: usize,
    loc: &Loc,
    chain_id: u64,
) -> Result<Value, RpcError> {
    let t = tx::decode(raw_tx, chain_id).map_err(|e| RpcError::internal(e.to_string()))?;
    let rc = receipts
        .get(i)
        .ok_or_else(|| RpcError::internal("receipt missing"))?;
    let before = if i == 0 {
        0
    } else {
        receipts[i - 1].cumulative_gas_used
    };
    let tx_hash = keccak256(raw_tx);
    let fee_cap = t.gas_price;
    let eff = match (t.ty, loc.base_fee) {
        (2..=4, Some(base)) => t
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
                u64::try_from(first_log + j).unwrap_or(u64::MAX),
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
    m.insert(
        "gasUsed".into(),
        q(rc.cumulative_gas_used.saturating_sub(before)),
    );
    m.insert("cumulativeGasUsed".into(), q(rc.cumulative_gas_used));
    m.insert("logs".into(), Value::Array(logs));
    m.insert(
        "logsBloom".into(),
        hex(logs_bloom(rc.logs.iter()).as_slice()),
    );
    m.insert("type".into(), q(u64::from(t.ty)));
    m.insert("effectiveGasPrice".into(), qu(eff));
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

/// The RLP of a header (`debug_getRawHeader`).
pub fn header_rlp(h: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    h.encode(&mut out);
    out
}

/// Standard base64 with padding (`encoding/base64.StdEncoding`).
pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, x)| a | u32::from(*x) << (16 - 8 * i));
        for k in 0..4 {
            if k <= c.len() {
                out.push(char::from(
                    T[usize::try_from(n >> (18 - 6 * k) & 63).unwrap_or(0)],
                ));
            } else {
                out.push('=');
            }
        }
    }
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
/// build), so a large value is a marked string that [`render`] rewrites to the bare digits.
pub fn bigint(v: U256) -> Value {
    u64::try_from(v).map_or_else(|_| Value::String(format!("{}{v}", nonce())), Value::from)
}

/// `serde_json::to_vec` plus the [`bigint`] rewrite.
pub fn render(v: &Value) -> Vec<u8> {
    unmark(serde_json::to_vec(v).unwrap_or_else(|_| b"null".to_vec()))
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
            } else if keys == Keys::Checksum
                && s.len() > 42
                && is_hex_address(&s[..42])
                && s[42..].starts_with(':')
            {
                // `txpool_inspect` lines start with the `to` address, `%s` of a `*common.Address`
                *s = format!("{}{}", xdc_form(&s[..42], keys), &s[42..]);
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
            .sign_prehash_recoverable(keccak256(&pre).as_slice())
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
            let r = receipt_json(&raw, &[rc], 0, &loc, 51).unwrap();
            assert_eq!(r["effectiveGasPrice"], qu(eff), "{r}");
        }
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
    fn base64_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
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
