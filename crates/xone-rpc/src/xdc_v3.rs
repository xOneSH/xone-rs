//! XDPoSChain v3 methods (XinFinOrg/XDPoSChain `cb1ef79`): `XDPoS_getBlockInfoByV2EpochNum`,
//! `XDPoS_calculateBlockInfoByV1EpochNum` and `XDPoS_getSigningTxCountByEpoch`
//! (`consensus/XDPoS/api.go:793-924`), `eth_getOwnerByCoinbase` (`eth/api.go:67`),
//! `XDPoS_getConfig` (`params/chainconfigview`), `eth_getTokenStats` (`internal/ethapi/api.go:2608`), `eth_etherbase` and `debug_getBlockRlp`
//! (`internal/ethapi/api.go:2363`); and XDCIndia geth-XDC's `XDPoS_getV2BlockByHeader` and V1
//! vote methods (`consensus/XDPoS/api.go:108-146`, `api_extended.go:135-161`). All read only.

use crate::{
    json::{addr, h256},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
    xdc_ext::Dyn,
};
use alloy_primitives::{Address, B256, U256};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use xone_state::system_contracts::{minted_record_0x9a as mr, signer_0x89, validator_0x88 as vc};
use xone_sync::bootstrap::retention::Class;

/// geth `common.MergeSignRange`.
const MERGE_SIGN_RANGE: u64 = 15;
/// geth `common.SignMethod` (`sign(uint256,bytes32)`).
const SIGN_METHOD: [u8; 4] = [0xe3, 0x41, 0xea, 0xa4];

pub fn register_xdpos(r: &mut Registry) {
    r.add("XDPoS_getBlockInfoByV2EpochNum", Cost::C1, |c, p| {
        v2_epoch_info(c, epoch_arg(p)?)
    });
    r.add("XDPoS_calculateBlockInfoByV1EpochNum", Cost::C1, |c, p| {
        v1_epoch_info(c, epoch_arg(p)?)
    });
    r.add("XDPoS_getSigningTxCountByEpoch", Cost::C3, signing_tx_count);
    r.add("XDPoS_getConfig", Cost::C0, |c, _| {
        let spec = c.be.chain.spec();
        let (head, _) = c.be.chain.head();
        Ok(crate::xdpos_config::get_config(spec, head))
    });
    register_xdpos_extras(r);
}

/// XDCIndia geth-XDC `XDPoS_getV2BlockByHeader(header, uncle)` and the clique-style V1 vote
/// methods. xOneRS's V1 producer casts no header votes (candidates are voted through 0x88), so
/// `proposals` is always empty and `propose` / `discard` are refused rather than accepted and
/// ignored.
pub fn register_xdpos_extras(r: &mut Registry) {
    r.add("XDPoS_getV2BlockByHeader", Cost::C1, |c, p| {
        let v = p.opt(0).and_then(Value::as_object).ok_or_else(|| {
            RpcError::invalid_params("invalid argument 0: expected a header object")
        })?;
        let h = header_from_json(v)?;
        crate::xdpos::v2_header_info(c, h)
    });
    r.add("XDPoS_proposals", Cost::C0, |_, _| Ok(json!({})));
    let no_votes = |_: &Ctx, _: &Params| -> R {
        Err(RpcError::server(
            "not supported: this node casts no V1 header votes; candidates are voted through the 0x88 contract",
        ))
    };
    r.add("XDPoS_propose", Cost::C0, no_votes);
    r.add("XDPoS_discard", Cost::C0, no_votes);
}

/// geth `Header.UnmarshalJSON` (`gen_header_json.go`): the required fields, then the optional ones.
fn header_from_json(v: &Map<String, Value>) -> Result<xone_primitives::Header, RpcError> {
    use crate::types::{parse_address, parse_bytes, parse_hash, parse_quantity};
    let req = |k: &str| {
        v.get(k).and_then(Value::as_str).ok_or_else(|| {
            RpcError::invalid_params(format!("missing required field '{k}' for Header"))
        })
    };
    let opt = |k: &str| v.get(k).and_then(Value::as_str);
    let big = |s: &str| {
        // hexutil.Big: 0x required, hex digits only, no leading zero
        let h = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .filter(|h| !h.is_empty() && (h.len() == 1 || !h.starts_with('0')))
            .filter(|h| crate::types::all_hex(h));
        h.and_then(|h| U256::from_str_radix(h, 16).ok())
            .ok_or_else(|| RpcError::invalid_params("invalid quantity"))
    };
    let bytes = |k: &str| -> Result<alloy_primitives::Bytes, RpcError> {
        Ok(opt(k)
            .map(parse_bytes)
            .transpose()?
            .unwrap_or_else(Vec::new)
            .into())
    };
    let bloom = parse_bytes(req("logsBloom")?)?;
    if bloom.len() != 256 {
        return Err(RpcError::invalid_params("invalid logsBloom"));
    }
    let nonce = opt("nonce")
        .map(parse_bytes)
        .transpose()?
        .unwrap_or_else(|| vec![0; 8]);
    if nonce.len() != 8 {
        return Err(RpcError::invalid_params("invalid nonce"));
    }
    Ok(xone_primitives::Header {
        parent_hash: parse_hash(req("parentHash")?)?,
        uncle_hash: parse_hash(req("sha3Uncles")?)?,
        coinbase: opt("miner")
            .map(parse_address)
            .transpose()?
            .unwrap_or(Address::ZERO),
        state_root: parse_hash(req("stateRoot")?)?,
        tx_root: parse_hash(req("transactionsRoot")?)?,
        receipt_root: parse_hash(req("receiptsRoot")?)?,
        bloom: alloy_primitives::Bloom::from_slice(&bloom),
        difficulty: big(req("difficulty")?)?,
        number: parse_quantity(req("number")?)?,
        gas_limit: parse_quantity(req("gasLimit")?)?,
        gas_used: parse_quantity(req("gasUsed")?)?,
        timestamp: parse_quantity(req("timestamp")?)?,
        extra_data: parse_bytes(req("extraData")?)?.into(),
        mix_digest: opt("mixHash")
            .map(parse_hash)
            .transpose()?
            .unwrap_or(B256::ZERO),
        nonce: xone_primitives::BlockNonce(alloy_primitives::B64::from_slice(&nonce)),
        validators: bytes("validators")?,
        validator: bytes("validator")?,
        penalties: bytes("penalties")?,
        base_fee: opt("baseFeePerGas").map(big).transpose()?,
        ..Default::default()
    })
}

pub fn register_eth(r: &mut Registry) {
    r.add("eth_getOwnerByCoinbase", Cost::C1, |c, p| {
        let who = p.address(0)?;
        if p.opt(1).is_none() {
            return Err(RpcError::invalid_params(
                "missing value for required argument 1",
            ));
        }
        let owner = crate::eth::query_at(c, p, 1, |s| vc::candidate_owner(&Dyn(s), who))?;
        Ok(addr(owner.unwrap_or(Address::ZERO)))
    });
    r.add("eth_getTokenStats", Cost::C1, token_stats);
    r.add("eth_etherbase", Cost::C0, |c, _| {
        c.be.chain
            .mining_as()
            .map(addr)
            .ok_or_else(|| RpcError::server("etherbase must be explicitly specified"))
    });
}

pub fn register_debug(r: &mut Registry) {
    r.add("debug_getBlockRlp", Cost::C1, |c, p| {
        let n = epoch_arg(p)?;
        let b =
            c.be.chain
                .hash_by_number(n)
                .and_then(|h| c.be.chain.block(h))
                .ok_or_else(|| RpcError::server(format!("block #{n} not found")))?;
        Ok(Value::String(alloy_primitives::hex::encode(&b.raw)))
    });
}

/// A Go `uint64` argument: a JSON number.
fn epoch_arg(p: &Params) -> Result<u64, RpcError> {
    p.opt(0)
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcError::invalid_params("invalid argument 0: expected uint64"))
}

/// `GetBlockInfoByV2EpochNum`: the switch block of `epoch`; `lastBlock` is null until the next one.
pub(crate) fn v2_epoch_info(c: &Ctx, epoch: u64) -> R {
    let i = c.be.consensus.epoch_info(epoch)?;
    Ok(json!({
        "hash": h256(i.hash),
        "round": i.round,
        "firstBlock": i.first_block,
        "lastBlock": i.last_block,
        "consensusVersion": "v2",
    }))
}

/// `CalculateBlockInfoByV1EpochNum`: blocks `epoch * Epoch + 1 ..= epoch * Epoch + Epoch`. Also the
/// V1 answer of `XDPoS_getBlockInfoByEpochNum` (XDPoSChain `GetBlockInfoByEpochNum`, `api.go:830-835`).
pub(crate) fn v1_epoch_info(c: &Ctx, epoch: u64) -> R {
    let e = c.be.chain.spec().xdpos.epoch;
    let first = epoch
        .checked_mul(e)
        .and_then(|x| x.checked_add(1))
        .ok_or_else(|| RpcError::invalid_params("epoch number too high"))?;
    let head = c.be.chain.head().0;
    if head < first {
        return Err(RpcError::server(format!(
            "epoch not reached: current block number {head}, epoch block number {first}"
        )));
    }
    let hash =
        c.be.chain
            .hash_by_number(first)
            .ok_or_else(|| RpcError::server(format!("block {first} not found")))?;
    Ok(json!({
        "hash": h256(hash),
        "firstBlock": first,
        "lastBlock": first + e - 1,
        "consensusVersion": "v1",
    }))
}

/// `XDPoS.IsEpochSwitch`: V1 by block number, V2 by the rounds of the header and its QC.
fn is_epoch_switch(c: &Ctx, h: &xone_primitives::Header) -> Result<bool, RpcError> {
    let spec = c.be.chain.spec();
    let e = spec.xdpos.epoch;
    match spec.xdpos.v2.as_ref().filter(|v| h.number > v.switch_block) {
        Some(v2) => xone_consensus::v2::epoch_switch::of_header(v2, e, h)
            .map(|(s, _)| s)
            .map_err(|err| RpcError::server(err.to_string())),
        None => Ok(e != 0 && h.number.is_multiple_of(e)),
    }
}

/// The block hash a signing transaction signs, when `raw` is one (geth `IsSigningTransaction`:
/// to the 0x89 contract, 68 bytes of data, the `sign` selector).
fn signed_hash(raw: &[u8], chain_id: u64) -> Option<(Address, B256)> {
    // Cheap pre-filter before sender recovery: the selector must appear in the bytes.
    if !raw.windows(4).any(|w| w == SIGN_METHOD) {
        return None;
    }
    let t = xone_executor::tx::decode_stored(raw, chain_id, None).ok()?;
    if t.to != Some(signer_0x89::ADDRESS) || t.data.len() != 68 || t.data[..4] != SIGN_METHOD {
        return None;
    }
    Some((t.from, B256::from_slice(&t.data[36..68])))
}

/// `GetSigningTxCountByEpoch(epochBlockNum)`: for the epoch before the one `epochBlockNum` opens,
/// the number of `MergeSignRange` blocks each address signed (once per block), from the signing
/// transactions of every block from `epochBlockNum - 1` back to the previous epoch switch.
fn signing_tx_count(c: &Ctx, p: &Params) -> R {
    let n = p.number_or_latest(0)?;
    let header =
        c.be.chain
            .hash_by_number(n)
            .and_then(|h| c.be.chain.header(h))
            .ok_or_else(|| RpcError::server(format!("block {n} not found")))?;
    if !is_epoch_switch(c, &header)? {
        return Err(RpcError::server(format!(
            "block {n} is not an epoch switch block"
        )));
    }
    if n == 0 {
        return Ok(json!({}));
    }
    let chain_id = c.be.chain.spec().chain_id;
    let mut hashes: BTreeMap<u64, B256> = BTreeMap::new();
    let mut signed: BTreeMap<B256, Vec<Address>> = BTreeMap::new();
    let mut parent = header.parent_hash;
    let mut i = n - 1;
    loop {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::server("execution aborted (timeout)"));
        }
        c.be.chain.history(Class::Body, i)?;
        let b = c.be.chain.block(parent).ok_or_else(|| {
            RpcError::server(format!(
                "failed to get header at number {i} hash {parent:#x}"
            ))
        })?;
        hashes.insert(i, b.hash);
        for raw in &b.txs {
            if let Some((from, h)) = signed_hash(raw, chain_id) {
                signed.entry(h).or_default().push(from);
            }
        }
        if i == 0 || is_epoch_switch(c, &b.header)? {
            break;
        }
        parent = b.header.parent_hash;
        i -= 1;
    }
    let mut out: BTreeMap<Address, u64> = BTreeMap::new();
    for (num, h) in &hashes {
        if !num.is_multiple_of(MERGE_SIGN_RANGE) {
            continue;
        }
        let seen: BTreeSet<Address> = signed.get(h).into_iter().flatten().copied().collect();
        for a in seen {
            *out.entry(a).or_default() += 1;
        }
    }
    Ok(Value::Object(
        out.into_iter()
            .map(|(a, n)| (format!("{a:#x}"), Value::from(n)))
            .collect::<Map<_, _>>(),
    ))
}

/// `rpc.EpochNumber`: `"latest"` or a hex quantity.
fn epoch_number(p: &Params) -> Result<Option<u64>, RpcError> {
    let bad = || RpcError::invalid_params("invalid argument 0: expected an epoch number");
    match p.opt(0) {
        Some(Value::String(s)) if s == "latest" => Ok(None),
        Some(Value::String(s)) => {
            let v = crate::types::parse_quantity(s).map_err(|_| bad())?;
            if i64::try_from(v).is_err() {
                return Err(RpcError::invalid_params("EpochNumber too high"));
            }
            Ok(Some(v))
        }
        _ => Err(bad()),
    }
}

fn qbig(v: U256) -> Value {
    Value::String(format!("{v:#x}"))
}

/// `GetTokenStats(epoch)`: the MintedRecord (0x9a) totals of `epoch` (or the current epoch).
fn token_stats(c: &Ctx, p: &Params) -> R {
    let asked = epoch_number(p)?;
    let spec = c.be.chain.spec();
    let v2 = spec
        .xdpos
        .v2
        .as_ref()
        .ok_or_else(|| RpcError::server("undefined XDPoS consensus engine"))?;
    let (_, head) = c.be.chain.head();
    let slot = |s: &dyn xone_state::StateRead, k: B256| s.storage(mr::ADDRESS, k);
    let (nonce, onset) = c.be.state.query(head, |s| {
        (
            s.account(mr::ADDRESS).map_or(0, |a| a.nonce),
            slot(s, mr::onset_epoch()),
        )
    })?;
    if nonce == 0 {
        return Err(RpcError::server(
            "mintedRecordAddress is not initialized due to Reward Upgrade is not applied",
        ));
    }
    let round = c.be.consensus.round(head)?;
    let e = spec.xdpos.epoch.max(1);
    let current = v2.switch_epoch + round / e;
    let onset = u64::try_from(onset).unwrap_or(u64::MAX);
    if let Some(n) = asked {
        if n < onset {
            return Err(RpcError::server("epoch number is before reward upgrade"));
        }
        if n > current {
            return Err(RpcError::server("epoch number is after current epoch"));
        }
    }
    let epoch = asked.unwrap_or(current);
    let (post_minted, number, post_burned) = c.be.state.query(head, |s| {
        (
            slot(s, mr::post_minted(epoch)),
            slot(s, mr::post_reward_block(epoch)),
            slot(s, mr::post_burned(epoch)),
        )
    })?;
    let at = u64::try_from(number).unwrap_or(u64::MAX);
    let block_hash =
        c.be.chain
            .hash_by_number(at)
            .ok_or_else(|| RpcError::server(format!("header {at} not found")))?;
    let per_epoch = U256::from(spec.xdpos.reward) * U256::from(10u64).pow(U256::from(18u64));
    let pre_minted = per_epoch * U256::from(onset.saturating_sub(1));
    Ok(json!({
        "v1": {"minted": qbig(pre_minted)},
        "v2": {"minted": qbig(post_minted), "burned": qbig(post_burned)},
        "minted": qbig(post_minted + pre_minted),
        "upgradeEpochNum": qbig(U256::from(onset)),
        "epochNum": qbig(U256::from(epoch)),
        "blockHash": h256(block_hash),
        "blockNumber": qbig(number),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signing_transaction_is_recognised_by_target_selector_and_length() {
        assert!(signed_hash(&[0u8; 10], 50).is_none());
        let mut data = SIGN_METHOD.to_vec();
        data.extend([0u8; 64]);
        assert_eq!(data.len(), 68);
        // Not a decodable transaction: refused after the pre-filter.
        assert!(signed_hash(&data, 50).is_none());
    }

    /// header JSON difficulty and baseFeePerGas take hexutil.Big only.
    #[test]
    fn header_json_difficulty_takes_hexutil_big_only() {
        let z32 = format!("0x{}", "00".repeat(32));
        let mut v = Map::new();
        for k in [
            "parentHash",
            "sha3Uncles",
            "stateRoot",
            "transactionsRoot",
            "receiptsRoot",
        ] {
            v.insert(k.into(), json!(z32));
        }
        v.insert("logsBloom".into(), json!(format!("0x{}", "00".repeat(256))));
        for k in ["number", "gasLimit", "gasUsed", "timestamp", "difficulty"] {
            v.insert(k.into(), json!("0x1"));
        }
        v.insert("extraData".into(), json!("0x"));
        assert!(header_from_json(&v).is_ok(), "baseline header refused");
        for k in ["difficulty", "baseFeePerGas"] {
            for d in ["10", "0x+1", "0x1_0", "0x01", "0x"] {
                v.insert(k.into(), json!(d));
                assert!(header_from_json(&v).is_err(), "{k}={d} accepted");
            }
            v.insert(k.into(), json!("0x10"));
            assert!(header_from_json(&v).is_ok(), "{k}=0x10 refused");
        }
    }
}
