//! The XDC `eth_*` extensions (geth `internal/ethapi/api_xdc.go:58-300`): block signers, finality,
//! candidate status and candidates. Each reads through the consensus engine or the 0x88 contract.

use crate::{
    json::{addr, bigint, q},
    server::{Cost, Ctx, Registry},
    types::{BlockRef, Params, RpcError, R},
};
use alloy_primitives::{Address, B256, U256};
use serde_json::{json, Value};
use xone_primitives::Header;
use xone_state::{system_contracts::validator_0x88 as vc, StateRead};
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    r.add(
        "eth_getCheckpointFromEpoch",
        Cost::C1,
        checkpoint_from_epoch,
    );
    r.add("eth_getBlockSignersByHash", Cost::C1, |c, p| {
        signers(c, BlockRef::Hash(p.hash(0)?))
    });
    r.add("eth_getBlockSignersByNumber", Cost::C1, |c, p| {
        signers(c, BlockRef::Number(p.number_or_latest(0)?))
    });
    r.add("eth_getBlockFinalityByHash", Cost::C1, |c, p| {
        finality(c, BlockRef::Hash(p.hash(0)?))
    });
    r.add("eth_getBlockFinalityByNumber", Cost::C1, |c, p| {
        finality(c, BlockRef::Number(p.number_or_latest(0)?))
    });
    // `GetMasternodes(ctx, *types.Block)` is exported by accident: over RPC the argument is a block
    // object and every client string fails to decode (`api_xdc.go:117`; archive vectors).
    r.add("eth_getMasternodes", Cost::C1, |_, _| {
        Err(RpcError::invalid_params(
            "invalid argument 0: json: cannot unmarshal string into Go value of type types.Block",
        ))
    });
    r.add("eth_getCandidateStatus", Cost::C1, candidate_status);
    r.add("eth_getCandidates", Cost::C1, candidates);
    r.add("eth_getAccountInfo", Cost::C1, account_info);
    r.add("eth_getStorageValues", Cost::C1, storage_values);
    r.add(
        "eth_getTransactionAndReceiptProof",
        Cost::C2,
        tx_receipt_proof,
    );
    // geth-XDC `GetRewardByHash` reads the reward files of `--store-reward`; this node writes none,
    // so every hash has no stored reward, which the oracle answers with an empty object too.
    r.add("eth_getRewardByHash", Cost::C1, |_, p| {
        p.hash(0)?;
        Ok(json!({}))
    });
    r.add("eth_getStakerROI", Cost::C1, staker_roi_rpc);
    r.add("eth_getStakerROIMasternode", Cost::C1, |_, p| {
        // geth-XDC `GetStakerROIMasternode`: the zero address is refused, then every address gets the
        // same error (the backend has no voter reward data).
        if p.address(0)? == Address::ZERO {
            return Err(RpcError::server("invalid masternode address"));
        }
        Err(RpcError::server(
            "GetStakerROIMasternode: voter reward data not available in this client",
        ))
    });
}

/// `GetTransactionAndReceiptProof` (`api_xdc.go:469`): Merkle proofs of a canonical transaction and
/// of its receipt against the transaction and receipt roots of its block; `null` when the
/// transaction is not canonical or the block's receipts are not held.
fn tx_receipt_proof(c: &Ctx, p: &Params) -> R {
    let Some((bh, i)) = c.be.chain.tx_location(p.hash(0)?) else {
        return Ok(Value::Null);
    };
    let Ok(i) = usize::try_from(i) else {
        return Ok(Value::Null);
    };
    let Some(b) = c.be.chain.block(bh) else {
        return Ok(Value::Null);
    };
    c.be.chain.history(Class::Receipt, b.header.number)?;
    let Some(receipts) = c.be.chain.receipts(bh) else {
        return Ok(Value::Null);
    };
    if i >= receipts.len() {
        return Ok(Value::Null);
    }
    let (tx_root, tx_proof) = crate::proof::prove(&b.txs, i);
    let (receipt_root, receipt_proof) = crate::proof::prove(&receipts, i);
    let keys = |v: &[(B256, alloy_primitives::Bytes)]| {
        Value::Array(v.iter().map(|(h, _)| crate::json::h256(*h)).collect())
    };
    let vals = |v: &[(B256, alloy_primitives::Bytes)]| {
        Value::Array(v.iter().map(|(_, n)| crate::json::hex(n)).collect())
    };
    Ok(json!({
        "blockHash": crate::json::h256(bh),
        "txRoot": crate::json::h256(tx_root),
        "receiptRoot": crate::json::h256(receipt_root),
        "key": crate::json::hex(&alloy_rlp::encode(u64::try_from(i).unwrap_or(u64::MAX))),
        "txProofKeys": keys(&tx_proof),
        "txProofValues": vals(&tx_proof),
        "receiptProofKeys": keys(&receipt_proof),
        "receiptProofValues": vals(&receipt_proof),
    }))
}

/// `eth_getStorageValues(requests, block)`: `{address: [slot, ..]}` to `{address: [value, ..]}`, each
/// value the 32-byte word. At most 1024 slots in all, and not none (geth `GetStorageValues`).
fn storage_values(c: &Ctx, p: &Params) -> R {
    const MAX_SLOTS: usize = 1024;
    let req = p.obj(0)?;
    if req.is_empty() {
        return Err(RpcError::invalid_params("empty request"));
    }
    let mut asks: Vec<(Address, Vec<B256>)> = Vec::with_capacity(req.len());
    let mut total = 0usize;
    for (a, slots) in req {
        let addr = crate::types::parse_address(a)?;
        let slots = slots
            .as_array()
            .ok_or_else(|| RpcError::invalid_params("invalid slot list"))?;
        total += slots.len();
        if total > MAX_SLOTS {
            return Err(RpcError::invalid_params("too many slots (max 1024)"));
        }
        let keys = slots
            .iter()
            .map(|k| {
                k.as_str()
                    .ok_or_else(|| RpcError::invalid_params("invalid slot"))
                    .and_then(crate::types::parse_hash)
            })
            .collect::<Result<Vec<_>, _>>()?;
        asks.push((addr, keys));
    }
    let (_, h) = crate::eth::state_block(c, p, 1)?;
    let out = c.be.state.query(h, |s| {
        asks.iter()
            .map(|(a, keys)| {
                let vals = keys
                    .iter()
                    .map(|k| crate::json::h256(B256::from(s.storage(*a, *k))))
                    .collect();
                (format!("{a:#x}"), Value::Array(vals))
            })
            .collect::<serde_json::Map<_, _>>()
    })?;
    Ok(Value::Object(out))
}

/// `GetAccountInfo` (`api_xdc.go:516`): the account at a block. An account that does not exist has
/// the zero hashes (`GetCodeHash` and `GetStorageRoot` of a missing object).
fn account_info(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    let (_, h) = crate::eth::state_block(c, p, 1)?;
    let acc = c.be.state.query(h, |s| s.account(a))?;
    let code_size = acc.as_ref().map_or(0, |x| {
        if x.code_hash == alloy_primitives::KECCAK256_EMPTY {
            0
        } else {
            c.be.state
                .code(x.code_hash)
                .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX))
        }
    });
    Ok(json!({
        "address": addr(a),
        "balance": acc.as_ref().map_or_else(|| crate::json::q(0), |x| crate::json::wide_q(&x.balance)),
        "codeSize": crate::json::q(code_size),
        "codeHash": crate::json::h256(acc.as_ref().map_or(B256::ZERO, |x| x.code_hash)),
        "nonce": crate::json::q(acc.as_ref().map_or(0, |x| x.nonce)),
        "storageHash": crate::json::h256(acc.as_ref().map_or(B256::ZERO, |x| {
            crate::eth::storage_root(c, h, a, x.storage_root)
        })),
    }))
}

/// `GetStakerROI` (`api_xdc.go:581`): an estimate from the configured reward, not from chain data.
fn staker_roi_rpc(c: &Ctx, p: &Params) -> R {
    let _ = p;
    let spec = c.be.chain.spec();
    let head = c.be.chain.head();
    let masternodes = spec
        .xdpos
        .v2
        .as_ref()
        .and_then(|v2| {
            let round = c.be.consensus.round(head.1).ok()?;
            v2.config_at_round(round).map(|cfg| cfg.max_masternodes)
        })
        .filter(|m| *m > 0)
        .unwrap_or(18);
    Ok(json!(staker_roi(
        spec.xdpos.epoch,
        spec.xdpos.period,
        spec.xdpos.reward,
        masternodes,
        head.0
    )))
}

/// The formula of `GetStakerROI` with every input given: percent per year.
pub fn staker_roi(epoch: u64, period: u64, reward: u64, masternodes: u64, head: u64) -> f64 {
    if epoch == 0 || head < epoch * 2 {
        return 0.0;
    }
    let ether = U256::from(1_000_000_000_000_000_000u64);
    let holder = U256::from(reward) * ether / U256::from(2u8);
    let period = if period == 0 { 2 } else { period };
    let epochs_per_year = 365 * 86_400 / period / epoch;
    if epochs_per_year == 0 {
        return 0.0;
    }
    let year = holder * U256::from(epochs_per_year);
    let cap = U256::from(10_000_000u64) * ether * U256::from(masternodes);
    if cap.is_zero() {
        return 0.0;
    }
    let f = |v: U256| v.to_string().parse::<f64>().unwrap_or(f64::INFINITY);
    f(year) / f(cap) * 100.0
}

/// `&dyn StateRead` as a sized `StateRead`, for the 0x88 readers.
pub(crate) struct Dyn<'a>(pub(crate) &'a dyn StateRead);
impl StateRead for Dyn<'_> {
    fn account(&self, a: Address) -> Option<xone_state::Account> {
        self.0.account(a)
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.0.storage(a, k)
    }
}

fn resolve(c: &Ctx, r: BlockRef) -> Result<Option<B256>, RpcError> {
    Ok(match r {
        BlockRef::Hash(h) => c.be.chain.block(h).map(|b| b.hash),
        BlockRef::CanonicalHash(h) => match c.be.chain.block(h) {
            Some(b) if c.be.chain.hash_by_number(b.header.number) != Some(h) => {
                return Err(crate::types::not_canonical());
            }
            b => b.map(|b| b.hash),
        },
        BlockRef::Pending => c.be.chain.pending_block()?.map(|b| b.hash),
        BlockRef::Number(n) => {
            if n > c.be.chain.head().0 {
                return Ok(None);
            }
            c.be.chain.history(Class::Body, n)?;
            c.be.chain.hash_by_number(n)
        }
    })
}

/// `rpcOutputBlockSigners` (`api_xdc.go:292-338`): the recovered seals, not the sign transactions.
/// V1: the M2 validator seal, then the M1 creator seal; V2: the creator seal in `validator`. Never
/// split `validator` into 20-byte chunks. With no recoverable seal the miner field stands in.
fn block_signers(spec: &xone_chainspec::ChainSpec, h: &Header, v2: bool) -> Vec<Address> {
    let mut out: Vec<Address> = vec![];
    let mut add = |a: Address| {
        if !out.contains(&a) {
            out.push(a);
        }
    };
    if v2 {
        if let Ok(a) = spec.v2_signer(h) {
            add(a);
        }
    } else {
        if let Ok(a) = xone_primitives::ecrecover(&h.seal_hash(), &h.validator) {
            add(a);
        }
        if let Ok(a) = h.v1_signer() {
            add(a);
        }
    }
    if out.is_empty() {
        out.push(h.coinbase);
    }
    out
}

fn is_v2(c: &Ctx, number: u64) -> bool {
    c.be.chain
        .spec()
        .xdpos
        .v2
        .as_ref()
        .is_some_and(|v| number > v.switch_block)
}

/// A missing block, or a block with no masternodes, is the empty answer with no error.
fn signers(c: &Ctx, r: BlockRef) -> R {
    let Some(h) = resolve(c, r)? else {
        return Ok(json!([]));
    };
    let mn = c.be.consensus.masternodes(h)?;
    if mn.is_empty() {
        return Ok(json!([]));
    }
    let header =
        c.be.chain
            .header(h)
            .ok_or_else(|| RpcError::server("header not found"))?;
    Ok(Value::Array(
        block_signers(c.be.chain.spec(), &header, is_v2(c, header.number))
            .into_iter()
            .map(addr)
            .collect(),
    ))
}

/// `findFinalityOfBlock` (`api_xdc.go:341-378`): 100 for a canonical V2 block at or below the
/// QC-committed one (F-2026-19638), else `signers * 100 / masternodes`.
fn finality(c: &Ctx, r: BlockRef) -> R {
    let Some(h) = resolve(c, r)? else {
        return Ok(json!(0));
    };
    let mn = c.be.consensus.masternodes(h)?;
    if mn.is_empty() {
        return Ok(json!(0));
    }
    let header =
        c.be.chain
            .header(h)
            .ok_or_else(|| RpcError::server("header not found"))?;
    let v2 = is_v2(c, header.number);
    if v2
        && c.be.chain.finalized().is_some_and(|f| header.number <= f)
        && c.be.chain.hash_by_number(header.number) == Some(h)
    {
        return Ok(json!(100));
    }
    let n = block_signers(c.be.chain.spec(), &header, v2).len();
    Ok(json!(n * 100 / mn.len()))
}

fn candidate_status(c: &Ctx, p: &Params) -> R {
    let who = p.address(0)?;
    let (cp, epoch, _) = checkpoint_of_epoch(c, p, 1)?;
    let mut m = json!({"status": "", "capacity": 0, "success": true, "epoch": epoch});
    let Some(h) = c.be.chain.hash_by_number(cp) else {
        m["success"] = json!(false);
        return Ok(m);
    };
    c.be.chain.history(Class::State, cp)?;
    let (list, cap) = c.be.state.query(h, |st| {
        let st = Dyn(st);
        let list = vc::candidates(&st);
        let cap = list.contains(&who).then(|| vc::candidate_cap(&st, who));
        (list, cap)
    })?;
    if list.is_empty() {
        m["success"] = json!(false);
        return Ok(m);
    }
    let is_candidate = cap.is_some();
    if let Some(cap) = cap {
        m["status"] = json!("PROPOSED");
        m["capacity"] = bigint(cap);
    }
    let mn = c.be.consensus.masternodes(h)?;
    if mn.is_empty() {
        m["success"] = json!(false);
        return Ok(m);
    }
    if mn.contains(&who) {
        m["status"] = json!("MASTERNODE");
        if !is_candidate {
            m["capacity"] = json!(-1);
        }
    }
    Ok(m)
}

fn candidates(c: &Ctx, p: &Params) -> R {
    let (cp, epoch, _) = checkpoint_of_epoch(c, p, 0)?;
    let mut m = json!({"candidates": [], "success": true, "epoch": epoch});
    let h =
        c.be.chain
            .hash_by_number(cp)
            .ok_or_else(|| RpcError::server("header not found"))?;
    c.be.chain.history(Class::State, cp)?;
    let mut rows: Vec<(U256, Address, Option<Address>)> = c.be.state.query(h, |st| {
        let st = Dyn(st);
        vc::candidates(&st)
            .into_iter()
            .map(|a| (vc::candidate_cap(&st, a), a, vc::candidate_owner(&st, a)))
            .collect()
    })?;
    // `sort.Slice` by capacity descending; Go's sort is not stable, ties follow its pdqsort.
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    m["candidates"] = Value::Array(
        rows.into_iter()
            .map(|(cap, a, owner)| json!({"address": addr(a), "capacity": bigint(cap), "owner": owner.map_or_else(|| addr(Address::ZERO), addr)}))
            .collect(),
    );
    Ok(m)
}

/// geth `GetCheckpointFromEpoch` (`internal/ethapi/api_xdc.go:539`): `[checkpoint, epoch]`, the
/// epoch-switch block of an epoch and the epoch itself. A tag below zero (`latest`, `pending`,
/// `finalized`, `safe`) means the epoch of the head. Epochs 0 and 1 have checkpoint 0, V1 epochs
/// `Epoch * (epoch - 1)`, V2 epochs (from `SwitchEpoch`) the round-based switch block. geth does
/// not return an error: a failed lookup is `[0, epoch]`.
fn checkpoint_from_epoch(c: &Ctx, p: &Params) -> R {
    let (checkpoint, epoch, head_failed) = checkpoint_of_epoch(c, p, 0)?;
    if head_failed {
        return Ok(json!([q(0), "latest"]));
    }
    Ok(json!([q(checkpoint), q(epoch)]))
}

/// geth `GetCheckpointFromEpoch` for the argument `i` of a call: `(checkpoint, epoch, head_failed)`. It is the
/// epoch reading that `GetCandidateStatus` and `GetCandidates` use too (`api_xdc.go:144`, `:235`), F-2026-20640:
/// the argument is an epoch, not a block number. `head_failed` is geth's `(0, latest)` for a tag whose head
/// epoch is unknown (the epoch of the answer is then the tag itself; as a number it is `-2`).
fn checkpoint_of_epoch(c: &Ctx, p: &Params, i: usize) -> Result<(u64, u64, bool), RpcError> {
    // `rpc.BlockNumber`: a quantity string or a tag; a bare number does not decode
    let given = match p.opt(i) {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => {
            return Err(RpcError::invalid_params(format!(
                "missing value for required argument {i}"
            )));
        }
    };
    let latest = !matches!(given, Some(s) if s.starts_with("0x") || s == "earliest");
    let spec = c.be.chain.spec();
    let epoch_len = spec.xdpos.epoch.max(1);
    let v2 = spec.xdpos.v2.as_ref();
    let out = |checkpoint: u64, epoch: u64| Ok((checkpoint, epoch, false));
    if latest {
        let (n, hash) = c.be.chain.head();
        let Some(v) = v2.filter(|v| n > v.switch_block) else {
            let e = n / epoch_len;
            return out(e * epoch_len, e);
        };
        // geth `GetCurrentEpochSwitchBlock`: the epoch is `SwitchEpoch + round / Epoch`
        let epoch = match c.be.consensus.round(hash) {
            Ok(round) => v.switch_epoch + round / epoch_len,
            Err(_) => return Ok((0, u64::MAX - 1, true)),
        };
        return match c.be.consensus.epoch_info(epoch) {
            Ok(i) => out(i.first_block, epoch),
            Err(_) => Ok((0, u64::MAX - 1, true)),
        };
    }
    let epoch = match given {
        Some("earliest") => 0,
        Some(s) => u64::from_str_radix(&s[2..], 16).map_err(|_| {
            RpcError::invalid_params(format!(
                "invalid argument {i}: hex string has invalid digits"
            ))
        })?,
        None => 0,
    };
    let mut checkpoint = if epoch < 2 {
        0
    } else {
        epoch_len * (epoch - 1)
    };
    if let Some(v) = v2.filter(|v| epoch >= v.switch_epoch && epoch >= 2) {
        let _ = v;
        match c.be.consensus.epoch_info(epoch) {
            Ok(i) => checkpoint = i.first_block,
            Err(_) => return out(0, epoch),
        }
    }
    out(checkpoint, epoch)
}

#[cfg(test)]
mod roi_tests {
    use super::staker_roi;

    /// Recorded from $XONE_ARCHIVE_SSH `eth_getStakerROI` (geth-XDC 6fc8e8c2): 4.055555555555555 with 108
    /// masternodes, epoch 900, period 2, reward 5000.
    #[test]
    fn matches_the_oracle_value() {
        assert_eq!(staker_roi(900, 2, 5000, 108, 838_000), 4.055555555555555);
        assert_eq!(staker_roi(900, 2, 5000, 18, 838_000), 24.333333333333332);
        assert_eq!(staker_roi(900, 2, 5000, 108, 1799), 0.0);
        assert_eq!(staker_roi(900, 2, 5000, 0, 838_000), 0.0);
    }
}

/// Hacken F-2026-19638: the signers of a block are the recovered seals, never the 20-byte chunks of the
/// 65-byte `validator` field (geth `rpcOutputBlockSigners`, `api_xdc.go:285-322`). A seal that does not
/// recover leaves the miner field alone, on V1 and on V2.
#[cfg(test)]
mod signers_tests {
    use super::block_signers;
    use alloy_primitives::{Address, Bytes};
    use xone_primitives::Header;

    #[test]
    fn audit_f19638_an_unrecoverable_seal_gives_the_miner_and_not_address_chunks() {
        let miner = Address::repeat_byte(0x77);
        let h = Header {
            coinbase: miner,
            number: 5,
            validator: Bytes::from(vec![0x11; 65]),
            extra_data: Bytes::from(vec![0u8; 32 + 65]),
            ..Header::default()
        };
        let spec = xone_chainspec::Network::Apothem.spec();
        for v2 in [false, true] {
            assert_eq!(block_signers(&spec, &h, v2), vec![miner], "v2 = {v2}");
        }
    }
}
