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
    #[cfg(feature = "pq-devnet")]
    r.add("eth_getPqRoleKey", Cost::C1, pq_role_key);
    r.add("eth_getCandidates", Cost::C1, candidates);
    r.add("eth_getAccountInfo", Cost::C1, account_info);
    r.add("eth_getStorageValues", Cost::C1, storage_values);
    r.add(
        "eth_getTransactionAndReceiptProof",
        Cost::C2,
        tx_receipt_proof,
    );
    // geth-XDC `GetRewardByHash` reads the reward files of `--store-reward`; with the flag off (or no
    // record for the hash) the answer is the empty object, as the oracle's.
    r.add("eth_getRewardByHash", Cost::C1, |c, p| {
        let rec = c.be.consensus.reward_by_hash(p.hash(0)?);
        Ok(rec.map_or_else(|| json!({}), |r| numbers(geth_shape(r))))
    });
    r.add("eth_getStakerROI", Cost::C1, staker_roi_rpc);
    r.add(
        "eth_getStakerROIMasternode",
        Cost::C1,
        staker_roi_masternode,
    );
}

/// geth `GetStakerROIMasternode` (`internal/ethapi/api.go:2556`, `GetVotersRewards`
/// `eth/api_backend.go:526`, `GetVotersCap` `:607`, `GetEpochDuration` `:631`): the voters' share of the last
/// completed epoch's reward of the masternode, per year, over the voters' stake at the current checkpoint.
/// The voter amounts are the `rewards[masternode]` of the stored record of the previous checkpoint. A node
/// with no such record (no `--store-reward` then) cannot calculate it and keeps the former error.
fn staker_roi_masternode(c: &Ctx, p: &Params) -> R {
    let mn = p.address(0)?;
    if mn == Address::ZERO {
        return Err(RpcError::server("invalid masternode address"));
    }
    let no_data = || {
        RpcError::server("GetStakerROIMasternode: voter reward data not available in this client")
    };
    let spec = c.be.chain.spec();
    let epoch_len = spec.xdpos.epoch.max(1);
    let (cur, epoch, failed) = head_checkpoint(c);
    let v2 = spec
        .xdpos
        .v2
        .as_ref()
        .is_some_and(|v| epoch >= v.switch_epoch);
    let prev = if v2 {
        c.be.consensus
            .epoch_info(epoch.saturating_sub(1))
            .map(|i| i.first_block)
            .ok()
    } else {
        cur.checked_sub(epoch_len)
    };
    // geth returns 0 when there is no previous checkpoint
    let Some(prev) = prev.filter(|p| !failed && *p > 0) else {
        return Ok(json!(0));
    };
    let hash = |n: u64| c.be.chain.hash_by_number(n).ok_or_else(no_data);
    let rec =
        c.be.consensus
            .reward_by_hash(hash(prev)?)
            .ok_or_else(no_data)?;
    // the masternode did not sign in that epoch: geth has no voter rewards and answers 0
    let Some(voters) = rec["rewards"]
        .get(format!("{mn:#x}"))
        .and_then(Value::as_object)
    else {
        return Ok(json!(0));
    };
    let wei = |v: &Value| {
        v.as_str()
            .and_then(|s| s.parse::<U256>().ok())
            .unwrap_or(U256::ZERO)
    };
    let reward: U256 = voters.values().map(wei).sum();
    let addrs: Vec<Address> = voters.keys().filter_map(|k| k.parse().ok()).collect();
    c.be.chain.history(Class::State, cur)?;
    let cap: U256 = c.be.state.query(hash(cur)?, |st| {
        let st = Dyn(st);
        addrs.iter().map(|v| vc::voter_cap(&st, mn, *v)).sum()
    })?;
    // `GetEpochDuration`: the block times of the checkpoints of the head's epoch and the one before, `Uint64` of the (negative) gap
    let head = c.be.chain.head().0;
    let last = head - head % epoch_len;
    let time = |n: u64| -> Result<u64, RpcError> {
        Ok(c.be.chain.header(hash(n)?).ok_or_else(no_data)?.timestamp)
    };
    let duration = time(last.saturating_sub(epoch_len))?.abs_diff(time(last)?);
    let per_year = 365 * 86_400 / duration.max(1);
    let year: U256 = (reward >> 1) * U256::from(per_year);
    if year.is_zero() {
        return Err(RpcError::server("division by zero"));
    }
    // geth: `100.0 / float64(totalCap / year)`, with `Uint64` taking the low 64 bits
    let q = (cap / year).as_limbs()[0];
    let roi = 100.0 / q.to_string().parse::<f64>().unwrap_or(f64::INFINITY);
    if !roi.is_finite() {
        return Err(RpcError::server("json: unsupported value: +Inf"));
    }
    Ok(json!(roi))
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
    let mut asks: Vec<(Address, Vec<B256>)> = Vec::with_capacity(req.len());
    let mut total = 0usize;
    for (a, slots) in req {
        let addr = crate::types::parse_address(a)?;
        let slots = slots
            .as_array()
            .ok_or_else(|| RpcError::invalid_params("invalid slot list"))?;
        total += slots.len();
        if total > MAX_SLOTS {
            return Err(RpcError::new(-38026, "too many slots (max 1024)"));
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
    if total == 0 {
        return Err(RpcError::invalid_params("empty request"));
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
    let code_size = match acc
        .as_ref()
        .filter(|x| x.code_hash != alloy_primitives::KECCAK256_EMPTY)
    {
        None => 0,
        Some(x) => {
            let b =
                c.be.state
                    .code(x.code_hash)
                    .ok_or_else(|| RpcError::server("code not found"))?;
            u64::try_from(b.len()).unwrap_or(u64::MAX)
        }
    };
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
    c.be.chain.spec().xdpos.is_v2(number)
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

/// Devnet only (feature `pq-devnet`, chain spec `pq_devnet`): `eth_getPqRoleKey(validator,
/// role, epoch, block?)`, the role key the registry predeploy gives `validator` in registry epoch
/// `epoch` (`pq_registry::epoch_index`), read from the state of `block` (default `latest`).
#[cfg(feature = "pq-devnet")]
fn pq_role_key(c: &Ctx, p: &Params) -> R {
    use xone_primitives::pq_registry::{read, KeyState, Role, PQ_ROLE_REGISTRY_ADDRESS};
    if !c.be.chain.spec().pq_devnet() {
        return Err(RpcError::invalid_params(
            "the PQ role-key registry exists only on a pq_devnet chain",
        ));
    }
    let who = p.address(0)?;
    let role = match p.opt(1).and_then(Value::as_u64) {
        Some(0) => Role::Seal,
        Some(1) => Role::Vote,
        Some(2) => Role::Timeout,
        Some(3) => Role::SignTx,
        _ => {
            return Err(RpcError::invalid_params(
                "invalid argument 1: role is 0 to 3",
            ))
        }
    };
    let epoch = p
        .opt(2)
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcError::invalid_params("invalid argument 2: epoch is a number"))?;
    let spec = c.be.chain.spec();
    // v0.5 chains (pqV05Stage1Block scheduled) read PQRegistry 0x...009b only
    let st = if xone_consensus::v2::pq_registry_a1::v05_registry_scheduled(spec) {
        use xone_consensus::v2::pq_registry_a1::{candidate_role_state, PQ_REGISTRY_A1_ADDRESS};
        let scheme = xone_consensus::v2::hybrid::pq_id(spec);
        crate::eth::query_at(c, p, 3, |s| {
            candidate_role_state(who, role, epoch, scheme, |slot| {
                s.storage(PQ_REGISTRY_A1_ADDRESS, slot)
            })
        })?
    } else {
        crate::eth::query_at(c, p, 3, |s| {
            read(who, role, epoch, |slot| {
                s.storage(PQ_ROLE_REGISTRY_ADDRESS, slot)
            })
        })?
    };
    Ok(match st {
        KeyState::Unregistered => json!({"state": "unregistered"}),
        KeyState::Revoked => json!({"state": "revoked"}),
        KeyState::Active(k) => json!({
            "state": "active",
            "algId": q(u64::from(k.alg_id)),
            "publicKey": crate::json::hex(&k.public_key),
            "validFromEpoch": q(k.valid_from_epoch),
            "validToEpoch": q(k.valid_to_epoch),
        }),
    })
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
    // geth: `latest` reads the candidates from the head state, a numbered epoch from its checkpoint
    let sh = if matches!(p.opt(1), Some(Value::String(s)) if s == "latest") {
        c.be.chain.head().1
    } else {
        h
    };
    let (list, cap) = c.be.state.query(sh, |st| {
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
        return Ok(m);
    }
    // geth: a full set, or a non-candidate, stays as it is
    let max = max_masternodes_at(c, cp, h)?;
    let mn_len = u64::try_from(mn.len()).unwrap_or(u64::MAX);
    if !is_candidate || mn_len >= max {
        return Ok(m);
    }
    let header =
        c.be.chain
            .header(h)
            .ok_or_else(|| RpcError::server("header not found"))?;
    // the checkpoint header's penalties and those of the previous `LimitPenaltyEpoch` (4) checkpoints
    let epoch_len = c.be.chain.spec().xdpos.epoch;
    let mut raw = header.penalties.to_vec();
    for i in 1..=4u64 {
        let Some(back) = epoch_len.checked_mul(i).and_then(|d| cp.checked_sub(d)) else {
            break;
        };
        if let Some(ph) =
            c.be.chain
                .hash_by_number(back)
                .and_then(|x| c.be.chain.header(x))
        {
            raw.extend_from_slice(&ph.penalties);
        }
    }
    let penalties: Vec<Address> = raw
        .as_chunks::<20>()
        .0
        .iter()
        .copied()
        .map(Address::from)
        .collect();
    let mut cands: Vec<(Address, U256)> = c.be.state.query(sh, |st| {
        let st = Dyn(st);
        vc::candidates(&st)
            .into_iter()
            .map(|a| (a, vc::candidate_cap(&st, a)))
            .collect()
    })?;
    if u64::try_from(cands.len()).unwrap_or(u64::MAX) > max {
        xone_consensus::v1::sort_by_stake_desc(&mut cands);
    }
    if is_slashed(who, &cands, mn_len, max, &penalties) {
        m["status"] = json!("SLASHED");
    }
    Ok(m)
}

/// `GetCandidateStatus` tail: SLASHED only if the address is penalised and every earlier penalised candidate
/// plus the masternodes still leave it a slot below `max`. Like geth, a repeated penalty counts twice.
fn is_slashed(
    who: Address,
    cands: &[(Address, U256)],
    masternodes: u64,
    max: u64,
    penalties: &[Address],
) -> bool {
    let mut total = masternodes;
    for (cand, _) in cands {
        for pen in penalties {
            if cand == pen {
                if who == *pen {
                    return true;
                }
                total += 1;
                if total >= max {
                    return false;
                }
            }
        }
    }
    false
}

/// The masternode cap of the checkpoint block, as geth `GetCandidateStatus` picks it.
fn max_masternodes_at(c: &Ctx, number: u64, hash: B256) -> Result<u64, RpcError> {
    let spec = c.be.chain.spec();
    if let Some(v2) = spec.xdpos.v2.as_ref().filter(|v| number > v.switch_block) {
        let round = c.be.consensus.round(hash)?;
        return Ok(v2
            .config_at_round(round)
            .map_or(0, |cfg| cfg.max_masternodes));
    }
    Ok(if spec.tip_increase_masternodes.is_active(number) {
        spec.xdpos.max_masternodes_v2
    } else {
        18
    })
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
    rows.sort_by_key(|a| std::cmp::Reverse(a.0));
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

/// The `(checkpoint, epoch, head_failed)` of the head: geth `GetCurrentEpochSwitchBlock`.
fn head_checkpoint(c: &Ctx) -> (u64, u64, bool) {
    let spec = c.be.chain.spec();
    let epoch_len = spec.xdpos.epoch.max(1);
    let (n, hash) = c.be.chain.head();
    let Some(v) = spec.xdpos.v2.as_ref().filter(|v| n > v.switch_block) else {
        let e = n / epoch_len;
        return (e * epoch_len, e, false);
    };
    // the epoch is `SwitchEpoch + round / Epoch`
    let epoch = match c.be.consensus.round(hash) {
        Ok(round) => v.switch_epoch + round / epoch_len,
        Err(_) => return (0, u64::MAX - 1, true),
    };
    match c.be.consensus.epoch_info(epoch) {
        Ok(i) => (i.first_block, epoch, false),
        Err(_) => (0, u64::MAX - 1, true),
    }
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
    // geth `rpc.BlockNumber`: a tag, else a strict hexutil Uint64 (at most MaxInt64)
    if matches!(
        given,
        Some("latest" | "pending" | "finalized" | "committed" | "safe")
    ) {
        return Ok(head_checkpoint(c));
    }
    let spec = c.be.chain.spec();
    let epoch_len = spec.xdpos.epoch.max(1);
    let v2 = spec.xdpos.v2.as_ref();
    let out = |checkpoint: u64, epoch: u64| Ok((checkpoint, epoch, false));
    let epoch = match given {
        Some("earliest") => 0,
        Some(s) => crate::types::parse_quantity(s)
            .ok()
            .filter(|n| i64::try_from(*n).is_ok())
            .ok_or_else(|| {
                RpcError::invalid_params(format!("invalid argument {i}: invalid epoch"))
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
mod candidate_status_tests {
    use super::is_slashed;
    use alloy_primitives::{Address, U256};

    fn a(n: u8) -> Address {
        Address::repeat_byte(n)
    }
    fn cands(n: u8) -> Vec<(Address, U256)> {
        (1..=n).map(|i| (a(i), U256::from(100 - i))).collect()
    }

    #[test]
    fn candidate_status_marks_a_penalised_candidate_slashed_below_the_masternode_cap() {
        assert!(is_slashed(a(3), &cands(5), 1, 4, &[a(3)]));
        assert!(!is_slashed(a(3), &cands(5), 1, 4, &[a(2)]));
    }

    #[test]
    fn candidate_status_equal_stakes_follow_the_go_sort_order() {
        // 1 masternode, cap 3, four equal stakes, a(1) a(2) a(3) penalised. The Go sort gives
        // [a(4), a(3), a(2), a(1)] (measured with the gosort port), so a(3) is first among the penalised
        // a(3) sees no earlier penalised candidate and is SLASHED; a stable sort would
        // count a(1) and a(2) first and answer PROPOSED.
        let mut c: Vec<(Address, U256)> = (1..=4).map(|i| (a(i), U256::from(10))).collect();
        xone_consensus::v1::sort_by_stake_desc(&mut c);
        let order: Vec<Address> = c.iter().map(|x| x.0).collect();
        assert_eq!(order, vec![a(4), a(3), a(2), a(1)]);
        assert!(is_slashed(a(3), &c, 1, 3, &[a(1), a(2), a(3)]));
    }

    #[test]
    fn candidate_status_penalised_candidate_beyond_the_cap_stays_proposed() {
        // 1 masternode, cap 3: two earlier penalised candidates fill the set before a(3)
        assert!(!is_slashed(a(3), &cands(5), 1, 3, &[a(1), a(2), a(3)]));
    }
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

/// A stored reward record has its amounts as decimal strings; geth writes `*big.Int` as numbers.
/// `GetRewardByHash` (`eth/api_backend.go:476-520`) serves each signer entry with the json tags
/// `sign` and `reward` and drops the top-level `signSlots` that the stored file holds. Rows written
/// by the build that used `Sign`/`Reward` are renamed here, and `signSlots` is removed.
pub(crate) fn geth_shape(mut rec: Value) -> Value {
    for k in ["signers", "signersProtector", "signersObserver"] {
        for e in rec
            .get_mut(k)
            .and_then(Value::as_object_mut)
            .into_iter()
            .flat_map(|m| m.values_mut())
        {
            for (old, new) in [("Sign", "sign"), ("Reward", "reward")] {
                if let Some(v) = e.as_object_mut().and_then(|o| o.remove(old)) {
                    e[new] = v;
                }
            }
        }
    }
    rec.as_object_mut().map(|o| o.remove("signSlots"));
    rec
}

#[cfg(test)]
mod reward_shape_tests {
    use super::geth_shape;
    use serde_json::json;

    #[test]
    fn both_row_formats_serve_lowercase_without_sign_slots() {
        let want = json!({"signers": {"0xaa": {"sign": "2", "reward": "9"}}, "rewards": {}});
        // a row of the build that wrote `Sign`/`Reward` and `signSlots`
        let old = json!({"signers": {"0xaa": {"Sign": "2", "Reward": "9"}}, "rewards": {}, "signSlots": 7});
        assert_eq!(geth_shape(old), want);
        assert_eq!(geth_shape(want.clone()), want);
    }

    /// A V1 record has no `signersProtector` or `signersObserver`: they stay absent (no `null`
    /// keys, as the first lowercase-key build served them), and a present one is renamed like `signers`.
    #[test]
    fn missing_signer_groups_stay_missing() {
        let v1 = json!({"signers": {"0xaa": {"Sign": "2", "Reward": "9"}}, "rewards": {}});
        let got = geth_shape(v1);
        assert_eq!(
            got,
            json!({"signers": {"0xaa": {"sign": "2", "reward": "9"}}, "rewards": {}})
        );
        let mut keys: Vec<_> = got.as_object().into_iter().flat_map(|o| o.keys()).collect();
        keys.sort();
        assert_eq!(keys, ["rewards", "signers"], "{got}");
        let v2 = json!({"signers": {}, "signersProtector": {"0xbb": {"Sign": "1", "Reward": "3"}},
            "rewards": {}});
        assert_eq!(
            geth_shape(v2),
            json!({"signers": {}, "signersProtector": {"0xbb": {"sign": "1", "reward": "3"}},
                "rewards": {}})
        );
        // an empty record is not given keys either
        assert_eq!(geth_shape(json!({})), json!({}));
    }
}

fn numbers(v: Value) -> Value {
    match v {
        Value::String(s) => s
            .parse::<U256>()
            .map_or(Value::String(s), crate::json::bigint),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, numbers(v))).collect()),
        v => v,
    }
}
