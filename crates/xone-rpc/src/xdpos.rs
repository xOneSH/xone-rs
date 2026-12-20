//! The `XDPoS` namespace, PascalCase and case-sensitive (geth `consensus/XDPoS/api.go:41-184`,
//! `api_extended.go:119-395`). The set is exactly [`METHODS`]; `xdpos_getSigners` is `-32601`.

use crate::{
    json::{addr, h256, q},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use alloy_primitives::{Address, B256, U256};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use xone_primitives::Header;

/// The namespace's method set, as served by xOneGo `pkg/rpc/xdposapi` (13) plus `getV2BlockByNumber` and
/// `getV2BlockByHash`, and the XDPoSChain v3 additions of [`crate::xdc_v3`].
pub const METHODS: [&str; 26] = [
    "XDPoS_calculateBlockInfoByV1EpochNum",
    "XDPoS_getBlockInfoByEpochNum",
    "XDPoS_getBlockInfoByV2EpochNum",
    "XDPoS_discard",
    "XDPoS_getConfig",
    "XDPoS_getCandidates",
    "XDPoS_getDuties",
    "XDPoS_getEvidence",
    "XDPoS_getLiveness",
    "XDPoS_getEpochNumbersBetween",
    "XDPoS_getLatestPoolStatus",
    "XDPoS_getMasternodes",
    "XDPoS_getMasternodesByNumber",
    "XDPoS_getMissedRoundsInEpochByBlockNum",
    "XDPoS_getRewardByAccount",
    "XDPoS_getSigners",
    "XDPoS_getSignersAtHash",
    "XDPoS_getSigningTxCountByEpoch",
    "XDPoS_getSnapshot",
    "XDPoS_getSnapshotAtHash",
    "XDPoS_getV2BlockByHash",
    "XDPoS_getV2BlockByHeader",
    "XDPoS_getV2BlockByNumber",
    "XDPoS_networkInformation",
    "XDPoS_proposals",
    "XDPoS_propose",
];

pub fn register(r: &mut Registry) {
    r.add("XDPoS_getSnapshot", Cost::C1, |c, p| snapshot(c, p, |s| s));
    r.add("XDPoS_getSnapshotAtHash", Cost::C1, |c, p| {
        snapshot_at(c, p, |s| s)
    });
    r.add("XDPoS_getSigners", Cost::C1, |c, p| snapshot(c, p, signers));
    r.add("XDPoS_getSignersAtHash", Cost::C1, |c, p| {
        snapshot_at(c, p, signers)
    });
    // geth `API.GetCandidates` returns the snapshot's signers (`api.go:184-199`).
    r.add("XDPoS_getCandidates", Cost::C1, |c, p| {
        snapshot(c, p, signers)
    });
    r.add("XDPoS_getDuties", Cost::C1, duties);
    r.add("XDPoS_getLiveness", Cost::C1, liveness);
    r.add("XDPoS_getEvidence", Cost::C1, evidence);
    r.add("XDPoS_getMasternodes", Cost::C1, masternodes);
    r.add(
        "XDPoS_getMasternodesByNumber",
        Cost::C1,
        masternodes_by_number,
    );
    r.add("XDPoS_getV2BlockByNumber", Cost::C1, v2_block);
    r.add("XDPoS_getV2BlockByHash", Cost::C1, |c, p| {
        let hash = p.hash(0)?;
        v2_info(c, c.be.chain.header(hash).map(|h| (h, hash)))
    });
    r.add("XDPoS_getBlockInfoByEpochNum", Cost::C1, epoch_info);
    r.add("XDPoS_getEpochNumbersBetween", Cost::C1, epochs_between);
    r.add(
        "XDPoS_getMissedRoundsInEpochByBlockNum",
        Cost::C1,
        missed_rounds,
    );
    r.add("XDPoS_getLatestPoolStatus", Cost::C0, |c, _| {
        let (vote_pool, timeout_pool, round) = c.be.consensus.latest_pool_status();
        // geth-XDC consensus/XDPoS/api_extended.go:351-357 (pin 6fc8e8c2) returns MessageStatus with
        // votePool and timeoutPool only; `round` is an addition kept for ethereum_rules
        let mut out = json!({ "votePool": vote_pool, "timeoutPool": timeout_pool });
        if c.be.chain.spec().ethereum_rules {
            out["round"] = crate::json::q(round);
        }
        Ok(out)
    });
    r.add("XDPoS_networkInformation", Cost::C0, network_information);
    crate::xdc_v3::register_xdpos(r);
    r.add("XDPoS_getRewardByAccount", Cost::C1, |c, p| {
        let (who, b, e) = (
            p.address(0)?,
            p.number_or_latest(1)?,
            p.number_or_latest(2)?,
        );
        reward_by_account(c, who, b, e)
    });
}

/// geth `API.GetRewardByAccount` (`consensus/XDPoS/api.go:488`, range scan `:566`): the account's reward
/// in each stored epoch record from `begin` to `end`, and their totals. Go structs without tags, so the
/// keys are the field names; amounts are JSON numbers.
fn reward_by_account(c: &Ctx, who: Address, begin: u64, end: u64) -> R {
    for (n, what) in [(begin, "begin"), (end, "end")] {
        if c.be.chain.hash_by_number(n).is_none() {
            return Err(RpcError::server(format!("illegal {what} block number {n}")));
        }
    }
    if begin > end {
        return Err(RpcError::server(format!(
            "illegal block numbers: begin({begin}) > end({end})"
        )));
    }
    if end - begin > 1_500_000 {
        return Err(RpcError::server(
            "block range over limit of 1,500,000 blocks",
        ));
    }
    let wei = |v: &Value| v.as_str().and_then(|s| s.parse::<U256>().ok());
    let me = format!("{who:#x}");
    let (mut total, mut delegated) = (
        U256::ZERO,
        std::collections::BTreeMap::<String, U256>::new(),
    );
    let mut epochs = Vec::new();
    for (number, rec) in c.be.consensus.reward_rows(begin, end)? {
        let rec = crate::xdc_ext::geth_shape(rec);
        // geth reads `signers`, then `signersProtector`, then `signersObserver`: the first that names the account
        let tier = [
            ("signers", "rewards", "MasterNode"),
            ("signersProtector", "rewardsProtector", "ProtectorNode"),
            ("signersObserver", "rewardsObserver", "ObserverNode"),
        ]
        .into_iter()
        .find(|(sk, _, _)| rec[sk].get(&me).is_some());
        let (mut status, mut reward, mut by_holder) = ("", Value::Null, Map::new());
        if let Some((sk, rk, name)) = tier {
            status = name;
            if let Some(r) = wei(&rec[sk][&me]["reward"]) {
                total += r;
                reward = crate::json::bigint(r);
            }
            for (h, v) in rec[rk][&me].as_object().into_iter().flatten() {
                if let Some(v) = wei(v) {
                    *delegated.entry(h.clone()).or_default() += v;
                    by_holder.insert(h.clone(), crate::json::bigint(v));
                }
            }
        }
        epochs.push(json!({
            "EpochBlockNum": number, "Address": addr(who), "AccountStatus": status,
            "AccountReward": reward, "DelegatedReward": by_holder,
        }));
    }
    let delegated: Map<String, Value> = delegated
        .into_iter()
        .map(|(k, v)| (k, crate::json::bigint(v)))
        .collect();
    Ok(json!({
        "EpochRewards": epochs,
        "Total": {
            "Address": addr(who), "StartBlockNum": begin, "EndBlockNum": end,
            "TotalAccountReward": crate::json::bigint(total), "TotalDelegatedReward": delegated,
        },
    }))
}

/// `XDPoS_getDuties`: upcoming propose/vote windows for a validator, derived from the
/// active masternode list and the current canonical root. Nothing is signed.
fn duties(c: &Ctx, p: &Params) -> R {
    const MAX: usize = 128;
    const DEFAULT: usize = 16;
    let me = match p.opt(0) {
        None | Some(Value::Null) => c.be.chain.mining_as(),
        Some(Value::String(s)) => Some(crate::types::parse_address(s)?),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "invalid argument 0: expected address",
            ))
        }
    };
    let count = match p.opt(1) {
        None | Some(Value::Null) => DEFAULT,
        Some(Value::String(s)) => {
            let n = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                crate::types::hex_u64(h)
            } else {
                crate::types::dec_u64(s)
            }
            .ok_or_else(|| RpcError::invalid_params("invalid argument 1: expected count"))?;
            usize::try_from(n).unwrap_or(MAX)
        }
        Some(Value::Number(n)) => usize::try_from(n.as_u64().unwrap_or(0)).unwrap_or(MAX),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "invalid argument 1: expected count",
            ))
        }
    };
    if count > MAX {
        return Err(RpcError::invalid_params(format!(
            "count must be at most {MAX}"
        )));
    }
    let (head_n, head_h) = c.be.chain.head();
    let header =
        c.be.chain
            .header(head_h)
            .ok_or_else(|| RpcError::server("unknown block"))?;
    let list = c.be.consensus.masternodes(head_h)?;
    #[allow(
        clippy::disallowed_methods,
        reason = "no penalty list is an empty one for the duties view; the ban asks for a typed error where a missing list is a fault"
    )]
    let penalties = c.be.consensus.penalties(head_h).unwrap_or_default();
    let current = c.be.consensus.round(head_h)?;
    let spec = c.be.chain.spec();
    let epoch = spec.xdpos.epoch;
    let mine_period = spec
        .xdpos
        .v2
        .as_ref()
        .and_then(|v| v.config_at_round(current))
        .map(|c| c.mine_period)
        .unwrap_or(spec.xdpos.period);
    let current_leader = xone_consensus::v2::masternodes::leader(current, epoch, &list).ok();
    let (eligible, reasons) = eligibility(me, &list, &penalties, current_leader);
    let mut duties = Vec::new();
    let n = count.clamp(1, MAX);
    for i in 1..=n {
        let round = current.saturating_add(u64::try_from(i).unwrap_or(u64::MAX));
        let leader = xone_consensus::v2::masternodes::leader(round, epoch, &list)
            .map_err(|e| RpcError::server(format!("no leader for round {round}: {e}")))?;
        let role = match me {
            Some(a) if a == leader => "propose",
            Some(a) if list.contains(&a) => "vote",
            _ => "none",
        };
        let earliest = header
            .timestamp
            .saturating_add(mine_period.saturating_mul(u64::try_from(i).unwrap_or(u64::MAX)));
        duties.push(json!({
            "round": q(round),
            "leader": addr(leader),
            "role": role,
            "earliestSigningTime": q(earliest),
            "dependentRoot": h256(head_h),
        }));
    }
    Ok(json!({
        "validator": me.map(|a| json!(addr(a))).unwrap_or(Value::Null),
        "dependentRoot": h256(head_h),
        "blockNumber": q(head_n),
        "currentRound": q(current),
        "eligible": eligible,
        "reasons": reasons,
        "duties": duties,
    }))
}

fn eligibility(
    me: Option<Address>,
    list: &[Address],
    penalties: &[Address],
    current_leader: Option<Address>,
) -> (bool, Vec<&'static str>) {
    let mut reasons = Vec::new();
    let Some(a) = me else {
        reasons.push("notConfigured");
        return (false, reasons);
    };
    if penalties.contains(&a) {
        reasons.push("penalised");
    }
    if !list.contains(&a) {
        reasons.push("notMasternode");
        return (false, reasons);
    }
    reasons.push("eligibleToVote");
    if current_leader == Some(a) {
        reasons.push("eligibleToPropose");
    }
    (true, reasons)
}

/// `XDPoS_getLiveness`: best-effort last-seen votes, timeouts, and headers per validator.
/// This is not canonical proof and never names a peer.
/// `XDPoS_getEvidence(fromRound?)`: the kept equivocation evidence, oldest round first.
/// Each item holds both signed items as RLP and the signer each recovers to.
fn evidence(c: &Ctx, p: &Params) -> R {
    let from = match p.opt(0) {
        None => 0,
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("invalid argument 0: expected round"))?,
        Some(Value::String(s)) => crate::types::parse_quantity(s)
            .map_err(|_| RpcError::invalid_params("invalid argument 0: expected round"))?,
        Some(_) => {
            return Err(RpcError::invalid_params(
                "invalid argument 0: expected round",
            ))
        }
    };
    Ok(Value::Array(c.be.consensus.evidence(from)))
}

fn liveness(c: &Ctx, p: &Params) -> R {
    let epoch = match p.opt(0) {
        None => None,
        Some(v) => {
            let s = match v {
                Value::String(s) => s.as_str(),
                Value::Number(n) => {
                    let n = n.as_u64().ok_or_else(|| {
                        RpcError::invalid_params("invalid argument 0: expected epoch")
                    })?;
                    let len = c.be.chain.spec().xdpos.epoch;
                    return Ok(liveness_json(c, Some(n), len));
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "invalid argument 0: expected epoch",
                    ))
                }
            };
            Some(
                crate::types::parse_quantity(s)
                    .map_err(|_| RpcError::invalid_params("invalid argument 0: expected epoch"))?,
            )
        }
    };
    let len = c.be.chain.spec().xdpos.epoch;
    Ok(liveness_json(c, epoch, len))
}

fn liveness_json(c: &Ctx, epoch: Option<u64>, epoch_len: u64) -> Value {
    let items: Vec<Value> =
        c.be.consensus
            .validator_liveness()
            .into_iter()
            .filter(|s| match epoch {
                Some(e) if epoch_len != 0 => s.round / epoch_len == e,
                _ => true,
            })
            .map(|s| {
                json!({
                    "validator": addr(s.address),
                    "message": s.message,
                    "round": q(s.round),
                    "source": s.source,
                    "bestEffort": true,
                })
            })
            .collect();
    json!({
        "bestEffort": true,
        "epoch": epoch.map(|e| json!(q(e))).unwrap_or(Value::Null),
        "validators": items,
    })
}

fn unknown_block() -> RpcError {
    RpcError::server("unknown block")
}

/// `getHeaderFromApiBlockNum`: nil and `latest` are the head, a number above it is `None`.
fn header_at(c: &Ctx, p: &Params, i: usize) -> Result<Option<(Header, B256)>, RpcError> {
    let n = p.number_or_latest(i)?;
    let Some(h) = c.be.chain.hash_by_number(n) else {
        return Ok(None);
    };
    Ok(c.be.chain.header(h).map(|x| (x, h)))
}

/// `votes` is Go's nil slice (`null`) for a snapshot made by `newSnapshot` (genesis and checkpoints)
/// and `[]` for one made by `apply` (`snapshot.go:59-73`, `:121-129`; archive vectors).
fn snapshot_json(epoch: u64, s: &xone_consensus::v1::snapshot::Snapshot) -> Value {
    let signers: Map<String, Value> = s
        .signers
        .iter()
        .map(|a| (format!("{a:#x}"), json!({})))
        .collect();
    let recents: Map<String, Value> = s
        .recents
        .iter()
        .map(|(n, a)| (n.to_string(), addr(*a)))
        .collect();
    let votes = if s.votes.is_empty() {
        if s.number.is_multiple_of(epoch.max(1)) {
            Value::Null
        } else {
            json!([])
        }
    } else {
        Value::Array(s.votes.iter().map(|v| json!({"signer": addr(v.signer), "block": v.block, "address": addr(v.address), "authorize": v.authorize})).collect())
    };
    let tally: Map<String, Value> = s
        .tally
        .iter()
        .map(|(a, t)| {
            (
                format!("{a:#x}"),
                json!({"authorize": t.authorize, "votes": t.votes}),
            )
        })
        .collect();
    json!({"number": s.number, "hash": h256(s.hash), "signers": signers, "recents": recents, "votes": votes, "tally": tally})
}

fn signers(s: Value) -> Value {
    // The snapshot object's signer keys are the list, ascending (`Snapshot.GetSigners`).
    Value::Array(s["signers"].as_object().map_or_else(Vec::new, |m| {
        m.keys().map(|k| Value::String(k.clone())).collect()
    }))
}

fn snapshot(c: &Ctx, p: &Params, f: fn(Value) -> Value) -> R {
    let (_, h) = header_at(c, p, 0)?.ok_or_else(unknown_block)?;
    Ok(f(snapshot_json(
        c.be.chain.spec().xdpos.epoch,
        &c.be.consensus.snapshot(h)?,
    )))
}

fn snapshot_at(c: &Ctx, p: &Params, f: fn(Value) -> Value) -> R {
    let h = p.hash(0)?;
    c.be.chain.header(h).ok_or_else(unknown_block)?;
    Ok(f(snapshot_json(
        c.be.chain.spec().xdpos.epoch,
        &c.be.consensus.snapshot(h)?,
    )))
}

fn addrs(v: &[Address]) -> Value {
    Value::Array(v.iter().map(|a| addr(*a)).collect())
}

fn masternodes(c: &Ctx, p: &Params) -> R {
    let (_, h) = header_at(c, p, 0)?.ok_or_else(unknown_block)?;
    Ok(addrs(&c.be.consensus.masternodes(h)?))
}

fn is_v2(c: &Ctx, number: u64) -> bool {
    c.be.chain.spec().xdpos.is_v2(number)
}

fn v2_block(c: &Ctx, p: &Params) -> R {
    v2_info(c, header_at(c, p, 0)?)
}

/// `getV2BlockByNumber` and `getV2BlockByHash` answer one shape (`api_extended.go`).
/// `GetV2BlockByHeader` of a header the caller sent: the masternodes of its own hash when the
/// chain holds it, else of its parent's (the same epoch unless it opens one), else null.
pub(crate) fn v2_header_info(c: &Ctx, h: Header) -> R {
    let hash = h.hash();
    if c.be.chain.header(hash).is_some() {
        return v2_info(c, Some((h, hash)));
    }
    let mut m = json!({"hash": h256(hash), "number": h.number, "round": 0, "masternodes": null, "encodedQC": ""});
    if is_v2(c, h.number) {
        if let Ok(x) = h.extra_fields_v2() {
            m["round"] = json!(x.round);
            let mut enc = Vec::new();
            alloy_rlp::Encodable::encode(&x.quorum_cert, &mut enc);
            m["encodedQC"] = json!(STANDARD.encode(&enc));
        }
        if let Ok(mn) = c.be.consensus.masternodes(h.parent_hash) {
            m["masternodes"] = addrs(&mn);
        }
    }
    Ok(m)
}

fn v2_info(c: &Ctx, found: Option<(Header, B256)>) -> R {
    let Some((h, hash)) = found else {
        return Ok(
            json!({"hash": h256(B256::ZERO), "number": null, "round": 0, "masternodes": null, "encodedQC": "", "error": "block not found"}),
        );
    };
    let mut m = json!({"hash": h256(hash), "number": h.number, "round": 0, "masternodes": null, "encodedQC": ""});
    if is_v2(c, h.number) {
        if let Ok(r) = c.be.consensus.round(hash) {
            m["round"] = json!(r);
        }
        m["masternodes"] = addrs(&c.be.consensus.masternodes(hash)?);
        // F-2026-19639: the QC the header carries, re-encoded by RLP and base64.
        if let Ok(x) = h.extra_fields_v2() {
            let mut enc = Vec::new();
            alloy_rlp::Encodable::encode(&x.quorum_cert, &mut enc);
            m["encodedQC"] = json!(STANDARD.encode(&enc));
        }
    }
    Ok(m)
}

/// `masternodesStatus` (`api_extended.go:171-248`). Fields are PascalCase; the tier keys are omitted
/// when empty; `Error` is `null` on success. The mainnet shape (no `Epoch`) is `chain_id == 50`.
fn masternodes_by_number(c: &Ctx, p: &Params) -> R {
    let Some((h, hash)) = header_at(c, p, 0)? else {
        let n = p.number_or_latest(0)?;
        return Ok(json!({"Error": format!("can not get header by number {n}")}));
    };
    let spec = c.be.chain.spec();
    let (mut round, mut mn, mut pen, mut standby) = (0u64, vec![], vec![], vec![]);
    if is_v2(c, h.number) {
        round = c.be.consensus.round(hash)?;
        mn = c.be.consensus.masternodes(hash)?;
        pen = c.be.consensus.penalties(hash)?;
        standby = c.be.consensus.standbynodes(hash)?;
    }
    let v2 = spec.xdpos.v2.as_ref();
    let epoch = v2.map_or(0, |v| v.switch_epoch) + round / spec.xdpos.epoch.max(1);
    let mut m = Map::new();
    let mainnet = spec.chain_id == 50;
    if !mainnet {
        m.insert("Epoch".into(), json!(epoch));
    }
    m.insert("Number".into(), json!(h.number));
    m.insert("Round".into(), json!(round));
    m.insert("MasternodesLen".into(), json!(mn.len()));
    m.insert("Masternodes".into(), addrs(&mn));
    m.insert("PenaltyLen".into(), json!(pen.len()));
    m.insert("Penalty".into(), addrs(&pen));
    let (max_p, max_o) = v2
        .and_then(|v| v.config_at_round(round))
        .map_or((0, 0), |cfg| {
            (
                usize::try_from(cfg.max_protector_nodes).unwrap_or(0),
                usize::try_from(cfg.max_observer_nodes).unwrap_or(0),
            )
        });
    let tiered = matches!(
        xone_consensus::reward::rule(spec, h.number),
        xone_consensus::reward::Rule::Tiered { .. }
    );
    let (prot, obs, stand) = if tiered {
        let pe = max_p.min(standby.len());
        let oe = (pe + max_o).min(standby.len());
        (
            standby[..pe].to_vec(),
            standby[pe..oe].to_vec(),
            standby[oe..].to_vec(),
        )
    } else {
        (vec![], vec![], standby)
    };
    if !prot.is_empty() {
        m.insert("ProtectorLen".into(), json!(prot.len()));
        m.insert("Protectornodes".into(), addrs(&prot));
    }
    if !obs.is_empty() {
        m.insert("ObserverLen".into(), json!(obs.len()));
        m.insert("Observernodes".into(), addrs(&obs));
    }
    if !stand.is_empty() || mainnet {
        m.insert("StandbynodesLen".into(), json!(stand.len()));
        m.insert("Standbynodes".into(), addrs(&stand));
    }
    m.insert("Error".into(), Value::Null);
    Ok(Value::Object(m))
}

fn epoch_info(c: &Ctx, p: &Params) -> R {
    let epoch = p
        .opt(0)
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcError::invalid_params("invalid argument 0: expected uint64"))?;
    let spec = c.be.chain.spec();
    if spec
        .xdpos
        .v2
        .as_ref()
        .is_some_and(|v| epoch >= v.switch_epoch)
    {
        return crate::xdc_v3::v2_epoch_info(c, epoch);
    }
    // XDPoSChain `GetBlockInfoByEpochNum` (`consensus/XDPoS/api.go:830-835`): a V1 epoch is
    // `CalculateBlockInfoByV1EpochNum`, blocks `epoch * Epoch + 1 ..= epoch * Epoch + Epoch` with the
    // hash of the first one and no `round`. This is what the public Apothem RPC (XDPoSChain v3.0.0)
    // answers. The older conformance pin (`api_extended.go:273-280`, zero hash, `epoch * Epoch`) and
    // geth-XDC 1.17.10-xdc.27 (`(epoch - 1) * Epoch`) differ; the target is XDPoSChain.
    crate::xdc_v3::v1_epoch_info(c, epoch)
}

/// XDPoSChain `GetEpochNumbersBetween` (`consensus/XDPoS/api.go:743-790`): the ends must exist, be in
/// order and at most 50,000 blocks apart, and be V2. `begin == end` at a switch block
/// keeps that block (CertiK XDC-30), where XDPoSChain answers `[]`.
fn epochs_between(c: &Ctx, p: &Params) -> R {
    let Some((b, bh)) = header_at(c, p, 0)? else {
        let n = p.number_or_latest(0)?;
        return Err(RpcError::server(format!("illegal begin block number {n}")));
    };
    let Some((e, eh)) = header_at(c, p, 1)? else {
        let n = p.number_or_latest(1)?;
        return Err(RpcError::server(format!("illegal end block number {n}")));
    };
    if let Some(m) = epoch_range_error(b.number, e.number) {
        return Err(RpcError::server(m));
    }
    if is_v2(c, b.number) {
        let v = c.be.consensus.epoch_switches_between(bh, eh)?;
        return Ok(Value::Array(v.into_iter().map(Value::from).collect()));
    }
    Err(RpcError::server("not supported in the v1 consensus"))
}

fn epoch_range_error(begin: u64, end: u64) -> Option<&'static str> {
    match end.checked_sub(begin) {
        None => Some("illegal begin and end block number, begin > end"),
        Some(d) if d > 50_000 => Some("block range over limit of 50,000 blocks"),
        Some(_) => None,
    }
}

/// XinFin master `getHeaderFromApiBlockNum` (`consensus/XDPoS/api.go`): `pending` (-1) is refused
/// and a block that is not there is an error, not `null`.
fn missed_rounds(c: &Ctx, p: &Params) -> R {
    let tag = p.opt(0).and_then(Value::as_str);
    if tag == Some("pending") {
        return Err(RpcError::server("invalid block number -1"));
    }
    let Some((h, hash)) = header_at(c, p, 0)? else {
        let n = if matches!(tag, Some("finalized" | "committed")) {
            "-3".to_string()
        } else {
            p.number_or_latest(0)?.to_string()
        };
        return Err(RpcError::server(format!(
            "can not get header by number {n}"
        )));
    };
    if is_v2(c, h.number) {
        let m = c.be.consensus.missed_rounds(hash)?;
        let rows: Value = if m.missed.is_empty() {
            Value::Null
        } else {
            Value::Array(m.missed.iter().map(|r| json!({"Round": r.round, "Miner": addr(r.miner), "CurrentBlockHash": h256(r.current_hash), "CurrentBlockNum": r.current_number, "ParentBlockHash": h256(r.parent_hash), "ParentBlockNum": r.parent_number})).collect())
        };
        return Ok(
            json!({"EpochRound": m.epoch_round, "EpochBlockNumber": m.epoch_block_number, "MissedRounds": rows}),
        );
    }
    let e = c.be.chain.spec().xdpos.epoch.max(1);
    let start = h.number - h.number % e;
    Ok(json!({"EpochRound": start, "EpochBlockNumber": start, "MissedRounds": null}))
}

fn network_information(c: &Ctx, _: &Params) -> R {
    let spec = c.be.chain.spec();
    let v2 = spec.xdpos.v2.as_ref();
    let validators = v2
        .and_then(|v| v.configs.values().next_back())
        .map_or(18, |cfg| cfg.max_masternodes);
    let mut m =
        json!({"networkId": spec.chain_id, "xdcValidators": validators, "epoch": spec.xdpos.epoch});
    if let Some(v) = v2 {
        m["v2SwitchBlock"] = json!(v.switch_block);
    }
    Ok(m)
}

#[cfg(test)]
mod epoch_range_tests {
    use super::epoch_range_error;

    /// XDPoSChain refuses `begin > end` and a span above 50,000 blocks (the old limit was
    /// 1000 epochs, 900,000 blocks on mainnet).
    #[test]
    fn begin_above_end_and_a_span_above_50000_blocks_are_refused() {
        assert_eq!(epoch_range_error(5, 5), None);
        assert_eq!(epoch_range_error(100, 50_100), None);
        assert_eq!(
            epoch_range_error(100, 50_101),
            Some("block range over limit of 50,000 blocks")
        );
        assert_eq!(
            epoch_range_error(90_000_000, 90_800_000),
            Some("block range over limit of 50,000 blocks")
        );
        assert_eq!(
            epoch_range_error(100, 50),
            Some("illegal begin and end block number, begin > end")
        );
    }
}

#[cfg(test)]
mod eligibility_tests {
    use super::eligibility;

    use alloy_primitives::Address;

    #[test]
    fn every_reason_and_its_order_is_pinned() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let outsider = Address::repeat_byte(3);
        let list = [a, b];
        assert_eq!(
            eligibility(None, &list, &[], None),
            (false, vec!["notConfigured"])
        );
        assert_eq!(
            eligibility(Some(outsider), &list, &[], None),
            (false, vec!["notMasternode"])
        );
        assert_eq!(
            eligibility(Some(a), &list, &[], Some(b)),
            (true, vec!["eligibleToVote"])
        );
        assert_eq!(
            eligibility(Some(a), &list, &[], Some(a)),
            (true, vec!["eligibleToVote", "eligibleToPropose"])
        );
        assert_eq!(
            eligibility(Some(a), &list, &[a], None),
            (true, vec!["penalised", "eligibleToVote"])
        );
        assert_eq!(
            eligibility(Some(outsider), &list, &[outsider], None),
            (false, vec!["penalised", "notMasternode"])
        );
    }
}

#[cfg(test)]
mod base64_tests {
    use super::STANDARD;
    use base64::Engine;

    /// `encodedQC` uses the padded standard alphabet.
    #[test]
    fn std_base64_vector() {
        assert_eq!(STANDARD.encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(STANDARD.encode(b"fo"), "Zm8=");
    }
}
