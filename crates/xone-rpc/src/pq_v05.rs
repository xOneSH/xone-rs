//! Read-only JSON-RPC views of the v0.5 standalone `PQRegistry` at `0x…009b`, its per-epoch
//! `PQKeysRoot` commitments and the v0.5 migration stage, in a `pq-devnet` build:
//! `eth_getPqV05Registry`, `eth_getPqV05Account`, `eth_getPqKeysRoot` and
//! `eth_getPqMigrationStage`. Every storage read uses the consensus reader of
//! `xone_consensus::v2::pq_registry_a1`, so the answers follow the slot map of
//! `spec/consensus/pq-registry-a1.md`. The legacy role-key registry `0x…5051`
//! (`eth_getPqRoleKey`) is not read here.

use crate::json::q;
#[cfg(feature = "pq-devnet")]
use crate::{
    json::{addr, h256, hex},
    server::Cost,
    types::{Params, RpcError, R},
};
#[cfg(feature = "pq-devnet")]
use alloy_primitives::{B256, U256};
use serde_json::{json, Value};
use xone_chainspec::{ChainSpec, ForkBlock, PqMigrationStage};
#[cfg(feature = "pq-devnet")]
use xone_consensus::v2::pq_registry_a1 as a1;
#[cfg(feature = "pq-devnet")]
use xone_state::StateRead;

/// The v0.5 registry methods, in the `eth` namespace of a `pq-devnet` build.
#[cfg(feature = "pq-devnet")]
pub fn register(r: &mut crate::server::Registry) {
    r.add("eth_getPqV05Registry", Cost::C1, registry);
    r.add("eth_getPqV05Account", Cost::C1, account);
    r.add("eth_getPqKeysRoot", Cost::C1, keys_root);
    r.add("eth_getPqMigrationStage", Cost::C0, migration_stage);
    r.add("eth_getPqEpochProof", Cost::C0, epoch_proof);
}

fn row(f: ForkBlock) -> Value {
    match f {
        ForkBlock::At(n) => q(n),
        ForkBlock::Unscheduled | ForkBlock::Never => Value::Null,
    }
}

#[cfg(feature = "pq-devnet")]
fn opt_h256(h: Option<B256>) -> Value {
    h.map_or(Value::Null, h256)
}

/// An optional epoch argument at `i`: a JSON integer or a hex quantity. `None` when absent or null.
#[cfg(feature = "pq-devnet")]
fn epoch_arg(p: &Params, i: usize) -> Result<Option<u64>, RpcError> {
    match p.opt(i) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| bad_epoch(i)),
        Some(Value::String(s)) if s.starts_with("0x") => s
            .get(2..)
            .and_then(crate::types::hex_u64)
            .map(Some)
            .ok_or_else(|| bad_epoch(i)),
        Some(_) => Err(bad_epoch(i)),
    }
}

#[cfg(feature = "pq-devnet")]
fn bad_epoch(i: usize) -> RpcError {
    RpcError::invalid_params(format!(
        "invalid argument {i}: epoch is a JSON integer or a hex quantity"
    ))
}

/// Whether argument `i` is a block selector rather than an epoch or nothing.
#[cfg(feature = "pq-devnet")]
fn is_block_ref(p: &Params, i: usize) -> bool {
    matches!(p.opt(i), Some(Value::String(s)) if !s.starts_with("0x"))
        || matches!(p.opt(i), Some(Value::Object(_)))
}

/// A state read at the block selector in argument `i` (default `latest`), with its block number.
/// `pending` reads the pending state and reports the head number plus one.
#[cfg(feature = "pq-devnet")]
fn at<T>(
    c: &crate::server::Ctx,
    p: &Params,
    i: usize,
    f: impl FnOnce(&dyn StateRead) -> T,
) -> Result<(u64, T), RpcError> {
    let n = match crate::eth::state_at(c, p, i)? {
        crate::eth::StateAt::Block(n, _) => n,
        crate::eth::StateAt::Pending => c.be.chain.head().0.saturating_add(1),
    };
    Ok((n, crate::eth::query_at(c, p, i, f)?))
}

#[cfg(feature = "pq-devnet")]
fn sload(s: &dyn StateRead, slot: B256) -> U256 {
    s.storage(a1::PQ_REGISTRY_A1_ADDRESS, slot)
}

#[cfg(feature = "pq-devnet")]
fn deployed(s: &dyn StateRead) -> bool {
    s.account(a1::PQ_REGISTRY_A1_ADDRESS)
        .is_some_and(|a| a.code_hash != alloy_primitives::KECCAK256_EMPTY)
}

#[cfg(feature = "pq-devnet")]
fn key_json(k: &a1::CandidateKey) -> Value {
    json!({
        "schemeId": q(u64::from(k.scheme_id)),
        "activationEpoch": q(k.activation_epoch),
        "keyHash": h256(k.key_hash),
        "publicKey": hex(&k.public_key),
    })
}

/// `eth_getPqV05Registry(block?)`: the `PQRegistry` `0x…009b` at `block`: whether it is deployed,
/// its slot-0 configuration and slot-8 `latestCommittedEpoch`.
#[cfg(feature = "pq-devnet")]
fn registry(c: &crate::server::Ctx, p: &Params) -> R {
    let (n, (dep, cfg, latest)) = at(c, p, 0, |s| {
        (
            deployed(s),
            a1::read_config(|k| sload(s, k)),
            a1::read_latest_committed_epoch(|k| sload(s, k)),
        )
    })?;
    Ok(json!({
        "address": addr(a1::PQ_REGISTRY_A1_ADDRESS),
        "block": q(n),
        "deployed": dep,
        "epochLen": q(cfg.epoch_len),
        "gapLen": q(cfg.gap_len),
        "freezeBlock": q(cfg.freeze_block),
        "deadline1Block": q(cfg.deadline1_block),
        "latestCommittedEpoch": q(latest),
    }))
}

/// `eth_getPqV05Account(address, epoch?, block?)`: everything `PQRegistry` `0x…009b` holds for
/// `address` at `block`: slot-1 `ownerPqHash`, slot-2 `voterPqHash`, the slot-3 candidate record
/// (active and pending keys, retired flag, and the effective key for `epoch`, default
/// `latestCommittedEpoch`), slot-4 nonce, slot-5 vault and slot-9 Exit Path 2 nonce. A hash the
/// registry does not hold is null.
#[cfg(feature = "pq-devnet")]
fn account(c: &crate::server::Ctx, p: &Params) -> R {
    let who = p.address(0)?;
    let block_i = if is_block_ref(p, 1) { 1 } else { 2 };
    let epoch = if block_i == 1 { None } else { epoch_arg(p, 1)? };
    let (n, mut v) = at(c, p, block_i, |s| {
        let get = |k: B256| sload(s, k);
        let latest = a1::read_latest_committed_epoch(get);
        let epoch = epoch.unwrap_or(latest);
        let rec = a1::read_candidate_record(who, get);
        let effective = rec.effective_at(epoch).map(key_json);
        json!({
            "address": addr(who),
            "epoch": q(epoch),
            "ownerPqHash": opt_h256(a1::read_owner_pq_hash(who, get)),
            "voterPqHash": opt_h256(a1::read_voter_pq_hash(who, get)),
            "candidate": {
                "active": rec.active.as_ref().map(key_json),
                "pending": rec.pending.as_ref().map(key_json),
                "retired": rec.retired,
                "effective": effective,
            },
            "nonce": q(a1::read_nonce(who, get)),
            "vault": a1::read_vault(who, get).map_or(Value::Null, addr),
            "exitBridgeNonce": q(a1::read_exit_bridge_nonce(who, get)),
        })
    })?;
    v["block"] = q(n);
    Ok(v)
}

/// `eth_getPqKeysRoot(epoch?, block?)`: the slot-7 `pqKeysRoot[epoch]` committed on `0x…009b`
/// at `block` (null when that epoch has no root), with slot-8 `latestCommittedEpoch`. Without
/// `epoch`, the latest committed epoch. An `epoch` given as a block tag is refused.
#[cfg(feature = "pq-devnet")]
fn keys_root(c: &crate::server::Ctx, p: &Params) -> R {
    let (epoch, block_i) = if is_block_ref(p, 0) {
        (None, 0)
    } else {
        (epoch_arg(p, 0)?, 1)
    };
    let (n, (latest, epoch, root)) = at(c, p, block_i, |s| {
        let get = |k: B256| sload(s, k);
        let latest = a1::read_latest_committed_epoch(get);
        let epoch = epoch.unwrap_or(latest);
        (latest, epoch, a1::read_pq_keys_root(epoch, get))
    })?;
    Ok(json!({
        "block": q(n),
        "epoch": q(epoch),
        "pqKeysRoot": opt_h256(root),
        "latestCommittedEpoch": q(latest),
    }))
}

/// `eth_getPqEpochProof(epoch?)`: return a verified Option B PQ epoch proof produced locally or
/// relayed over `0xe6..=0xe8` (latest proved epoch when `epoch` is omitted, or `null` if none).
#[cfg(feature = "pq-devnet")]
fn epoch_proof(c: &crate::server::Ctx, p: &Params) -> R {
    let epoch = epoch_arg(p, 0)?;
    let Some(v) = c.be.consensus.pq_epoch_proof(epoch) else {
        return Ok(Value::Null);
    };
    Ok(json!({
        "epoch": q(v.epoch),
        "circuitVersion": q(u64::from(v.circuit_version)),
        "lastBlockHash": h256(v.last_block_hash),
        "headersRoot": h256(v.headers_root),
        "pqKeysRoot": h256(v.pq_keys_root),
        "proofBytes": q(u64::try_from(v.proof.len()).unwrap_or(u64::MAX)),
        "proof": hex(v.proof.as_ref()),
    }))
}

/// The stage name used in JSON.
pub fn stage_name(s: PqMigrationStage) -> &'static str {
    match s {
        PqMigrationStage::Inactive => "inactive",
        PqMigrationStage::Stage1Registration => "stage1Registration",
        PqMigrationStage::Stage2Hybrid => "stage2Hybrid",
        PqMigrationStage::Stage3EcdsaFreeze => "stage3EcdsaFreeze",
        PqMigrationStage::Stage4PurePq => "stage4PurePq",
    }
}

fn stage_index(s: PqMigrationStage) -> u64 {
    match s {
        PqMigrationStage::Inactive => 0,
        PqMigrationStage::Stage1Registration => 1,
        PqMigrationStage::Stage2Hybrid => 2,
        PqMigrationStage::Stage3EcdsaFreeze => 3,
        PqMigrationStage::Stage4PurePq => 4,
    }
}

/// `PqMigrationStage` of `spec` at block `n`, as JSON.
pub fn stage_json(spec: &ChainSpec, n: u64) -> Value {
    let s = spec.pq_migration_stage(n);
    json!({
        "chainId": q(spec.chain_id),
        "block": q(n),
        "stage": stage_name(s),
        "stageIndex": q(stage_index(s)),
        "stage1Block": row(spec.pq_v05_stage1_block),
        "stage2Block": row(spec.pq_v05_stage2_block),
        "stage3Block": row(spec.pq_v05_stage3_block),
        "stage4Block": row(spec.pq_v05_stage4_block),
    })
}

/// `eth_getPqMigrationStage(block?)`: the v0.5 migration stage of the chain at `block` (default
/// `latest`; `pending` is the next block), from the chain's `pqV05Stage1Block`,
/// `pqV05Stage2Block`, `pqV05Stage3Block` and `pqV05Stage4Block` rows. Always `inactive` outside
/// a `pq-devnet` build.
#[cfg(feature = "pq-devnet")]
fn migration_stage(c: &crate::server::Ctx, p: &Params) -> R {
    let n = match p.block_ref_or_latest(0)? {
        crate::types::BlockRef::Pending => c.be.chain.head().0.saturating_add(1),
        _ => crate::eth::state_block(c, p, 0)?.0,
    };
    Ok(stage_json(c.be.chain.spec(), n))
}
