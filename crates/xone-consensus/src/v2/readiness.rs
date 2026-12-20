//! The PQ readiness gate of an epoch switch (`docs/pq/apothem-activation.md` section 3).
//!
//! From the switch whose gap block [`ChainSpec::pq_readiness_at_gap`] marks, a pool member without an
//! active ML-DSA-65 vote key in the registry state of the gap block is left out of the next set,
//! before `calc`. It is not added to the penalties. A revoked key counts as no key. When fewer pool
//! members are registered than [`PqReadiness::required`], or the filtered set would be empty, the
//! gate defers: the switch keeps today's set, and the check repeats at the next switch.
//!
//! Registered members are counted in the pool, before penalties and before the max cut, as in the
//! lab model (`labs/pq/src/readiness_gate.rs`). Each switch decides alone from the gap snapshot, the
//! penalties and the registry state of its gap block, so every node computes the same set. While
//! the gate defers, an unregistered masternode stays in the set and its classical vote counts under
//! the hybrid rule ([`super::hybrid`]); once the gate is active every masternode holds a vote key, so
//! no classical-only vote has a signer in the set.

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes};
use xone_chainspec::{ChainSpec, PqReadiness};

use super::{gap_snapshot::gap_number, masternodes::calc, Error};

/// ML-DSA-65, the PQ id of a vote key (`super::hybrid::ML_DSA_65`) unless the chain PQ policy
/// names `ecdsa+mldsa87` ([`ChainSpec::pq_consensus_id`]): then only an ML-DSA-87 key counts.
const VOTE_ALG: u16 = 0x0002;
#[cfg(feature = "pq-devnet")]
const _: () = assert!(VOTE_ALG == super::hybrid::ML_DSA_65);

/// The gate's result at one switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Too few registered, or nothing left after the penalties: today's `calc(pool, penalties, max)`.
    Deferred {
        registered: usize,
        required: usize,
        validators: Vec<Address>,
    },
    /// The next set, and the pool members left out for having no vote key (not penalised).
    Active {
        validators: Vec<Address>,
        dropped: Vec<Address>,
    },
}

impl Outcome {
    pub fn validators(&self) -> &[Address] {
        match self {
            Self::Deferred { validators, .. } | Self::Active { validators, .. } => validators,
        }
    }
}

/// Whether `a` holds an active ML-DSA-65 vote key in `keys` (the map of
/// [`super::hybrid::registry_keys`], where a revoked role maps to an empty key).
pub fn registered(keys: &BTreeMap<Address, Bytes>, a: &Address) -> bool {
    registered_for(VOTE_ALG, keys, a)
}

/// [`registered`] for vote keys of PQ id `id` (a key of another size counts as no key).
pub fn registered_for(id: u16, keys: &BTreeMap<Address, Bytes>, a: &Address) -> bool {
    let len = xone_primitives::pq_sizes(id).map(|s| s.public_key);
    keys.get(a).is_some_and(|k| Some(k.len()) == len)
}

/// The gate at the epoch switch `switch` (the block `gap + XDPoS gap`), with the masternode count
/// of the previous epoch `prev_count`.
pub fn evaluate(
    rule: &PqReadiness,
    switch: u64,
    pool: &[Address],
    keys: &BTreeMap<Address, Bytes>,
    prev_count: usize,
    penalties: &[Address],
    max: usize,
) -> Outcome {
    evaluate_for(
        VOTE_ALG, rule, switch, pool, keys, prev_count, penalties, max,
    )
}

/// [`evaluate`] with vote keys of PQ id `id`.
#[allow(clippy::too_many_arguments)]
fn evaluate_for(
    id: u16,
    rule: &PqReadiness,
    switch: u64,
    pool: &[Address],
    keys: &BTreeMap<Address, Bytes>,
    prev_count: usize,
    penalties: &[Address],
    max: usize,
) -> Outcome {
    let (kept, dropped): (Vec<Address>, Vec<Address>) =
        pool.iter().partition(|a| registered_for(id, keys, a));
    let required = rule.required(prev_count, switch);
    let validators = calc(&kept, penalties, max);
    if kept.len() < required || validators.is_empty() {
        return Outcome::Deferred {
            registered: kept.len(),
            required,
            validators: calc(pool, penalties, max),
        };
    }
    Outcome::Active {
        validators,
        dropped,
    }
}

/// The next masternodes of the switch block `number`: [`evaluate`] when the gate covers its gap
/// block, otherwise today's `calc`. `vote_keys` are the vote keys of the gap block's pool; a node
/// without them cannot derive the set, so the switch is an error rather than a guess.
pub fn masternodes(
    spec: &ChainSpec,
    number: u64,
    pool: &[Address],
    vote_keys: Option<&BTreeMap<Address, Bytes>>,
    prev_count: usize,
    penalties: &[Address],
    max: usize,
) -> Result<Vec<Address>, Error> {
    if spec.pq_readiness.is_none() {
        return Ok(calc(pool, penalties, max));
    }
    let gap = gap_number(number, spec.xdpos.epoch, spec.xdpos.gap)?;
    let Some(rule) = spec.pq_readiness_at_gap(gap) else {
        return Ok(calc(pool, penalties, max));
    };
    let keys = vote_keys.ok_or(Error::Missing {
        what: "PQ vote keys of the gap block",
        number: gap,
    })?;
    let switch = gap.saturating_add(spec.xdpos.gap);
    // a pair with no hybrid id counts no vote key, so the gate defers and keeps today's set
    let id = xone_evm::fees::hybrid_pq_id(spec).unwrap_or(xone_evm::fees::NO_PQ_ID);
    let out = evaluate_for(id, rule, switch, pool, keys, prev_count, penalties, max);
    match &out {
        Outcome::Deferred {
            registered,
            required,
            ..
        } => tracing::warn!(
            target: "xone::pq_readiness",
            number,
            gap,
            registered,
            required,
            "PQ readiness gate deferred: today's masternode set is kept, the check repeats at the next epoch switch"
        ),
        Outcome::Active { dropped, .. } => tracing::info!(
            target: "xone::pq_readiness",
            number,
            gap,
            dropped = dropped.len(),
            "PQ readiness gate active: candidates without a vote key are left out of the next set"
        ),
    }
    Ok(out.validators().to_vec())
}
