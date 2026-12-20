//! Reward 2.0 (`TIPFixedReward`, Apothem 83,600,000): masternodes, protectors and observers are
//! paid separately, each tier with the reward of the V2 config of the checkpoint's round
//! (`masternodeReward`, `protectorReward`, `observerReward`). Until `TIPProportionalReward` every
//! signer of a tier gets the whole tier reward; from it the proportional rule applies (geth
//! `HookReward`, `eth/hooks/engine_v2_hooks.go:93-212`, `CalculateRewardForSignerFixed`,
//! `consensus/XDPoS/reward.go:260`).
//!
//! The protector and observer sets are an input: the first `MaxProtectorNodes` of the standby pool
//! of the window's opening epoch, then the next `MaxObserverNodes` (`engine_v2_hooks.go:984-990`,
//! [`tiers`]). The MintedRecord bookkeeping (`:173-212`) and the burned-fee sum are not part of the
//! reward map and are not computed here.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use xone_chainspec::{ChainSpec, V2Config};

use super::{
    fold, inflation, pay, proportional, put_tier, tier_reward, Holders, Record, RewardMap,
    RewardWindow, Split,
};
use crate::chain::Error;

/// The V2 config of the checkpoint's round.
pub fn config(spec: &ChainSpec, round: u64) -> Result<&V2Config, Error> {
    spec.xdpos
        .v2
        .as_ref()
        .ok_or(Error::NoV2)?
        .config_at_round(round)
        .ok_or(Error::NoV2Config(round))
}

/// Splits the standby pool (stake order, penalised nodes and masternodes already removed) into
/// the protector and observer sets of the config.
pub fn tiers(cfg: &V2Config, pool: &[Address]) -> (Vec<Address>, Vec<Address>) {
    let cap = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    let p = cap(cfg.max_protector_nodes).min(pool.len());
    let o = p
        .saturating_add(cap(cfg.max_observer_nodes))
        .min(pool.len());
    (pool[..p].to_vec(), pool[p..o].to_vec())
}

/// `CalculateRewardForSignerFixed`: every signer gets the whole reward.
pub fn fixed(chain_reward: U256, signers: &BTreeMap<Address, u64>) -> BTreeMap<Address, U256> {
    signers.keys().map(|&a| (a, chain_reward)).collect()
}

/// The reward map of tiered checkpoint `number`; `cfg` is [`config`] at its round.
pub fn rewards(
    spec: &ChainSpec,
    number: u64,
    cfg: &V2Config,
    window: &RewardWindow,
    holders: &Holders,
    parent_root: B256,
) -> Result<RewardMap, Error> {
    rewards_record(spec, number, cfg, window, holders, parent_root).map(|r| r.0)
}

/// [`rewards`] and the `--store-reward` record of the payout.
pub fn rewards_record(
    spec: &ChainSpec,
    number: u64,
    cfg: &V2Config,
    window: &RewardWindow,
    holders: &Holders,
    parent_root: B256,
) -> Result<(RewardMap, Record), Error> {
    let v2 = spec.xdpos.v2.as_ref().ok_or(Error::NoV2)?;
    let foundation = spec.xdpos.foundation_wallet;
    if foundation.is_zero() {
        return Err(Error::NoFoundation);
    }
    if number == v2.switch_block.saturating_add(1) {
        return Ok((RewardMap::new(), Record::new()));
    }
    let proportional = spec.tip_proportional_reward.is_active(number);
    let t = window.tier_counts();
    let mut out = RewardMap::new();
    let mut rec = Record::new();
    for (reward, signers, keys) in [
        (cfg.masternode_reward, &t.masternode, ("signers", "rewards")),
        (
            cfg.protector_reward,
            &t.protector,
            ("signersProtector", "rewardsProtector"),
        ),
        (
            cfg.observer_reward,
            &t.observer,
            ("signersObserver", "rewardsObserver"),
        ),
    ] {
        let chain_reward = inflation(spec, number, tier_reward(reward)?);
        let paid = if proportional {
            proportional::payout(chain_reward, signers, t.slots)
        } else {
            fixed(chain_reward, signers)
        };
        let mut by_signer = BTreeMap::new();
        pay(
            holders,
            number,
            parent_root,
            foundation,
            &paid,
            Split::Upgrade,
            &mut by_signer,
        )?;
        fold(&by_signer, &mut out);
        put_tier(&mut rec, keys, signers, &paid, &by_signer);
    }
    // geth `engine_v2_hooks.go:345-347`: recorded from `TIPProportionalReward` on; only the RPC
    // (`GetRewardByHash`) drops it
    if proportional {
        rec.insert("signSlots".into(), t.slots.into());
    }
    Ok((out, rec))
}

/// Bounded proofs (`ci/kani.sh xone-consensus`), row 52 of `docs/assurance/invariants.tsv`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Row 52. The protector and observer sets are the first `MaxProtectorNodes` of the pool and the
    /// next `MaxObserverNodes`, disjoint, never past the pool, for every u64 cap. Pools of 0..=3.
    #[kani::proof]
    #[kani::unwind(5)]
    fn tiers_partition_a_prefix_of_the_pool() {
        let n: usize = kani::any_where(|n: &usize| *n <= 3);
        let pool: Vec<Address> = (0..n)
            .map(|i| Address::with_last_byte(u8::try_from(i).unwrap_or(0)))
            .collect();
        let mut cfg = V2Config::default();
        cfg.max_protector_nodes = kani::any();
        cfg.max_observer_nodes = kani::any();
        let (p, o) = tiers(&cfg, &pool);
        let cap = |x: u64| usize::try_from(x).unwrap_or(usize::MAX);
        assert!(p.len() == cap(cfg.max_protector_nodes).min(n));
        assert!(p.len() + o.len() <= n);
        assert!(o.len() <= cap(cfg.max_observer_nodes));
        // pool[i] is the address whose last byte is i: the sets start at 0 and at p.len()
        if let Some(a) = p.first() {
            assert!(a.0[19] == 0);
        }
        if let Some(a) = o.first() {
            assert!(usize::from(a.0[19]) == p.len());
        }
        if let Some(a) = o.last() {
            assert!(usize::from(a.0[19]) == p.len() + o.len() - 1);
        }
    }
}
