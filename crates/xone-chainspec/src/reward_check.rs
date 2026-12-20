//! Gaps in an XDC reward schedule: fork rows and V2 configs ordered so that no reward,
//! or no penalty, applies for a stretch of the chain. QNet 5051 went to the tiered rule at block
//! 1,400 while its only tiered config before round 50,000 paid 0, so it paid nothing for about
//! 50,000 blocks. Apothem has the same code and no gap. A check only; it changes no rule.
//!
//! Rounds are not blocks. A fork row is a block; a V2 config starts at a round. Two estimates:
//! - the round of block `b` is taken as `b` (rounds count from 0 at the switch block, and a block
//!   spends at least one round; the round is higher only after more timeouts than the switch block);
//! - the block of round `r` is taken as `switch_block + r` (no timeouts; timeouts make it earlier).
//!
//! ponytail: estimates, not the live round; read the head round when a gap must be exact.

use crate::{ChainSpec, ForkBlock, V2Config};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapKind {
    /// `tipFixedRewardBlock` is set and the V2 config active there has `masternodeReward == 0`.
    FixedRewardPaysZero,
    /// The flat `reward` is never paid: the first flat-paying checkpoint is at or after the
    /// first tiered reward block.
    FlatNeverPaid,
    /// `tipUpgradePenaltyBlock` is set and the active V2 config has `limitPenaltyEpoch == 0` or
    /// `minimumMinerBlockPerEpoch == 0`.
    PenaltyUpgradeOff,
    /// `tipProportionalRewardBlock` is earlier than the first V2 config with a non-zero reward.
    ProportionalBeforePaying,
}

/// One gap. `until_round` is the switch round of the config that ends it (`None`: never ends);
/// `until_block` is the estimated block of that round, or the end block for [`GapKind::FlatNeverPaid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub kind: GapKind,
    pub from_block: u64,
    pub until_round: Option<u64>,
    pub until_block: Option<u64>,
    /// Estimated reward checkpoints in the gap (`None`: unbounded or not counted).
    pub unpaid_epochs: Option<u64>,
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self.kind {
            GapKind::FixedRewardPaysZero => "tipFixedRewardBlock: the active V2 config pays masternodeReward 0, no reward",
            GapKind::FlatNeverPaid => "the flat XDPoS.reward is never paid: the tiered rule starts before the first flat checkpoint",
            GapKind::PenaltyUpgradeOff => "tipUpgradePenaltyBlock: the active V2 config has limitPenaltyEpoch or minimumMinerBlockPerEpoch 0, no penalty",
            GapKind::ProportionalBeforePaying => "tipProportionalRewardBlock is before the first V2 config with a reward, no reward",
        };
        write!(
            f,
            "reward schedule gap: {what}; from block {}",
            self.from_block
        )?;
        match (self.kind, self.until_round, self.until_block) {
            (GapKind::FlatNeverPaid, _, Some(b)) => write!(f, " to block {b}")?,
            (_, Some(r), Some(b)) => write!(
                f,
                " to round {r} (about block {b}; timeouts make it earlier)"
            )?,
            _ => write!(f, " on (no later V2 config ends it)")?,
        }
        if let Some(n) = self.unpaid_epochs {
            write!(f, "; about {n} unpaid epochs")?;
        }
        Ok(())
    }
}

/// The reward and penalty gaps of `spec`; empty when the schedule is continuous or has no V2.
pub fn reward_schedule_gaps(spec: &ChainSpec) -> Vec<Gap> {
    let x = &spec.xdpos;
    let Some(v2) = &x.v2 else { return Vec::new() };
    let s = v2.switch_block;
    let rc = if x.reward_checkpoint == 0 {
        x.epoch
    } else {
        x.reward_checkpoint
    };
    let at = |f: ForkBlock| match f {
        ForkBlock::At(b) => Some(b),
        _ => None,
    };
    let pays = |c: &V2Config| c.masternode_reward > 0.0;
    let penalises = |c: &V2Config| c.limit_penalty_epoch > 0 && c.minimum_miner_block_per_epoch > 0;
    // the gap from block `b` until the first config after the one active at round `b` that `ok`s
    let gap = |kind, b: u64, ok: &dyn Fn(&V2Config) -> bool| {
        if v2.config_at_round(b).is_none_or(ok) {
            return None;
        }
        let end = v2
            .configs
            .range(b.saturating_add(1)..)
            .find(|(_, c)| ok(c))
            .map(|(r, _)| *r);
        let until_block = end.map(|r| s.saturating_add(r));
        let unpaid_epochs = match (until_block, rc) {
            (Some(u), 1..) if u > b => Some((u - 1) / rc - b.saturating_sub(1) / rc),
            _ => None,
        };
        Some(Gap {
            kind,
            from_block: b,
            until_round: end,
            until_block,
            unpaid_epochs,
        })
    };

    let mut out = Vec::new();
    if let Some(g) =
        at(spec.tip_fixed_reward).and_then(|b| gap(GapKind::FixedRewardPaysZero, b, &pays))
    {
        out.push(g);
    }
    let tiered = [at(spec.tip_fixed_reward), at(spec.tip_proportional_reward)]
        .into_iter()
        .flatten()
        .min();
    if let (Some(t), 1..) = (tiered, rc) {
        // V1 pays from its second checkpoint; V2 skips its first epoch switch (block s + 1)
        let first_flat = if 2 * rc <= s { 2 * rc } else { s + 1 + x.epoch };
        if first_flat >= t {
            out.push(Gap {
                kind: GapKind::FlatNeverPaid,
                from_block: 0,
                until_round: None,
                until_block: Some(t),
                unpaid_epochs: None,
            });
        }
    }
    if let Some(g) =
        at(spec.tip_upgrade_penalty).and_then(|b| gap(GapKind::PenaltyUpgradeOff, b, &penalises))
    {
        out.push(g);
    }
    // the same gap as the fixed-reward one when that is reported
    if !out.iter().any(|g| g.kind == GapKind::FixedRewardPaysZero) {
        if let Some(p) = at(spec.tip_proportional_reward) {
            let first = v2.configs.iter().find(|(_, c)| pays(c)).map(|(r, _)| *r);
            if first.is_none_or(|r| r > p) {
                let g = gap(GapKind::ProportionalBeforePaying, p, &pays).unwrap_or(Gap {
                    kind: GapKind::ProportionalBeforePaying,
                    from_block: p,
                    until_round: first,
                    until_block: first.map(|r| s.saturating_add(r)),
                    unpaid_epochs: None,
                });
                out.push(g);
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use crate::Network;

    #[test]
    fn qnet_canonical_reward_schedule_has_no_gap() {
        // The canonical QNet reset config: tipFixedReward and tipUpgradePenalty at 2700, where the
        // Apothem tiered config (round 1800) is active, so there is no gap.
        assert_eq!(reward_schedule_gaps(&Network::Qnet.spec()), vec![]);
    }

    #[test]
    fn mainnet_and_apothem_have_no_gap() {
        for n in [Network::Mainnet, Network::Apothem] {
            assert_eq!(reward_schedule_gaps(&n.spec()), vec![], "{}", n.name());
        }
    }

    /// The built-in chain 5051 spec with the previous QNet V2 schedule (switch at block 900, a
    /// paying and penalising config from round 50,000), the fixture of the gap-end checks below.
    fn qnet_with_round_50000_config() -> ChainSpec {
        let mut spec = Network::Qnet.spec();
        let v2 = spec.xdpos.v2.as_mut().expect("v2");
        v2.switch_block = 900;
        // the fixture is the previous schedule: no tiered config at round 1800
        v2.configs.remove(&1800);
        let base = v2.configs[&0].clone();
        v2.configs.insert(
            50_000,
            V2Config {
                max_protector_nodes: 324,
                max_observer_nodes: 2000,
                masternode_reward: 63.42,
                protector_reward: 50.27,
                observer_reward: 25.13,
                minimum_miner_block_per_epoch: 5,
                limit_penalty_epoch: 5,
                minimum_signing_tx: 30,
                ..base
            },
        );
        spec
    }

    #[test]
    fn a_tiered_fork_after_a_paying_config_has_no_gap() {
        let mut spec = qnet_with_round_50000_config();
        spec.tip_fixed_reward = ForkBlock::At(60_000);
        spec.tip_proportional_reward = ForkBlock::At(60_000);
        spec.tip_upgrade_penalty = ForkBlock::At(60_000);
        assert_eq!(reward_schedule_gaps(&spec), vec![]);
    }

    #[test]
    fn a_proportional_fork_before_any_paying_config_is_a_gap() {
        let mut spec = qnet_with_round_50000_config();
        spec.tip_fixed_reward = ForkBlock::Never;
        spec.tip_upgrade_penalty = ForkBlock::Never;
        spec.tip_proportional_reward = ForkBlock::At(40_000);
        let g = reward_schedule_gaps(&spec);
        assert_eq!(g.len(), 1, "{g:?}");
        assert_eq!(
            (g[0].kind, g[0].from_block, g[0].until_round),
            (GapKind::ProportionalBeforePaying, 40_000, Some(50_000))
        );
    }
}
