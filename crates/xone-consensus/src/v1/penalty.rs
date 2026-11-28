//! The V1 penalty list of a checkpoint: masternodes of the previous epoch that did not sign
//! enough. geth picks the rule by block number (`v1CheckpointPenalties`, `xdpos.go:1215-1231`).
//!
//! * before `TIPSigning`: `HookPenalty` (`eth/hooks/hooks.go:124-176`): the previous epoch's
//!   masternodes that signed none of the blocks `i` in `[number - epoch, number)` with
//!   `i % MergeSignRange == 0` or not yet `TIP2019`, counted in the 0x89 state;
//! * from `TIPSigning`: `HookPenaltyTIPSigning` (`hooks.go:182-302`): the previous epoch's
//!   masternodes that created none of the blocks `number - 1 ..= number - (epoch - 1)`
//!   (`hooks.go:205-240`). The comeback part (`hooks.go:242-297`: masternodes penalised
//!   `LimitPenaltyEpoch + 1` epochs ago, back among the candidates, that signed none of the last
//!   `RangeReturnSigner` blocks) is appended to this list, and below `TIPRandomize` it is the
//!   whole answer (`hooks.go:297-301`). That part needs block bodies (sign transactions) and is
//!   XB-10; [`PenaltyEra::ComebackOnly`] returns nothing here.

use std::collections::BTreeMap;

use alloy_primitives::Address;

use crate::verify::HeaderError;

/// geth `MinimunMinerBlockPerEpoch` (`consensus/XDPoS/constants.go:60`).
pub const MINIMUM_MINER_BLOCK_PER_EPOCH: u64 = 1;
/// geth `MergeSignRange` (`consensus/XDPoS/constants.go:56`).
pub const MERGE_SIGN_RANGE: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenaltyEra {
    /// Before `TIPSigning`: sign counts come from the 0x89 contract.
    BlockSigners,
    /// From `TIPSigning` and `TIPRandomize`: sign counts are block creators.
    Creators,
    /// From `TIPSigning`, below `TIPRandomize`: only comebacks (XB-10) are penalised.
    ComebackOnly,
}

pub fn penalty_era(tip_signing: bool, tip_randomize: bool) -> PenaltyEra {
    match (tip_signing, tip_randomize) {
        (false, _) => PenaltyEra::BlockSigners,
        (true, false) => PenaltyEra::ComebackOnly,
        (true, true) => PenaltyEra::Creators,
    }
}

/// The blocks whose signers are counted for the checkpoint `number`, ascending. `tip2019` is the
/// `TIP2019` activation block.
pub fn scan_blocks(era: PenaltyEra, number: u64, epoch: u64, tip2019: u64) -> Vec<u64> {
    match era {
        PenaltyEra::BlockSigners => (number.saturating_sub(epoch)..number)
            .filter(|i| i % MERGE_SIGN_RANGE == 0 || *i < tip2019)
            .collect(),
        PenaltyEra::Creators => (number.saturating_sub(epoch.saturating_sub(1))..number).collect(),
        PenaltyEra::ComebackOnly => vec![],
    }
}

/// The creator part of the penalty list of checkpoint `number` (`hooks.go:205-240`), computed from the
/// creators of the epoch's blocks. `None` when it cannot be computed here, which is geth's
/// `ErrPenaltyDataUnavailable` case: before `TIPRandomize` (0x89 state, or comebacks only), a block of the
/// window with no known creator, or no previous list. `creator_of` gives the creator of a block number.
pub fn creator_penalties(
    era: PenaltyEra,
    number: u64,
    epoch: u64,
    tip2019: u64,
    prev_masternodes: &[Address],
    creator_of: impl Fn(u64) -> Option<Address>,
) -> Option<Vec<Address>> {
    if era != PenaltyEra::Creators {
        return None;
    }
    let mut counts: BTreeMap<Address, u64> = BTreeMap::new();
    for i in scan_blocks(era, number, epoch, tip2019) {
        *counts.entry(creator_of(i)?).or_default() += 1;
    }
    penalties_v1(era, prev_masternodes, &counts).ok()
}

/// The penalty list of a checkpoint without comebacks, in the order of `prev_masternodes` (the
/// list of the previous checkpoint): every one with fewer than
/// [`MINIMUM_MINER_BLOCK_PER_EPOCH`] counted blocks. `sign_counts` counts, per address, the
/// blocks of [`scan_blocks`] it signed (0x89) or created. geth also lists a non-masternode miner
/// below the minimum (`hooks.go:231-235`); with a minimum of 1 no counted miner is below it.
///
/// No masternode list, or no counted block at all, is a typed error: scanning nothing would
/// penalise everyone.
pub fn penalties_v1(
    era: PenaltyEra,
    prev_masternodes: &[Address],
    sign_counts: &BTreeMap<Address, u64>,
) -> Result<Vec<Address>, HeaderError> {
    if era == PenaltyEra::ComebackOnly {
        return Ok(vec![]);
    }
    if prev_masternodes.is_empty() {
        return Err(HeaderError::MissingMasternodes);
    }
    if sign_counts.is_empty() {
        return Err(HeaderError::MissingSignData);
    }
    Ok(prev_masternodes
        .iter()
        .copied()
        .filter(|m| sign_counts.get(m).copied().unwrap_or(0) < MINIMUM_MINER_BLOCK_PER_EPOCH)
        .collect())
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::v1::checkpoint::verify_penalties_cover;

    /// Hacken F-2026-19621: geth refuses a checkpoint whose `Penalties` differ from the computed list
    /// (`errInvalidCheckpointPenalties`, `xdpos.go:1069-1079`). The creator part is computed, a header
    /// that drops it is refused, one that adds the comebacks is not.
    #[test]
    fn audit_f19621_a_checkpoint_that_drops_a_penalised_creator_is_refused() {
        let (a, b, c) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
        );
        let (epoch, number) = (900, 9_000_000);
        // b creates nothing: a and c share the window
        let creator = |i: u64| Some(if i.is_multiple_of(2) { a } else { c });
        let want = creator_penalties(PenaltyEra::Creators, number, epoch, 0, &[a, b, c], creator)
            .expect("computable");
        assert_eq!(want, vec![b]);
        let bytes = |l: &[Address]| l.iter().flat_map(|x| x.0).collect::<Vec<u8>>();
        assert!(verify_penalties_cover(&bytes(&[b]), &want).is_ok());
        assert!(
            verify_penalties_cover(&bytes(&[b, a]), &want).is_ok(),
            "comebacks are extra"
        );
        assert!(verify_penalties_cover(&[], &want).is_err(), "no penalties");
        assert!(
            verify_penalties_cover(&bytes(&[c]), &want).is_err(),
            "another address"
        );
        // a window with an unknown creator, and the eras that need other data, are not computed
        assert!(
            creator_penalties(PenaltyEra::Creators, number, epoch, 0, &[a, b], |i| {
                (i != number - 5).then_some(a)
            })
            .is_none()
        );
        for era in [PenaltyEra::BlockSigners, PenaltyEra::ComebackOnly] {
            assert!(creator_penalties(era, number, epoch, 0, &[a, b], creator).is_none());
        }
    }
}
