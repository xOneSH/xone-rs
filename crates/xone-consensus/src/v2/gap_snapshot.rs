//! `SnapshotV2`: the candidate pool of an epoch, fixed at its gap block.
//!
//! A node that executes the gap block reads the candidates of the 0x88 contract from the state of
//! that block, with their caps, drops the zero address and sorts by cap, largest first, with the
//! frozen quicksort, equal caps in the order that sort leaves them (geth `UpdateMasternodesFromHeader`
//! and `sortCandidatesByStake`, `engine_v2/engine.go:2277`, `:2169`). The pool is stored whole: the
//! cap on the masternode count and the penalties are applied later, at the switch
//! ([`super::masternodes`]). The first V2 epoch has no V2 gap block; its pool is the list in the
//! `extraData` of the V1 switch block (`getSnapshot`, `engine.go:1379-1416`).

use alloy_primitives::{Address, U256};
use xone_state::{system_contracts::validator_0x88, StateRead};

use super::Error;
use crate::v1::{checkpoint::masternodes_of, gosort::sort_slice};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotV2 {
    /// Number of the gap block.
    pub number: u64,
    /// geth `NextEpochCandidates`.
    pub candidates: Vec<Address>,
}

/// The gap block of the epoch that holds `number`: `number - number % epoch - gap`, or 0 when the
/// epoch start is not above the gap (`engine.go:924-927`, `:3357-3361`).
pub fn gap_number(number: u64, epoch: u64, gap: u64) -> Result<u64, Error> {
    let base = number.checked_sub(number.checked_rem(epoch).ok_or(Error::ZeroEpoch)?);
    Ok(base.filter(|b| *b > gap).map_or(0, |b| b - gap))
}

/// The gap number a timeout of the current round carries (geth `sendTimeout`, `engine_v2/timeout.go:226-264`).
/// A round that opens an epoch (`isEpochSwitchAtRound`) is signed before the switch block exists, with
/// the gap of the block that would follow the head (`head_number + 1`); any other round carries the
/// gap of the head's epoch (`head_epoch_gap`). Peers count timeouts per `(round, gap)`, so a
/// node that signs another gap at an epoch-switch round adds nothing to a certificate.
pub fn timeout_gap(
    opens_epoch: bool,
    head_number: u64,
    head_epoch_gap: u64,
    epoch: u64,
    gap: u64,
) -> Result<u64, Error> {
    if opens_epoch {
        gap_number(head_number.saturating_add(1), epoch, gap)
    } else {
        Ok(head_epoch_gap)
    }
}

/// geth `timeoutGapMatchesEpoch` (`engine_v2/vote.go`, with the relaxation of `e866aeb3`, after xdc.23): the gap of a
/// timeout or timeout certificate of `round` is the gap of the epoch whose switch block is `switch_number` (found
/// by `getTCEpochInfo`, switch round `switch_round`). A round that opens a later epoch than the known switch
/// block is signed before that block exists (`sendTimeout`), with the gap of the block after the head, and that
/// gap is accepted too while `round / epoch` is past `switch_round / epoch`. The strict form (db05fe4b, xdc.23)
/// refused it and halted net 2040 at round 999000. Any older gap is refused.
pub fn timeout_gap_matches(
    switch_number: u64,
    switch_round: u64,
    round: u64,
    gap: u64,
    head_number: u64,
    epoch: u64,
    cfg_gap: u64,
) -> bool {
    if gap_number(switch_number, epoch, cfg_gap).is_ok_and(|want| want == gap) {
        return true;
    }
    epoch > 0
        && round / epoch > switch_round / epoch
        && gap_number(head_number.saturating_add(1), epoch, cfg_gap).is_ok_and(|next| next == gap)
}

/// Whether the pool of the epoch that holds `number` is the V1 list: its epoch starts at the V2 switch
/// block, so its gap block is a V1 block (`getSnapshot`, `engine.go:931`, `:947` cache, `:1110` DB, `:1379-1416` rebuild). This covers every
/// switch of the first V2 epoch, not only the block after the switch block.
pub fn uses_v1_list(number: u64, epoch: u64, switch_block: u64) -> Result<bool, Error> {
    let r = number.checked_rem(epoch).ok_or(Error::ZeroEpoch)?;
    Ok(number - r == switch_block)
}

/// The pool of the gap block `number` from its post-state. No candidate is [`Error::Missing`]
/// (geth then looks for another source; here the caller decides).
pub fn build<S: StateRead>(state: &S, number: u64) -> Result<SnapshotV2, Error> {
    let mut pool: Vec<(Address, U256)> = validator_0x88::candidates(state)
        .into_iter()
        .filter(|a| !a.is_zero())
        .map(|a| (a, validator_0x88::candidate_cap(state, a)))
        .collect();
    if pool.is_empty() {
        return Err(Error::Missing {
            what: "0x88 candidates",
            number,
        });
    }
    sort_slice(&mut pool, |a, b| a.1 >= b.1);
    Ok(SnapshotV2 {
        number,
        candidates: pool.into_iter().map(|(a, _)| a).collect(),
    })
}

/// The pool of the first V2 epoch: the masternode list of the V1 switch block's `extraData`, in
/// that order.
pub fn bootstrap(switch_extra: &[u8], switch_block: u64) -> Result<SnapshotV2, Error> {
    let candidates = masternodes_of(switch_extra).map_err(|_| Error::Missing {
        what: "V1 switch block extra data",
        number: switch_block,
    })?;
    if candidates.is_empty() {
        return Err(Error::Missing {
            what: "V1 switch block masternodes",
            number: switch_block,
        });
    }
    Ok(SnapshotV2 {
        number: switch_block,
        candidates,
    })
}

/// geth `GetStandbynodes` (`engine.go:3351-3375`): the pool minus the masternodes and the penalties
/// of the epoch, in pool order. Empty when there are as many masternodes as candidates.
pub fn standby(pool: &[Address], masternodes: &[Address], penalties: &[Address]) -> Vec<Address> {
    if masternodes.len() == pool.len() {
        return Vec::new();
    }
    pool.iter()
        .filter(|a| !masternodes.contains(a) && !penalties.contains(a))
        .copied()
        .collect()
}

#[cfg(test)]
mod timeout_gap_tests {
    use super::*;

    /// A timeout at a round that opens an epoch carries the gap of the next block, not the gap of the
    /// epoch the head is in (geth `sendTimeout`). Epoch 900, gap 450; the head is in the epoch whose switch
    /// block is 1,000,000 (gap block 999,450), the next block 1,000,801 belongs to bucket 1,000,800.
    #[test]
    fn audit_f19612_a_timeout_at_an_epoch_switch_round_carries_the_next_blocks_gap() {
        let (epoch, gap) = (900, 450);
        let head_gap = gap_number(1_000_000, epoch, gap).unwrap();
        assert_eq!(head_gap, 999_450);
        // not an epoch-switch round: the gap of the head's epoch
        assert_eq!(
            timeout_gap(false, 1_000_800, head_gap, epoch, gap),
            Ok(999_450)
        );
        // an epoch-switch round: the gap of head + 1 (the net 2040 stall: head 1,004,681)
        assert_eq!(
            timeout_gap(true, 1_000_800, head_gap, epoch, gap),
            Ok(1_000_350)
        );
        assert_eq!(
            timeout_gap(true, 1_004_681, head_gap, epoch, gap),
            Ok(1_003_950)
        );
        // below the gap the number is 0, as `gap_number`
        assert_eq!(timeout_gap(true, 100, 0, epoch, gap), Ok(0));
    }

    /// geth `TestF202619612EpochSwitchRoundTimeout` (`e866aeb3`): epoch 900, gap 450, the known switch block is
    /// 1801 of round 1800, the head 2699. At round 2700, which opens the next epoch, the gap of block 2700 is
    /// accepted; an older gap is not; the next block's gap is not accepted for a round inside the known epoch.
    #[test]
    fn audit_f19612_the_timeout_gap_check_matches_the_relaxed_geth_rule() {
        let (epoch, gap) = (900, 450);
        let cur = gap_number(1801, epoch, gap).unwrap();
        let next = gap_number(2700, epoch, gap).unwrap();
        assert_ne!(cur, next, "{cur}");
        let ok = |round, g| timeout_gap_matches(1801, 1800, round, g, 2699, epoch, gap);
        assert!(ok(2000, cur), "the gap of the known epoch");
        assert!(ok(2700, cur), "the known gap still passes");
        assert!(
            ok(2700, next),
            "an epoch-switch round signs the next block's gap"
        );
        assert!(
            !ok(2700, 0),
            "an older gap is refused at an epoch-switch round"
        );
        assert!(
            !ok(2000, next),
            "the next gap is refused inside the known epoch"
        );
        assert!(!ok(2000, 0));
        // the head moves: the accepted next gap follows head + 1
        assert!(!timeout_gap_matches(
            1801, 1800, 2700, next, 1900, epoch, gap
        ));
    }
}
