//! Who builds the next block (`spec/producer/schedule.md`).
//!
//! V1: the masternode after the parent's creator is in turn; any other waits ten seconds per hop
//! (twenty once the hops reach the next checkpoint). V2: the leader of a round is
//! `masternodes[round % epoch % len]`, and a round this node already signed a proposal for is never
//! proposed again.

use alloy_primitives::Address;
use xone_consensus::{
    unit::Sealer,
    v1::turn,
    v2::{masternodes, safety::Kind},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V1Slot {
    /// The next masternode after the parent's creator.
    InTurn,
    /// `wait` seconds after the parent's timestamp, this node may seal out of turn.
    OutOfTurn { wait: u64 },
    /// Not a masternode of the epoch, or the parent's creator is not one.
    No,
}

/// geth `YourTurn` before the V2 switch (`consensus/XDPoS/xdpos.go:1990-2033`).
pub fn v1_slot(
    masternodes: &[Address],
    parent_number: u64,
    parent_creator: Option<Address>,
    me: Address,
    epoch: u64,
) -> Result<V1Slot, xone_consensus::verify::HeaderError> {
    if turn::in_turn(masternodes, parent_number, parent_creator, me)? {
        return Ok(V1Slot::InTurn);
    }
    let pos = |a: Address| masternodes.iter().position(|m| *m == a);
    let (Some(cur), true) = (pos(me), parent_number != 0) else {
        return Ok(V1Slot::No);
    };
    let Some(pre) = parent_creator.and_then(pos) else {
        return Ok(V1Slot::No);
    };
    let to_i64 = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let hops = turn::hop(to_i64(masternodes.len()), to_i64(pre), to_i64(cur));
    let wait = turn::out_of_turn_wait(u64::try_from(hops).unwrap_or(0), parent_number, epoch)?;
    Ok(V1Slot::OutOfTurn { wait })
}

/// May the slot seal now? (`xdpos.go:2022-2034`: `time.Now() - parent.Time >= wait`.)
pub fn v1_may_seal(slot: V1Slot, parent_time: u64, now: u64) -> bool {
    match slot {
        V1Slot::InTurn => true,
        V1Slot::OutOfTurn { wait } => now.saturating_sub(parent_time) >= wait,
        V1Slot::No => false,
    }
}

/// Why this node does not propose in a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// geth `ErrAlreadyMined` (`engine_v2/mining.go:26-31`): the round is at or below the highest this
    /// node signed a proposal for.
    AlreadyMined { round: u64, highest: u64 },
    /// Not in the masternode list of the round.
    NotMasternode,
    /// Another masternode leads the round.
    NotLeader { leader: Address },
}

/// geth `yourturnAligned` (`engine_v2/mining.go:24-71`). `list` is the list of the round (the new list
/// at an epoch switch, else the parent's); the mined round comes from the safety unit, so a restart
/// does not forget it (xOneGo #624).
pub fn v2_turn<S: Sealer>(unit: &S, round: u64, epoch: u64, list: &[Address]) -> Result<(), Skip> {
    let highest = unit.signed_up_to(Kind::Propose);
    if round <= highest {
        return Err(Skip::AlreadyMined { round, highest });
    }
    let me = unit.address();
    if !list.contains(&me) {
        return Err(Skip::NotMasternode);
    }
    match masternodes::leader(round, epoch, list) {
        Ok(l) if l == me => Ok(()),
        Ok(leader) => Err(Skip::NotLeader { leader }),
        Err(_) => Err(Skip::NotMasternode),
    }
}

/// Role of the configured validator in a future round (#1190).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DutyRole {
    Propose,
    Vote,
    None,
}

/// One upcoming duty window derived from the active masternode list and canonical root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duty {
    pub round: u64,
    pub leader: Address,
    pub role: DutyRole,
    pub earliest: u64,
    pub dependent_root: alloy_primitives::B256,
}

/// Upcoming propose and vote windows for `me`, starting after `current_round`.
/// `count` is capped at 128. Earliest signing time is `parent_time + mine_period * steps`.
#[allow(
    clippy::too_many_arguments,
    reason = "the validator, the list, the round, the epoch and the timing of one schedule query; a struct would be a redesign of the schedule API"
)]
pub fn upcoming_duties(
    me: Option<Address>,
    list: &[Address],
    epoch: u64,
    current_round: u64,
    count: usize,
    parent_time: u64,
    mine_period: u64,
    dependent_root: alloy_primitives::B256,
) -> Result<Vec<Duty>, xone_consensus::v2::Error> {
    let n = count.min(128);
    let mut out = Vec::with_capacity(n);
    for i in 1..=n {
        let round = current_round.saturating_add(u64::try_from(i).unwrap_or(u64::MAX));
        let leader = masternodes::leader(round, epoch, list)?;
        let role = match me {
            Some(a) if a == leader => DutyRole::Propose,
            Some(a) if list.contains(&a) => DutyRole::Vote,
            _ => DutyRole::None,
        };
        let earliest = parent_time
            .saturating_add(mine_period.saturating_mul(u64::try_from(i).unwrap_or(u64::MAX)));
        out.push(Duty {
            round,
            leader,
            role,
            earliest,
            dependent_root,
        });
    }
    Ok(out)
}

/// Typed reasons why `me` may or may not sign at the current root, without sending a probe.
pub fn eligibility_reasons(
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

/// Safe restart window report for `xone_restartWindow` (#2304).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartWindow {
    pub validator: bool,
    pub signer: Option<Address>,
    pub head_number: u64,
    pub current_round: Option<u64>,
    pub next_own_turn: Option<u64>,
    pub next_own_turn_seconds: Option<u64>,
    pub next_epoch_switch: u64,
    pub next_epoch_switch_seconds: u64,
    pub idle_seconds: u64,
}

/// Large idle duration returned for non-validators/followers (safe in JSON and shell arithmetic).
pub const FOLLOWER_IDLE_SECONDS: u64 = 31_536_000;

/// Compute the upcoming own-turn gap and epoch-switch gap from the active schedule (#2304).
#[allow(
    clippy::too_many_arguments,
    reason = "pure schedule window computation over signer, head state, masternode list and epoch parameters"
)]
pub fn restart_window(
    signer: Option<Address>,
    head_number: u64,
    head_timestamp: u64,
    current_round: Option<u64>,
    parent_creator: Option<Address>,
    masternodes: &[Address],
    epoch: u64,
    period: u64,
    now_s: u64,
) -> RestartWindow {
    let p = period.max(1);
    let next_epoch_switch = if epoch == 0 {
        0
    } else {
        (head_number / epoch + 1).saturating_mul(epoch)
    };
    let next_epoch_switch_seconds = if epoch == 0 {
        FOLLOWER_IDLE_SECONDS
    } else {
        let switch_time = head_timestamp.saturating_add(
            next_epoch_switch
                .saturating_sub(head_number)
                .saturating_mul(p),
        );
        switch_time.saturating_sub(now_s)
    };

    let active_signer = signer.filter(|me| masternodes.contains(me));
    let Some(me) = active_signer else {
        return RestartWindow {
            validator: false,
            signer,
            head_number,
            current_round,
            next_own_turn: None,
            next_own_turn_seconds: None,
            next_epoch_switch,
            next_epoch_switch_seconds,
            idle_seconds: FOLLOWER_IDLE_SECONDS,
        };
    };

    let (next_own_turn, next_own_turn_seconds) = match current_round {
        Some(cur) if epoch > 0 && !masternodes.is_empty() => {
            let max_scan = u64::try_from(masternodes.len().saturating_mul(2).max(2)).unwrap_or(256);
            let mut found = None;
            for step in 1..=max_scan {
                let round = cur.saturating_add(step);
                if masternodes::leader(round, epoch, masternodes).ok() == Some(me) {
                    let target = head_timestamp.saturating_add(step.saturating_mul(p));
                    found = Some((round, target.saturating_sub(now_s)));
                    break;
                }
            }
            match found {
                Some((r, secs)) => (Some(r), Some(secs)),
                None => (None, None),
            }
        }
        _ => {
            let len = masternodes.len();
            let my_pos = masternodes.iter().position(|a| *a == me);
            let prev_pos = parent_creator.and_then(|c| masternodes.iter().position(|a| *a == c));
            let hops = match (my_pos, prev_pos) {
                (Some(cur), Some(pre)) if len > 0 => {
                    let diff = (cur + len - pre) % len;
                    u64::try_from(if diff == 0 { len } else { diff }).unwrap_or(1)
                }
                (Some(_), None) if len > 0 => 1,
                _ => 1,
            };
            let next_block = head_number.saturating_add(hops);
            let target = head_timestamp.saturating_add(hops.saturating_mul(p));
            (Some(next_block), Some(target.saturating_sub(now_s)))
        }
    };

    let idle_seconds = match (next_own_turn_seconds, epoch > 0) {
        (Some(t), true) => t.min(next_epoch_switch_seconds),
        (Some(t), false) => t,
        (None, true) => next_epoch_switch_seconds,
        (None, false) => FOLLOWER_IDLE_SECONDS,
    };

    RestartWindow {
        validator: true,
        signer: Some(me),
        head_number,
        current_round,
        next_own_turn,
        next_own_turn_seconds,
        next_epoch_switch,
        next_epoch_switch_seconds,
        idle_seconds,
    }
}

#[cfg(test)]
mod duty_tests {
    use super::*;
    use alloy_primitives::B256;

    #[test]
    fn upcoming_duties_mark_the_leader_and_voters() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let list = [a, b];
        let root = B256::repeat_byte(9);
        let duties = upcoming_duties(Some(a), &list, 900, 5, 2, 100, 2, root).expect("duties");
        assert_eq!(duties.len(), 2);
        assert_eq!(duties[0].round, 6);
        assert_eq!(duties[0].earliest, 102);
        assert_eq!(duties[0].dependent_root, root);
        let (ok, why) = eligibility_reasons(Some(a), &list, &[], Some(b));
        assert!(ok);
        assert!(why.contains(&"eligibleToVote"));
        assert!(!why.contains(&"eligibleToPropose"));
        let (no, why) = eligibility_reasons(Some(Address::repeat_byte(3)), &list, &[], None);
        assert!(!no);
        assert_eq!(why, vec!["notMasternode"]);
        let (no, why) = eligibility_reasons(None, &list, &[], None);
        assert!(!no);
        assert_eq!(why, vec!["notConfigured"]);
    }

    #[test]
    fn restart_window_picks_gap_above_min_idle_and_follower_returns_idle_immediately() {
        let mns: Vec<Address> = (1u8..=21).map(Address::repeat_byte).collect();
        let me = mns[0];
        // Just before own turn (round 21 % 21 == 0): idle is ~2s (< 30s).
        let tight = restart_window(Some(me), 100, 1000, Some(20), None, &mns, 900, 2, 1000);
        assert!(tight.validator);
        assert_eq!(tight.next_own_turn, Some(21));
        assert_eq!(tight.next_own_turn_seconds, Some(2));
        assert_eq!(tight.idle_seconds, 2);

        // Right after own turn (round 21 -> next turn is round 42, 42s away; epoch switch at 900 is 1598s away).
        let safe = restart_window(Some(me), 101, 1002, Some(21), None, &mns, 900, 2, 1002);
        assert!(safe.validator);
        assert_eq!(safe.next_own_turn, Some(42));
        assert_eq!(safe.next_own_turn_seconds, Some(42));
        assert_eq!(safe.next_epoch_switch, 900);
        assert_eq!(safe.idle_seconds, 42);

        // Approaching epoch switch caps idle_seconds.
        let near_switch = restart_window(Some(me), 898, 1000, Some(21), None, &mns, 900, 2, 1000);
        assert_eq!(near_switch.next_epoch_switch_seconds, 4);
        assert_eq!(near_switch.idle_seconds, 4);

        // Non-validator / follower returns idle at once.
        let follower = restart_window(None, 100, 1000, Some(20), None, &mns, 900, 2, 1000);
        assert!(!follower.validator);
        assert_eq!(follower.idle_seconds, FOLLOWER_IDLE_SECONDS);
        assert_eq!(follower.next_own_turn, None);
    }
}
