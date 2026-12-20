//! Roster qualification gate for a post-quantum activation (plan record, revision 4).
//!
//! Pure functions over explicit inputs: no I/O, no clock, no global state. Nothing here is called by
//! block import, the vote path or block production, so no built-in network (50, 51, 5051) changes
//! behaviour. The gate reads a committed epoch roster (each seat with its declared control identity)
//! and a [`RosterPolicy`], and returns a [`GateReport`]:
//!
//! * the quorum over the actual roster, the reference rule [`cert::min_signers`] (XDPoSChain
//!   `engine_v2/engine.go:1034-1038`). The gate never lowers it, in any state or verdict;
//! * the roster state, [`RosterState`]: `Eligible` at or above floor plus margin, `BelowMargin` at or
//!   above the floor, `BelowFloor` under it;
//! * the concentration by control identity: seats of the largest identity against the per-identity
//!   limit, and the fewest identities that together can finalize or halt;
//! * the [`Verdict`]: before activation only `Eligible` with the concentration limit met activates;
//!   after activation each epoch switch is re-checked ([`EpochMonitor`]) and `BelowFloor` goes to the
//!   forward-recovery policy.
//!
//! [`replace_key`] is the one-for-one validator key replacement: the bound owner swaps the
//! key of one seat in place, so the roster size, the seat order and the concentration do not change.
//!
//! The floor is 90 seated validators: owner decision D9, 11 Dec 2026, plan-issue comment
//! 7614099448, copied in owner-decision comment 7614101617. The spec cites that record.
//! [`DECIDED_ROSTER_FLOOR`] holds the number. The margin, the per-identity limit and how control
//! is declared stay open.
//! [`evaluate`] still reads every value from [`RosterPolicy`] and does not substitute the constant:
//! block import, the vote path and block production do not call this module, and applying the floor
//! there would change activation behaviour. The gate stays report-only.
//! The equal-stake tie-break at the seat boundary (N3) is a consensus change that needs owner
//! approval. It stays switched off: its proposed order is only in `tie_break`, behind the
//! `pq-devnet` feature, and no selection uses it. Spec: `docs/plans/pq/clean-sheet-final/roster-gate.md`.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::Address;

use super::cert;

/// Minimum eligible roster from owner decision D9 (11 Dec 2026, plan-issue comment
/// 7614099448): 90 seated validators. The owner accepted this estimate. The spec cites the record.
/// [`evaluate`] does not apply it. A caller that wants the decision passes it as
/// [`RosterPolicy::floor`]. Block import, the vote path and block production do not call this
/// module, so the constant does not change which blocks are accepted.
pub const DECIDED_ROSTER_FLOOR: usize = 90;

/// The declared control identity of a seat (by default the 0x88 candidate owner). Seats are counted
/// by this identity, not by validator address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ControlId(pub Address);

/// One seat of a committed epoch roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seat {
    pub validator: Address,
    pub control: ControlId,
}

/// The gate inputs. Nothing here has a default: [`evaluate`] uses the values it is given.
/// The decided floor is [`DECIDED_ROSTER_FLOOR`]. The margin, the limit and how control is
/// declared remain open owner decisions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RosterPolicy {
    /// The certificate threshold of the V2 config (0.667 on the reference chain).
    pub threshold: f64,
    /// Minimum eligible roster, in seats. Decision D9 records 90 ([`DECIDED_ROSTER_FLOOR`]).
    /// Pass that value to apply the decision. The gate does not fill it in.
    pub floor: usize,
    /// The declared correlated-outage margin, in seats, above the floor.
    pub margin: usize,
    /// The most seats one control identity may hold.
    pub max_seats_per_control: usize,
}

impl RosterPolicy {
    /// Refuses a policy the gate cannot apply.
    pub fn validate(&self) -> Result<(), GateError> {
        if !(self.threshold.is_finite() && self.threshold > 0.0 && self.threshold <= 1.0) {
            return Err(GateError::Threshold);
        }
        if self.floor == 0 {
            return Err(GateError::ZeroFloor);
        }
        if self.max_seats_per_control == 0 {
            return Err(GateError::ZeroConcentrationLimit);
        }
        self.eligible_at()?;
        Ok(())
    }

    /// The smallest roster that is [`RosterState::Eligible`].
    pub fn eligible_at(&self) -> Result<usize, GateError> {
        self.floor
            .checked_add(self.margin)
            .ok_or(GateError::MarginOverflow)
    }
}

/// The state of a roster (the plan graph: Eligible, then BelowMargin, then BelowFloor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RosterState {
    /// At or above floor plus margin.
    Eligible,
    /// At or above the floor, under floor plus margin.
    BelowMargin,
    /// Under the floor.
    BelowFloor,
}

/// Where the roster is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The activation decision (before C).
    BeforeActivation,
    /// An epoch switch after activation (after C).
    AfterActivation,
}

/// What the gate decides. No verdict changes the quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Before activation: eligible and within the concentration limit.
    Activate,
    /// Before activation: do not activate.
    Hold,
    /// After activation: eligible and within the concentration limit.
    Proceed,
    /// After activation: at or above the floor, but under the margin or over the concentration limit.
    /// The epoch runs with the unchanged quorum and the report is raised.
    ProceedFlagged,
    /// After activation: under the floor. The forward-recovery policy applies (an owner decision);
    /// the quorum stays over the actual roster.
    ForwardRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GateError {
    #[error("the threshold is not in (0, 1]")]
    Threshold,
    #[error("the roster floor is zero")]
    ZeroFloor,
    #[error("the per-identity seat limit is zero")]
    ZeroConcentrationLimit,
    #[error("floor plus margin overflows")]
    MarginOverflow,
    #[error("validator {0} holds more than one seat")]
    DuplicateValidator(Address),
    #[error("quorum: {0}")]
    Quorum(#[from] super::Error),
    #[error("validator {0} holds no seat")]
    NotSeated(Address),
    #[error("the seat of {validator} is bound to {bound:?}, not to {caller:?}")]
    NotBoundOwner {
        validator: Address,
        bound: ControlId,
        caller: ControlId,
    },
    #[error("replacement key {0} already holds a seat")]
    AlreadySeated(Address),
    #[error("a key cannot replace itself")]
    SameKey,
}

/// The gate result for one roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    /// Seats in the roster (N).
    pub roster: usize,
    /// Signers a certificate needs over the actual roster.
    pub quorum: usize,
    pub floor: usize,
    pub margin: usize,
    /// Seats above the floor; `None` under the floor.
    pub margin_left: Option<usize>,
    pub state: RosterState,
    /// Distinct control identities.
    pub identities: usize,
    /// The identity with the most seats (ties: the lowest identity); `None` for an empty roster.
    pub largest_control: Option<ControlId>,
    pub largest_seats: usize,
    /// The largest identity is within the per-identity limit.
    pub concentration_ok: bool,
    /// The fewest identities whose seats reach the quorum; `None` for an empty roster.
    pub min_identities_to_finalize: Option<usize>,
    /// The fewest identities whose absence leaves fewer seats than the quorum.
    pub min_identities_to_halt: usize,
    pub verdict: Verdict,
}

/// The state of a roster of `roster` seats.
pub fn state(policy: &RosterPolicy, roster: usize) -> Result<RosterState, GateError> {
    Ok(if roster < policy.floor {
        RosterState::BelowFloor
    } else if roster < policy.eligible_at()? {
        RosterState::BelowMargin
    } else {
        RosterState::Eligible
    })
}

/// Seats per control identity, refusing a validator with two seats.
pub fn seats_by_control(seats: &[Seat]) -> Result<BTreeMap<ControlId, usize>, GateError> {
    let mut seen = BTreeSet::new();
    let mut by = BTreeMap::new();
    for s in seats {
        if !seen.insert(s.validator) {
            return Err(GateError::DuplicateValidator(s.validator));
        }
        *by.entry(s.control).or_insert(0usize) += 1;
    }
    Ok(by)
}

/// The fewest of `counts` (largest first) whose sum is above `need_more_than`.
fn fewest_above(counts: &[usize], need_more_than: usize) -> usize {
    let mut sum = 0usize;
    for (i, c) in counts.iter().enumerate() {
        sum += c;
        if sum > need_more_than {
            return i + 1;
        }
    }
    counts.len()
}

/// The gate over one committed roster. The quorum is always [`cert::min_signers`] of the actual roster.
pub fn evaluate(
    policy: &RosterPolicy,
    phase: Phase,
    seats: &[Seat],
) -> Result<GateReport, GateError> {
    policy.validate()?;
    let by = seats_by_control(seats)?;
    let roster = seats.len();
    let quorum = cert::min_signers(roster, policy.threshold)?;
    let state = state(policy, roster)?;
    // Largest first; equal seat counts by identity ascending, so every client reports the same identity.
    let mut ranked: Vec<(ControlId, usize)> = by.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let counts: Vec<usize> = ranked.iter().map(|(_, n)| *n).collect();
    let largest_control = ranked.first().map(|(c, _)| *c);
    let largest_seats = counts.first().copied().unwrap_or(0);
    let concentration_ok = largest_seats <= policy.max_seats_per_control;
    let min_identities_to_finalize =
        (roster > 0).then(|| fewest_above(&counts, quorum.saturating_sub(1)));
    let min_identities_to_halt = if roster == 0 {
        0
    } else {
        fewest_above(&counts, roster.saturating_sub(quorum))
    };
    let verdict = match (phase, state, concentration_ok) {
        (Phase::BeforeActivation, RosterState::Eligible, true) => Verdict::Activate,
        (Phase::BeforeActivation, _, _) => Verdict::Hold,
        (Phase::AfterActivation, RosterState::BelowFloor, _) => Verdict::ForwardRecovery,
        (Phase::AfterActivation, RosterState::Eligible, true) => Verdict::Proceed,
        (Phase::AfterActivation, _, _) => Verdict::ProceedFlagged,
    };
    Ok(GateReport {
        roster,
        quorum,
        floor: policy.floor,
        margin: policy.margin,
        margin_left: roster.checked_sub(policy.floor),
        state,
        identities: counts.len(),
        largest_control,
        largest_seats,
        concentration_ok,
        min_identities_to_finalize,
        min_identities_to_halt,
        verdict,
    })
}

/// One epoch-switch re-check after activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochRecheck {
    pub epoch: u64,
    pub report: GateReport,
    /// `(from, to)` when the state differs from the previous re-check.
    pub transition: Option<(RosterState, RosterState)>,
}

/// Re-checks every epoch switch after activation (the plan's "Loop") and reports roster size, margin and
/// concentration as a structured trace event (target `xone::pq::roster`).
#[derive(Debug, Clone)]
pub struct EpochMonitor {
    policy: RosterPolicy,
    last: Option<RosterState>,
}

impl EpochMonitor {
    pub fn new(policy: RosterPolicy) -> Result<Self, GateError> {
        policy.validate()?;
        Ok(Self { policy, last: None })
    }

    /// The state of the last re-check.
    pub fn last(&self) -> Option<RosterState> {
        self.last
    }

    pub fn observe(&mut self, epoch: u64, seats: &[Seat]) -> Result<EpochRecheck, GateError> {
        let report = evaluate(&self.policy, Phase::AfterActivation, seats)?;
        let transition = self
            .last
            .filter(|prev| *prev != report.state)
            .map(|prev| (prev, report.state));
        self.last = Some(report.state);
        if report.verdict == Verdict::Proceed && transition.is_none() {
            tracing::info!(
                target: "xone::pq::roster",
                epoch,
                roster = report.roster,
                quorum = report.quorum,
                margin_left = ?report.margin_left,
                largest_seats = report.largest_seats,
                min_identities_to_finalize = ?report.min_identities_to_finalize,
                min_identities_to_halt = report.min_identities_to_halt,
                state = ?report.state,
                "PQ roster re-check"
            );
        } else {
            tracing::warn!(
                target: "xone::pq::roster",
                epoch,
                roster = report.roster,
                quorum = report.quorum,
                margin_left = ?report.margin_left,
                largest_seats = report.largest_seats,
                concentration_ok = report.concentration_ok,
                min_identities_to_finalize = ?report.min_identities_to_finalize,
                min_identities_to_halt = report.min_identities_to_halt,
                state = ?report.state,
                transition = ?transition,
                verdict = ?report.verdict,
                "PQ roster re-check flagged"
            );
        }
        Ok(EpochRecheck {
            epoch,
            report,
            transition,
        })
    }
}

/// One-for-one validator key replacement (part of the roster gate): the bound owner `caller`
/// moves the seat of `old` to `new` in place. Roster size, seat order and the identity of the seat
/// stay the same, so the quorum and the concentration do not change. Refused: an unseated `old`, a
/// caller that is not the bound owner, a `new` key that already holds a seat (key uniqueness, N12)
/// and `old == new`.
pub fn replace_key(
    seats: &[Seat],
    old: Address,
    new: Address,
    caller: ControlId,
) -> Result<Vec<Seat>, GateError> {
    seats_by_control(seats)?;
    if old == new {
        return Err(GateError::SameKey);
    }
    if seats.iter().any(|s| s.validator == new) {
        return Err(GateError::AlreadySeated(new));
    }
    let seat = seats
        .iter()
        .find(|s| s.validator == old)
        .ok_or(GateError::NotSeated(old))?;
    if seat.control != caller {
        return Err(GateError::NotBoundOwner {
            validator: old,
            bound: seat.control,
            caller,
        });
    }
    Ok(seats
        .iter()
        .map(|s| {
            if s.validator == old {
                Seat {
                    validator: new,
                    control: s.control,
                }
            } else {
                *s
            }
        })
        .collect())
}

/// Equal-stake tie-break at the seat boundary (N3).
///
/// A consensus change that needs owner approval. `pq-devnet` only; no selection calls it, and every
/// block before F keeps the legacy permutation ([`tie_break::legacy_order`], the frozen non-strict
/// quicksort of `gap_snapshot::build`). The proposed order is cap descending, then the block of the
/// candidate's latest propose ascending, then address bytes ascending. The propose block must come
/// from the signed F authority and selection table, never from a local index.
#[cfg(feature = "pq-devnet")]
pub mod tie_break {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, U256};

    use super::ControlId;
    use crate::v1::gosort::sort_slice;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Candidate {
        pub address: Address,
        pub cap: U256,
        /// Block of the latest propose, from the signed F table.
        pub propose_block: u64,
        pub control: ControlId,
    }

    /// The order every client uses today: zero addresses dropped, then the frozen quicksort on
    /// `cap >=` (geth `sortCandidatesByStake`).
    pub fn legacy_order(candidates: &[Candidate]) -> Vec<Candidate> {
        let mut v: Vec<Candidate> = candidates
            .iter()
            .filter(|c| !c.address.is_zero())
            .copied()
            .collect();
        sort_slice(&mut v, |a, b| a.cap >= b.cap);
        v
    }

    /// The proposed strict total order (owner approval needed; no selection uses it).
    pub fn strict_order(candidates: &[Candidate]) -> Vec<Candidate> {
        let mut v: Vec<Candidate> = candidates
            .iter()
            .filter(|c| !c.address.is_zero())
            .copied()
            .collect();
        v.sort_by(|a, b| {
            b.cap
                .cmp(&a.cap)
                .then(a.propose_block.cmp(&b.propose_block))
                .then(a.address.cmp(&b.address))
        });
        v
    }

    /// The evidence the plan asks for at the first handoff after F, under both orders.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TieEvidence {
        /// Candidates whose cap equals the cap of the last seat; 0 when every candidate is seated.
        pub tied_at_boundary: usize,
        pub legacy_seated: Vec<Address>,
        pub strict_seated: Vec<Address>,
        /// The two orders seat different sets. Report it; never switch silently.
        pub seated_set_changed: bool,
        pub legacy_largest_seats: usize,
        pub strict_largest_seats: usize,
    }

    fn largest(seated: &[Candidate]) -> usize {
        let mut by = BTreeMap::new();
        for c in seated {
            *by.entry(c.control).or_insert(0usize) += 1;
        }
        by.into_values().max().unwrap_or(0)
    }

    fn addresses(v: &[Candidate]) -> BTreeSet<Address> {
        v.iter().map(|c| c.address).collect()
    }

    pub fn tie_evidence(candidates: &[Candidate], seats: usize) -> TieEvidence {
        let legacy: Vec<Candidate> = legacy_order(candidates).into_iter().take(seats).collect();
        let strict_all = strict_order(candidates);
        let boundary = seats
            .checked_sub(1)
            .filter(|_| strict_all.len() > seats)
            .and_then(|last| strict_all.get(last));
        let tied_at_boundary =
            boundary.map_or(0, |b| strict_all.iter().filter(|c| c.cap == b.cap).count());
        let strict: Vec<Candidate> = strict_all.iter().take(seats).copied().collect();
        TieEvidence {
            tied_at_boundary,
            seated_set_changed: addresses(&legacy) != addresses(&strict),
            legacy_largest_seats: largest(&legacy),
            strict_largest_seats: largest(&strict),
            legacy_seated: legacy.iter().map(|c| c.address).collect(),
            strict_seated: strict.iter().map(|c| c.address).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use alloy_primitives::Address;
    use serde_json::Value;

    use super::*;
    use crate::v1::gosort::sort_slice;

    const VECTORS: &str = include_str!("../../../../spec/pq/vectors/roster/roster-gate.json");

    /// Policy of the shared rows that still use the pre-decision example floor of 72.
    /// The decided floor is [`DECIDED_ROSTER_FLOOR`]. Margin 17 and limit 24 stay assumed.
    const POLICY: RosterPolicy = RosterPolicy {
        threshold: 0.667,
        floor: 72,
        margin: 17,
        max_seats_per_control: 24,
    };

    /// The address rule of the vector file.
    fn identity(k: usize) -> ControlId {
        let mut b = [0u8; 20];
        b[0] = 0x0a;
        b[18..].copy_from_slice(&u16::try_from(k + 1).unwrap().to_be_bytes());
        ControlId(Address::from(b))
    }

    fn validator(j: usize) -> Address {
        let mut b = [0u8; 20];
        b[0] = 0x0b;
        b[16..].copy_from_slice(&u32::try_from(j + 1).unwrap().to_be_bytes());
        Address::from(b)
    }

    fn roster(control_seats: &[usize]) -> Vec<Seat> {
        let mut seats = Vec::new();
        for (k, n) in control_seats.iter().enumerate() {
            for _ in 0..*n {
                seats.push(Seat {
                    validator: validator(seats.len()),
                    control: identity(k),
                });
            }
        }
        seats
    }

    fn num(v: &Value) -> usize {
        usize::try_from(v.as_u64().unwrap()).unwrap()
    }

    fn opt(v: &Value) -> Option<usize> {
        v.as_u64().map(|n| usize::try_from(n).unwrap())
    }

    #[test]
    fn shared_quorum_vectors_match_the_reference_rule() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(doc["format"], "xone-pq-roster-vectors/1");
        let rows = doc["quorum"].as_array().unwrap();
        let sizes: Vec<usize> = rows.iter().map(|r| num(&r["roster"])).collect();
        for required in [108, 89, 73, 72, 60, 41] {
            assert!(
                sizes.contains(&required),
                "no quorum vector at N={required}"
            );
        }
        for r in rows {
            let got =
                cert::min_signers(num(&r["roster"]), r["threshold"].as_f64().unwrap()).unwrap();
            assert_eq!(got, num(&r["quorum"]), "vector {}", r["id"]);
        }
    }

    fn check_gate_row(r: &Value) {
        let id = &r["id"];
        let p = &r["policy"];
        let policy = RosterPolicy {
            threshold: p["threshold"].as_f64().unwrap(),
            floor: num(&p["floor"]),
            margin: num(&p["margin"]),
            max_seats_per_control: num(&p["max_seats_per_control"]),
        };
        let phase = match r["phase"].as_str().unwrap() {
            "before" => Phase::BeforeActivation,
            "after" => Phase::AfterActivation,
            other => panic!("phase {other}"),
        };
        let cs: Vec<usize> = r["control_seats"]
            .as_array()
            .unwrap()
            .iter()
            .map(num)
            .collect();
        let got = evaluate(&policy, phase, &roster(&cs)).unwrap();
        let e = &r["expect"];
        assert_eq!(got.roster, num(&e["roster"]), "{id}");
        assert_eq!(got.quorum, num(&e["quorum"]), "{id}");
        assert_eq!(got.margin_left, opt(&e["margin_left"]), "{id}");
        assert_eq!(
            format!("{:?}", got.state),
            e["state"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(got.identities, num(&e["identities"]), "{id}");
        assert_eq!(
            got.largest_control,
            opt(&e["largest_control"]).map(identity),
            "{id}"
        );
        assert_eq!(got.largest_seats, num(&e["largest_seats"]), "{id}");
        assert_eq!(
            got.concentration_ok,
            e["concentration_ok"].as_bool().unwrap(),
            "{id}"
        );
        assert_eq!(
            got.min_identities_to_finalize,
            opt(&e["min_identities_to_finalize"]),
            "{id}"
        );
        assert_eq!(
            got.min_identities_to_halt,
            num(&e["min_identities_to_halt"]),
            "{id}"
        );
        assert_eq!(
            format!("{:?}", got.verdict),
            e["verdict"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(
            got.quorum,
            cert::min_signers(got.roster, policy.threshold).unwrap(),
            "{id}"
        );
    }

    #[test]
    fn shared_gate_vectors_give_the_expected_report() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        let rows = doc["gate"].as_array().unwrap();
        assert!(rows.len() >= 12);
        for r in rows {
            check_gate_row(r);
        }
    }

    /// Rows `d9-` use the decided floor of 90. Margin 17 and limit 24 stay assumed.
    /// Roster 90 is the margin boundary (not one of the six qualification sizes): at the
    /// floor and under floor plus margin.
    #[test]
    fn decided_floor_vectors_cover_floor_margin_and_concentration() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        let rows: Vec<&Value> = doc["gate"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["id"].as_str().unwrap().starts_with("d9-"))
            .collect();
        assert!(rows.len() >= 8, "decided-floor rows: {}", rows.len());
        let mut sizes = BTreeSet::new();
        let mut states = BTreeSet::new();
        let mut concentration = BTreeSet::new();
        for r in &rows {
            let floor = num(&r["policy"]["floor"]);
            assert_eq!(floor, DECIDED_ROSTER_FLOOR, "{}", r["id"]);
            assert_eq!(num(&r["policy"]["margin"]), 17, "{}", r["id"]);
            assert_eq!(
                num(&r["policy"]["max_seats_per_control"]),
                24,
                "{}",
                r["id"]
            );
            check_gate_row(r);
            let n = num(&r["expect"]["roster"]);
            sizes.insert(n);
            let state = r["expect"]["state"].as_str().unwrap();
            states.insert(state);
            let eligible_at = floor + 17;
            let expect_state = if n < floor {
                "BelowFloor"
            } else if n < eligible_at {
                "BelowMargin"
            } else {
                "Eligible"
            };
            assert_eq!(state, expect_state, "{}", r["id"]);
            match r["expect"]["margin_left"].as_u64() {
                None => assert!(n < floor, "{}", r["id"]),
                Some(left) => assert_eq!(left, u64::try_from(n - floor).unwrap(), "{}", r["id"]),
            }
            let largest = num(&r["expect"]["largest_seats"]);
            let ok = r["expect"]["concentration_ok"].as_bool().unwrap();
            assert_eq!(ok, largest <= 24, "{}", r["id"]);
            concentration.insert(ok);
        }
        for required in [108, 89, 73, 72, 60, 41] {
            assert!(
                sizes.contains(&required),
                "no decided-floor vector at N={required}"
            );
        }
        assert!(sizes.contains(&90), "no decided-floor vector at the floor");
        assert_eq!(
            states,
            BTreeSet::from(["Eligible", "BelowMargin", "BelowFloor"])
        );
        assert_eq!(concentration, BTreeSet::from([true, false]));
        // At 90 seats the quorum follows the actual roster (61), not the 73 of a 108-seat roster.
        let at_floor = rows
            .iter()
            .find(|r| num(&r["expect"]["roster"]) == 90)
            .unwrap();
        assert_eq!(num(&at_floor["expect"]["quorum"]), 61);
        assert_eq!(at_floor["expect"]["state"], "BelowMargin");
    }

    #[test]
    fn the_quorum_is_never_lowered_in_any_state() {
        for n in 0..=150 {
            for phase in [Phase::BeforeActivation, Phase::AfterActivation] {
                let r = evaluate(&POLICY, phase, &roster(&[n])).unwrap();
                assert_eq!(
                    r.quorum,
                    cert::min_signers(n, POLICY.threshold).unwrap(),
                    "N={n}"
                );
            }
        }
    }

    #[test]
    fn states_change_exactly_at_the_floor_and_the_margin() {
        assert_eq!(state(&POLICY, 0).unwrap(), RosterState::BelowFloor);
        assert_eq!(state(&POLICY, 71).unwrap(), RosterState::BelowFloor);
        assert_eq!(state(&POLICY, 72).unwrap(), RosterState::BelowMargin);
        assert_eq!(state(&POLICY, 88).unwrap(), RosterState::BelowMargin);
        assert_eq!(state(&POLICY, 89).unwrap(), RosterState::Eligible);
        assert_eq!(state(&POLICY, 108).unwrap(), RosterState::Eligible);
        let no_margin = RosterPolicy {
            margin: 0,
            ..POLICY
        };
        assert_eq!(state(&no_margin, 72).unwrap(), RosterState::Eligible);
        assert_eq!(state(&no_margin, 71).unwrap(), RosterState::BelowFloor);
    }

    #[test]
    fn a_policy_the_gate_cannot_apply_is_refused() {
        for threshold in [0.0, -0.5, 1.000_1, f64::NAN, f64::INFINITY] {
            let p = RosterPolicy {
                threshold,
                ..POLICY
            };
            assert_eq!(p.validate(), Err(GateError::Threshold), "{threshold}");
            assert_eq!(
                evaluate(&p, Phase::BeforeActivation, &[]),
                Err(GateError::Threshold)
            );
        }
        assert_eq!(
            RosterPolicy { floor: 0, ..POLICY }.validate(),
            Err(GateError::ZeroFloor)
        );
        assert_eq!(
            RosterPolicy {
                max_seats_per_control: 0,
                ..POLICY
            }
            .validate(),
            Err(GateError::ZeroConcentrationLimit)
        );
        let overflow = RosterPolicy {
            floor: usize::MAX,
            margin: 1,
            ..POLICY
        };
        assert_eq!(overflow.validate(), Err(GateError::MarginOverflow));
        assert!(EpochMonitor::new(overflow).is_err());
        assert_eq!(
            RosterPolicy {
                threshold: 1.0,
                ..POLICY
            }
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn a_validator_with_two_seats_is_refused() {
        let mut seats = roster(&[3, 3]);
        seats[4].validator = seats[1].validator;
        assert_eq!(
            evaluate(&POLICY, Phase::BeforeActivation, &seats),
            Err(GateError::DuplicateValidator(seats[1].validator))
        );
    }

    #[test]
    fn seats_are_counted_by_control_identity_not_by_validator() {
        // 108 validators, but one identity controls 36 of them: over the limit of 24, and the
        // fewest identities that can halt the chain is 1 (36 > 108 - 73).
        let r = evaluate(&POLICY, Phase::BeforeActivation, &roster(&[36, 24, 24, 24])).unwrap();
        assert_eq!(r.identities, 4);
        assert_eq!(r.largest_control, Some(identity(0)));
        assert_eq!(r.largest_seats, 36);
        assert!(!r.concentration_ok);
        assert_eq!(r.min_identities_to_halt, 1);
        assert_eq!(r.verdict, Verdict::Hold);
        // Equal seat counts: the lowest identity is reported, independent of listing order.
        let mut seats = roster(&[12, 12]);
        seats.reverse();
        let r = evaluate(&POLICY, Phase::BeforeActivation, &seats).unwrap();
        assert_eq!(r.largest_control, Some(identity(0)));
    }

    #[test]
    fn the_epoch_monitor_reports_every_transition_under_attrition() {
        let mut m = EpochMonitor::new(POLICY).unwrap();
        assert_eq!(m.last(), None);
        let walk = [
            (
                1u64,
                vec![12; 9],
                RosterState::Eligible,
                Verdict::Proceed,
                None,
            ),
            (
                2u64,
                vec![24, 24, 24, 17],
                RosterState::Eligible,
                Verdict::Proceed,
                None,
            ),
            (
                3u64,
                vec![24, 24, 24, 16],
                RosterState::BelowMargin,
                Verdict::ProceedFlagged,
                Some((RosterState::Eligible, RosterState::BelowMargin)),
            ),
            (
                4u64,
                vec![24, 24, 24, 1],
                RosterState::BelowMargin,
                Verdict::ProceedFlagged,
                None,
            ),
            (
                5u64,
                vec![24, 24, 24],
                RosterState::BelowMargin,
                Verdict::ProceedFlagged,
                None,
            ),
            (
                6u64,
                vec![24, 24, 23],
                RosterState::BelowFloor,
                Verdict::ForwardRecovery,
                Some((RosterState::BelowMargin, RosterState::BelowFloor)),
            ),
            (
                7u64,
                vec![20, 20, 20],
                RosterState::BelowFloor,
                Verdict::ForwardRecovery,
                None,
            ),
            (
                8u64,
                vec![14, 14, 13],
                RosterState::BelowFloor,
                Verdict::ForwardRecovery,
                None,
            ),
            (
                9u64,
                vec![12; 9],
                RosterState::Eligible,
                Verdict::Proceed,
                Some((RosterState::BelowFloor, RosterState::Eligible)),
            ),
        ];
        for (epoch, cs, st, verdict, transition) in walk {
            let seats = roster(&cs);
            let r = m.observe(epoch, &seats).unwrap();
            assert_eq!(r.epoch, epoch);
            assert_eq!(r.report.state, st, "epoch {epoch}");
            assert_eq!(r.report.verdict, verdict, "epoch {epoch}");
            assert_eq!(r.transition, transition, "epoch {epoch}");
            assert_eq!(
                r.report.quorum,
                cert::min_signers(seats.len(), 0.667).unwrap()
            );
            assert_eq!(m.last(), Some(st));
        }
        // A concentration breach after activation is flagged without a state change.
        let r = m.observe(10, &roster(&[36, 36, 36])).unwrap();
        assert_eq!(
            (r.report.verdict, r.transition),
            (Verdict::ProceedFlagged, None)
        );
    }

    #[test]
    fn one_for_one_replacement_keeps_the_seat_and_the_gate_result() {
        let seats = roster(&[24, 24, 24, 17]);
        let old = seats[30].validator;
        let new = validator(10_000);
        let replaced = replace_key(&seats, old, new, identity(1)).unwrap();
        assert_eq!(replaced.len(), seats.len());
        assert_eq!(
            replaced[30],
            Seat {
                validator: new,
                control: identity(1)
            }
        );
        for (i, (a, b)) in seats.iter().zip(&replaced).enumerate() {
            if i != 30 {
                assert_eq!(a, b);
            }
        }
        for phase in [Phase::BeforeActivation, Phase::AfterActivation] {
            assert_eq!(
                evaluate(&POLICY, phase, &seats).unwrap(),
                evaluate(&POLICY, phase, &replaced).unwrap()
            );
        }
        // At the floor, replacement does not take the roster below it.
        let at_floor = roster(&[24, 24, 24]);
        let swapped = replace_key(&at_floor, at_floor[0].validator, new, identity(0)).unwrap();
        assert_eq!(
            evaluate(&POLICY, Phase::AfterActivation, &swapped)
                .unwrap()
                .state,
            RosterState::BelowMargin
        );
    }

    #[test]
    fn replacement_is_refused_outside_the_bound_owner_rule() {
        let seats = roster(&[3, 3]);
        let (a, b) = (seats[0].validator, seats[4].validator);
        let new = validator(99);
        assert_eq!(
            replace_key(&seats, a, a, identity(0)),
            Err(GateError::SameKey)
        );
        assert_eq!(
            replace_key(&seats, a, b, identity(0)),
            Err(GateError::AlreadySeated(b))
        );
        assert_eq!(
            replace_key(&seats, new, validator(100), identity(0)),
            Err(GateError::NotSeated(new))
        );
        assert_eq!(
            replace_key(&seats, a, new, identity(1)),
            Err(GateError::NotBoundOwner {
                validator: a,
                bound: identity(0),
                caller: identity(1)
            })
        );
        let mut dup = seats.clone();
        dup[5].validator = a;
        assert_eq!(
            replace_key(&dup, b, new, identity(1)),
            Err(GateError::DuplicateValidator(a))
        );
    }

    /// Pre-F replay (N3): every block before F keeps the frozen non-strict quicksort, equal caps in
    /// the order it leaves them. These pins hold the legacy permutation, including the effect of a
    /// resign (a zero hole) and a re-propose (appended at the end).
    #[test]
    fn the_legacy_permutation_of_equal_caps_is_pinned() {
        let order = |v: &[(char, u64)]| -> String {
            let mut v: Vec<(char, u64)> = v.iter().filter(|c| c.0 != '0').copied().collect();
            sort_slice(&mut v, |a, b| a.1 >= b.1);
            v.iter().map(|c| c.0).collect()
        };
        assert_eq!(
            order(&[('A', 5), ('B', 5), ('C', 5), ('D', 7), ('E', 5)]),
            "DECBA"
        );
        // A resigns (hole) and proposes again (appended): A moves into the top three.
        assert_eq!(
            order(&[('0', 0), ('B', 5), ('C', 5), ('D', 7), ('E', 5), ('A', 5)]),
            "DAECB"
        );
    }

    #[cfg(feature = "pq-devnet")]
    mod n3 {
        use alloy_primitives::U256;

        use super::*;
        use crate::v2::roster_gate::tie_break::{
            legacy_order, strict_order, tie_evidence, Candidate,
        };

        fn c(k: u8, cap: u64, propose_block: u64, owner: usize) -> Candidate {
            Candidate {
                address: Address::with_last_byte(k),
                cap: U256::from(cap),
                propose_block,
                control: identity(owner),
            }
        }

        fn names(v: &[Candidate]) -> Vec<u8> {
            v.iter().map(|c| c.address.0[19]).collect()
        }

        #[test]
        fn strict_order_is_cap_then_propose_block_then_address() {
            let v = [
                c(5, 5, 10, 0),
                c(4, 5, 10, 1),
                c(3, 7, 50, 2),
                c(2, 5, 9, 3),
                c(0, 9, 1, 0),
            ];
            // The zero address is a resigned hole and is dropped.
            assert_eq!(names(&strict_order(&v)), [3, 2, 4, 5]);
        }

        #[test]
        fn re_proposing_only_loses_priority_under_the_strict_order() {
            let before = [
                c(1, 5, 10, 0),
                c(2, 5, 11, 1),
                c(3, 5, 12, 1),
                c(4, 7, 13, 2),
                c(5, 5, 14, 1),
            ];
            assert_eq!(names(&legacy_order(&before)), [4, 5, 3, 2, 1]);
            assert_eq!(names(&strict_order(&before))[..3], [4, 1, 2]);
            // Candidate 1 resigns and proposes again at block 20.
            let after = [
                c(0, 0, 0, 0),
                c(2, 5, 11, 1),
                c(3, 5, 12, 1),
                c(4, 7, 13, 2),
                c(5, 5, 14, 1),
                c(1, 5, 20, 0),
            ];
            assert_eq!(names(&legacy_order(&after))[..3], [4, 1, 5]);
            assert_eq!(names(&strict_order(&after))[..3], [4, 2, 3]);
        }

        #[test]
        fn tie_evidence_reports_both_orders_and_never_hides_a_change() {
            let v = [
                c(1, 5, 10, 0),
                c(2, 5, 11, 1),
                c(3, 5, 12, 1),
                c(4, 7, 13, 2),
                c(5, 5, 14, 1),
            ];
            let e = tie_evidence(&v, 3);
            assert_eq!(e.tied_at_boundary, 4);
            assert_eq!(names_of(&e.legacy_seated), [4, 5, 3]);
            assert_eq!(names_of(&e.strict_seated), [4, 1, 2]);
            assert!(e.seated_set_changed);
            assert_eq!((e.legacy_largest_seats, e.strict_largest_seats), (2, 1));
            // Every candidate seated: no boundary, same set.
            let all = tie_evidence(&v, 5);
            assert_eq!((all.tied_at_boundary, all.seated_set_changed), (0, false));
            // Distinct caps: both orders agree.
            let distinct = [c(1, 9, 3, 0), c(2, 8, 2, 1), c(3, 7, 1, 2)];
            let d = tie_evidence(&distinct, 2);
            assert_eq!((d.tied_at_boundary, d.seated_set_changed), (1, false));
            assert_eq!(tie_evidence(&[], 3).tied_at_boundary, 0);
            assert_eq!(tie_evidence(&v, 0).strict_seated, Vec::<Address>::new());
        }

        fn names_of(v: &[Address]) -> Vec<u8> {
            v.iter().map(|a| a.0[19]).collect()
        }
    }
}
