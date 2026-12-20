//! Lab model of the proposed PQ readiness gate at the hybrid epoch switch
//! (`docs/pq/apothem-activation.md` section 3). Pure functions, no node state. The node does not
//! implement this; the model only fixes the outcome of each case so that vectors can pin it.
//!
//! Inputs: the gap-snapshot pool, a lab registry (address -> PQ vote-key algorithm id and
//! `valid_from_epoch`), the masternode count of the previous epoch, the penalties and the max.
//!
//! Registered members are counted in the pool, before penalties and before the max cut. So a
//! registered member that is penalised, or that falls beyond the max, still counts toward the
//! minimum. Only the registry decides the count.
//!
//! The result is `Deferred` (the node uses today's `calc` for this switch and checks again at the
//! next one) or `Hybrid` (unregistered members are removed from the pool, then
//! `xone_consensus::v2::masternodes::calc` runs unchanged). Unregistered members are not added to
//! the penalties.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use alloy_primitives::Address;
use xone_consensus::v2::masternodes::calc;

/// A registered PQ vote key: the algorithm id and the first epoch in which it counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub alg: u16,
    pub valid_from_epoch: u64,
}

/// Lab registry: address -> registration.
pub type Registry = BTreeMap<Address, Registration>;

/// The minimum rule: `max(floor, ceil(num / den x previous count))`.
///
/// The default is the issue's proposal, 4 and 2/3. It is "proposed, owner to pick": the value is
/// an owner decision and nothing here chooses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinRule {
    pub floor: usize,
    pub num: usize,
    pub den: usize,
}

impl Default for MinRule {
    /// max(4, ceil(2/3 x previous count)): proposed, owner to pick.
    fn default() -> Self {
        Self {
            floor: 4,
            num: 2,
            den: 3,
        }
    }
}

impl MinRule {
    /// Registered members needed, given the masternode count of the previous epoch.
    pub fn required(&self, prev_count: usize) -> usize {
        let scaled = prev_count
            .saturating_mul(self.num)
            .div_ceil(self.den.max(1));
        self.floor.max(scaled)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Too few registered: today's `calc(pool, penalties, max)` applies, and the check repeats at
    /// the next epoch switch.
    Deferred {
        registered: usize,
        required: usize,
        fallback: Vec<Address>,
    },
    /// The next set, and the members removed for having no registered key (not penalised).
    Hybrid {
        set: Vec<Address>,
        dropped: Vec<Address>,
    },
}

/// Is `a` registered and valid at `epoch` (the epoch whose switch block is being built)?
pub fn registered_at(registry: &Registry, a: &Address, epoch: u64) -> Option<Registration> {
    registry
        .get(a)
        .copied()
        .filter(|r| r.valid_from_epoch <= epoch)
}

/// The gate at the epoch switch for `epoch`.
pub fn evaluate(
    pool: &[Address],
    registry: &Registry,
    epoch: u64,
    prev_count: usize,
    penalties: &[Address],
    max: usize,
    rule: &MinRule,
) -> Outcome {
    let registered = pool
        .iter()
        .filter(|a| registered_at(registry, a, epoch).is_some())
        .count();
    let required = rule.required(prev_count);
    if registered < required {
        return Outcome::Deferred {
            registered,
            required,
            fallback: calc(pool, penalties, max),
        };
    }
    let (kept, dropped): (Vec<Address>, Vec<Address>) = pool
        .iter()
        .partition(|a| registered_at(registry, a, epoch).is_some());
    Outcome::Hybrid {
        set: calc(&kept, penalties, max),
        dropped,
    }
}

/// Text of the proposed `pq-status` table, built from the model. Lab rendering only.
pub fn render_status(
    pool: &[Address],
    registry: &Registry,
    epoch: u64,
    prev_count: usize,
    rule: &MinRule,
) -> String {
    let mut out = String::from(
        "candidate                                   registered  alg     valid_from_epoch\n",
    );
    let mut registered = 0usize;
    for a in pool {
        match registry.get(a) {
            Some(r) => {
                if r.valid_from_epoch <= epoch {
                    registered += 1;
                }
                let _ = writeln!(
                    out,
                    "{a:#x}  yes         {:#06x}  {}",
                    r.alg, r.valid_from_epoch
                );
            }
            None => {
                let _ = writeln!(out, "{a:#x}  no          -       -");
            }
        }
    }
    let required = rule.required(prev_count);
    let verdict = if registered >= required {
        format!("hybrid starts at epoch {epoch}")
    } else {
        format!("hybrid deferred, check repeats at epoch {}", epoch + 1)
    };
    let _ = writeln!(
        out,
        "minimum: {required} needed (proposed, owner to pick), {registered} registered -> {verdict}"
    );
    out
}
