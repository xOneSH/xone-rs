//! Wide-balance routing guard for a 256-bit engine (wide-balance option D).
//!
//! geth-XDC allows balances up to 2^264-1 ([`xone_primitives::WideBalance`]). An engine whose
//! balance is a `U256` (evm2 1.0.0) saturates a credit at 2^256-1 in `transfer` and wraps it in
//! `create` and `add_balance`; it also checks affordability on the low part only. Option D keeps
//! such an engine exact without patching it: it may commit a transaction only when this guard
//! accepts it, and every other transaction is re-run on the revm path (`WideJournal`).
//!
//! The guard accepts a transaction when all three checks pass, in this order:
//!
//! 1. No loaded account is wide at the start of the transaction ([`WideTrigger::WideAccount`]).
//! 2. Headroom: the tx-start balances of all loaded accounts sum to at most 2^256-1
//!    ([`WideTrigger::Headroom`]).
//! 3. Conservation: the end balances plus the burned amount equal the tx-start sum, in 512-bit
//!    arithmetic ([`WideTrigger::Conservation`]).
//!
//! Why check 2 is the one that makes it exact. Inside one transaction native value only moves
//! between loaded accounts or is destroyed; nothing mints it (block rewards are applied outside
//! the transaction, with wide arithmetic). So at every step, in every frame, reverted or not, each
//! balance is at most the tx-start sum S. With S <= 2^256-1 no credit can saturate or wrap, every
//! balance fits, and geth's `GetBalance` (the value mod 2^256) equals the true value. A 256-bit
//! engine then computes exactly what geth-XDC computes. Check 3 does not add exactness on its
//! own: an overflow inside a frame that later reverts leaves the end state conserved but can
//! change what BALANCE returned (`tests/wide_guard.rs`, `conservation_alone_misses_*`). It
//! guards the premise of check 2 (no mint) and the completeness of the loaded set.
//!
//! The loaded set must be every account the engine loaded during the transaction, including
//! accounts loaded only inside reverted frames, each with its balance at the start of the
//! transaction. evm2's `PendingState` (`Tracked::original`) and `State::loaded_accounts` (which
//! survive `rollback`) give exactly that. The set of changed accounts is not enough: an account
//! credited and then reverted is unchanged at the end (`changed_only_set_misses_*` in the tests).
//!
//! This module has no engine dependency, so it can be proved before the evm2 backend exists.

use alloy_primitives::{Address, U256, U512};

/// Why a transaction may not be committed from the 256-bit engine and must be re-run on revm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WideTrigger {
    /// A loaded account held 2^256 or more at the start of the transaction.
    WideAccount(Address),
    /// The tx-start balances of the loaded accounts sum to 2^256 or more, so some credit could
    /// have reached 2^256.
    Headroom,
    /// End balances plus the burn differ from the tx-start sum: a saturated or wrapped credit, a
    /// mint, or a loaded account missing from the set.
    Conservation,
}

impl WideTrigger {
    /// A short name of the reason, for counts.
    pub fn name(&self) -> &'static str {
        match self {
            Self::WideAccount(_) => "wide account",
            Self::Headroom => "headroom",
            Self::Conservation => "conservation",
        }
    }
}

/// One account the engine loaded during the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Touched {
    pub address: Address,
    /// Balance at the start of the transaction, as the engine loaded it. For a wide account this
    /// is the low part; check 1 rejects it before the value is used.
    pub start: U256,
    /// Balance at the end of the transaction, as the engine left it.
    pub end: U256,
}

/// 2^256: the first balance a `U256` engine cannot hold.
fn narrow_limit() -> U512 {
    U512::from(1u8) << 256
}

fn wide(v: U256) -> U512 {
    U512::from_limbs_slice(v.as_limbs())
}

/// Sum of the tx-start balances in 512-bit arithmetic. 2^256 accounts of 2^256-1 would be
/// needed to overflow it.
pub fn start_sum(touched: &[Touched]) -> U512 {
    touched.iter().fold(U512::ZERO, |s, t| s + wide(t.start))
}

/// Check 1: the first loaded account that is wide at the start of the transaction.
pub fn wide_account(
    touched: &[Touched],
    is_wide: impl Fn(&Address) -> bool,
) -> Result<(), WideTrigger> {
    match touched.iter().find(|t| is_wide(&t.address)) {
        Some(t) => Err(WideTrigger::WideAccount(t.address)),
        None => Ok(()),
    }
}

/// Check 2: every balance stays below 2^256 at every step if the tx-start sum does.
pub fn headroom(touched: &[Touched]) -> Result<(), WideTrigger> {
    if start_sum(touched) < narrow_limit() {
        Ok(())
    } else {
        Err(WideTrigger::Headroom)
    }
}

/// Check 3: `sum(end) + burned == sum(start)`. `burned` is all value the transaction destroyed:
/// a burned base fee or blob fee (XDC burns none, see `fees`) and the balance of an account that
/// self-destructed to itself where the fork destroys it. An unknown burn makes this check fail,
/// which only costs a revm re-run.
pub fn conservation(touched: &[Touched], burned: U256) -> Result<(), WideTrigger> {
    let end = touched.iter().fold(U512::ZERO, |s, t| s + wide(t.end));
    if end + wide(burned) == start_sum(touched) {
        Ok(())
    } else {
        Err(WideTrigger::Conservation)
    }
}

/// The routing decision: `Ok` commits the 256-bit engine's result, `Err` re-runs on revm.
/// `is_wide` answers whether an address holds 2^256 or more at the start of the transaction
/// (the block's wide set; empty on every chain but Apothem).
pub fn route(
    touched: &[Touched],
    is_wide: impl Fn(&Address) -> bool,
    burned: U256,
) -> Result<(), WideTrigger> {
    route_with_mint(touched, is_wide, burned, U256::ZERO)
}

/// [`route`] for a transaction that also credits value it did not take from a loaded account:
/// the fee of a TRC21 token call, which the token issuer pays at the end of the block, outside
/// the transaction. That credit lands at settlement, after every frame, so the bound of check 2
/// becomes `sum(start) + minted` and check 3 `sum(end) + burned == sum(start) + minted`.
pub fn route_with_mint(
    touched: &[Touched],
    is_wide: impl Fn(&Address) -> bool,
    burned: U256,
    minted: U256,
) -> Result<(), WideTrigger> {
    wide_account(touched, is_wide)?;
    let start = start_sum(touched) + wide(minted);
    if start >= narrow_limit() {
        return Err(WideTrigger::Headroom);
    }
    let end = touched.iter().fold(U512::ZERO, |s, t| s + wide(t.end));
    if end + wide(burned) == start {
        Ok(())
    } else {
        Err(WideTrigger::Conservation)
    }
}

/// Block-level fallback for a block engine that runs a whole block on the 256-bit engine: the
/// first transaction the guard flags makes the block re-execute on revm from the parent state
/// (the block boundary is a committed state, so no state handoff inside the block is needed).
/// The engine feeds each transaction's decision in block order; [`BlockGuard::flagged`] is the
/// reason to drop the block's 256-bit result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockGuard {
    flagged: Option<WideFallback>,
    checked: usize,
}

/// The transaction of a block that sends the block back to revm, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WideFallback {
    pub index: usize,
    pub trigger: WideTrigger,
}

impl BlockGuard {
    /// Records transaction `index`'s decision; `Err` on the first flagged transaction, when the
    /// engine should stop the block and re-run it on revm.
    pub fn record(
        &mut self,
        index: usize,
        decision: Result<(), WideTrigger>,
    ) -> Result<(), WideFallback> {
        self.checked += 1;
        if let Some(f) = &self.flagged {
            return Err(f.clone());
        }
        match decision {
            Ok(()) => Ok(()),
            Err(trigger) => {
                let f = WideFallback { index, trigger };
                self.flagged = Some(f.clone());
                Err(f)
            }
        }
    }

    /// The first flagged transaction, if any.
    pub fn flagged(&self) -> Option<&WideFallback> {
        self.flagged.as_ref()
    }

    /// Transactions recorded so far.
    pub fn checked(&self) -> usize {
        self.checked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(n: u8, start: U256, end: U256) -> Touched {
        Touched {
            address: Address::with_last_byte(n),
            start,
            end,
        }
    }

    #[test]
    fn headroom_boundary_is_two_to_the_256() {
        let max = U256::MAX;
        assert_eq!(headroom(&[t(1, max, max)]), Ok(()));
        assert_eq!(
            headroom(&[t(1, max, max), t(2, U256::from(1), U256::from(1))]),
            Err(WideTrigger::Headroom)
        );
        let half = U256::from(1) << 255;
        assert_eq!(
            headroom(&[t(1, half, half), t(2, half - U256::from(1), U256::ZERO)]),
            Ok(())
        );
        assert_eq!(
            headroom(&[t(1, half, half), t(2, half, half)]),
            Err(WideTrigger::Headroom)
        );
        assert_eq!(headroom(&[]), Ok(()));
    }

    #[test]
    fn conservation_counts_the_burn() {
        let v = U256::from(1000);
        let rows = [t(1, v, U256::from(400)), t(2, U256::ZERO, U256::from(500))];
        assert_eq!(conservation(&rows, U256::from(100)), Ok(()));
        assert_eq!(
            conservation(&rows, U256::ZERO),
            Err(WideTrigger::Conservation)
        );
        let mint = [t(1, v, v), t(2, U256::ZERO, U256::from(1))];
        assert_eq!(
            conservation(&mint, U256::ZERO),
            Err(WideTrigger::Conservation)
        );
    }

    #[test]
    fn route_reports_the_wide_account_first() {
        let a = Address::with_last_byte(7);
        let rows = [t(7, U256::from(5), U256::from(5))];
        assert_eq!(
            route(&rows, |x| *x == a, U256::ZERO),
            Err(WideTrigger::WideAccount(a))
        );
        assert_eq!(route(&rows, |_| false, U256::ZERO), Ok(()));
    }

    #[test]
    fn a_mint_counts_in_headroom_and_conservation() {
        let max = U256::MAX;
        // a coinbase at 2^256-1 credited a token fee it was not paid from a loaded account
        let rows = [t(1, max - U256::from(5), max)];
        assert_eq!(
            route_with_mint(&rows, |_| false, U256::ZERO, U256::from(5)),
            Ok(())
        );
        assert_eq!(
            route_with_mint(&rows, |_| false, U256::ZERO, U256::from(6)),
            Err(WideTrigger::Headroom)
        );
        assert_eq!(
            route(&rows, |_| false, U256::ZERO),
            Err(WideTrigger::Conservation)
        );
    }

    #[test]
    fn the_block_guard_keeps_the_first_flag() {
        let mut g = BlockGuard::default();
        assert_eq!(g.record(0, Ok(())), Ok(()));
        let first = WideFallback {
            index: 1,
            trigger: WideTrigger::Headroom,
        };
        assert_eq!(g.record(1, Err(WideTrigger::Headroom)), Err(first.clone()));
        assert_eq!(g.record(2, Ok(())), Err(first.clone()));
        assert_eq!((g.flagged(), g.checked()), (Some(&first), 3));
    }
}
