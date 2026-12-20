//! `pq-tx-type.md` section 3 step 3, the rules block admission and the txpool share: a
//! type `0x00`-`0x04` transaction from a registered (`hybrid`) account is invalid, and a type
//! `0x50` takes the 0x89 sign route only from a 0x88 candidate.

use alloy_primitives::Address;
use xone_evm::route::Route;
use xone_primitives::pq_tx::{entry_slot, PQ_REGISTRY_ADDRESS};
use xone_state::{system_contracts::validator_0x88, StateRead};

/// Whether a type `ty` transaction from `from` is refused, `state` being the parent of its block.
/// Only when `pq_tx` (the block's rules flag, which only a `pqTxBlock` row sets), `ty` is
/// classical and `from` has a non-zero registry entry. `sign_tx` is the 0x89 route: such a
/// transaction from a candidate of the 0x88 contract stays classical, since the signer has no PQ
/// path. From any other registered account it is refused, or a forged secp256k1 key alone would
/// burn the account's nonces with free sign transactions.
// shortcut: 0x88 candidates keep classical sign transactions instead of a PQ signing path.
pub fn refuses_classical<S: StateRead>(
    pq_tx: bool,
    sign_tx: bool,
    ty: u8,
    from: Address,
    state: &S,
) -> bool {
    pq_tx
        && ty <= 4
        && !state
            .storage(PQ_REGISTRY_ADDRESS, entry_slot(from))
            .is_zero()
        && !(sign_tx && validator_0x88::candidate_owner(state, from).is_some())
}

/// Whether a type `0x50` on `route` from `from` is refused, `state` being the parent of its block.
/// The routes that skip the EVM skip the signature check there: the XDCx empty route and the 0x90
/// randomize route are refused (the pool and geth `core/pq_tx.go` refuse them too), and the 0x89
/// sign route is taken only from a candidate of the 0x88 contract (the owner's 10 Dec 2026
/// decision: a masternode signs blocks with a hybrid sign transaction), whose signatures
/// [`crate::pq_devnet::sign_in_block`] checks. Any other registered account has no sign route.
pub fn refuses_pq_route<S: StateRead>(route: Route, from: Address, state: &S) -> bool {
    match route {
        Route::SignTx => validator_0x88::candidate_owner(state, from).is_none(),
        Route::XdcxEmpty | Route::RandomizeTx => true,
        Route::Evm => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{keccak256, U256};
    use xone_state::testkit::MemState;

    /// `validatorsState[a].owner` at 0x88: `keccak256(pad32(a) || pad32(1))`, written out here.
    fn candidate(s: MemState, a: Address) -> MemState {
        let mut b = [0u8; 64];
        b[12..32].copy_from_slice(a.as_slice());
        b[63] = 1;
        let owner = Address::with_last_byte(0xee);
        s.with_slot(
            Address::with_last_byte(0x88),
            keccak256(b),
            U256::from_be_slice(owner.as_slice()),
        )
    }

    #[test]
    fn classical_types_from_a_hybrid_account_are_refused_only_with_the_flag() {
        let (a, other) = (Address::with_last_byte(7), Address::with_last_byte(8));
        let reg = Address::left_padding_from(&[0x50, 0x50]);
        let s = MemState::default().with_slot(reg, entry_slot(a), U256::from(0x0201));
        for ty in 0..=4u8 {
            assert!(!refuses_classical(false, false, ty, a, &s));
            assert!(refuses_classical(true, false, ty, a, &s));
            assert!(!refuses_classical(true, false, ty, other, &s));
        }
        assert!(!refuses_classical(true, false, 0x50, a, &s));
    }

    /// F4: a registered account's sign transaction is refused unless it is a 0x88 candidate.
    #[test]
    fn a_sign_transaction_stays_classical_for_a_candidate_only() {
        let a = Address::with_last_byte(7);
        let reg = Address::left_padding_from(&[0x50, 0x50]);
        let s = MemState::default().with_slot(reg, entry_slot(a), U256::from(0x0201));
        assert!(refuses_classical(true, true, 0, a, &s));
        let s = candidate(s, a);
        assert!(!refuses_classical(true, true, 0, a, &s));
        // the candidate's other classical transactions are still refused
        assert!(refuses_classical(true, false, 0, a, &s));
    }

    /// A type 0x50 takes the 0x89 sign route from a 0x88 candidate only, never the XDCx route.
    #[test]
    fn a_pq_sign_transaction_is_taken_from_a_candidate_only() {
        let a = Address::with_last_byte(7);
        let s = MemState::default();
        assert!(refuses_pq_route(Route::SignTx, a, &s));
        assert!(!refuses_pq_route(Route::Evm, a, &s));
        assert!(refuses_pq_route(Route::RandomizeTx, a, &s));
        let s = candidate(s, a);
        assert!(!refuses_pq_route(Route::SignTx, a, &s));
        assert!(refuses_pq_route(Route::XdcxEmpty, a, &s));
        assert!(refuses_pq_route(Route::RandomizeTx, a, &s));
    }
}
