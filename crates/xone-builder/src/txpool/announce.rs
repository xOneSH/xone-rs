//! Fetch scheduling from EIP-8077 announcements (ethereum/EIPs `EIPS/eip-8077.md` at
//! `1db69122ac55228c6c88995b260fded00ea6b90b`) as pure functions: whether an announced
//! `(type, source, nonce)` is worth a `GetPooledTransactions`, and whether a fetched transaction
//! matches what was announced. The caller owns the state reads and the peers.
//!
//! The announced source and nonce are untrusted until the transaction is fetched. A skipped hash
//! is only not fetched from this announcement; nothing is penalised for it.

use alloy_primitives::Address;

/// geth `AccountQueue` (the pool's default `account_queue`, 64): an announced nonce more than
/// this far above the pending nonce of its source would wait in the queue past the per-account
/// cap, so it is not fetched.
pub const MAX_NONCE_AHEAD: u64 = 64;

/// The highest transaction type whose announced nonce is an account nonce: 0x00 (legacy) to
/// 0x04 (EIP-7702).
const LAST_ACCOUNT_NONCE_TYPE: u8 = 0x04;

/// Whether the announced nonce of a transaction of type `ty` may be compared with the account
/// nonce of its source. True for types 0x00-0x04 only. EIP-8077: a receiver MUST NOT compare the
/// nonce of an EIP-8141 frame transaction (type 6) with the account nonce of its source (under
/// EIP-8250 it may be a keyed nonce sequence, far below or far above it), so a frame transaction
/// is never skipped on its nonce. Any other type is not judged either.
pub fn compares_account_nonce(ty: u8) -> bool {
    ty <= LAST_ACCOUNT_NONCE_TYPE
}

/// Why an announced hash is not fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The nonce is below the account nonce of the source: the transaction can never be included.
    Stale,
    /// The nonce is more than [`MAX_NONCE_AHEAD`] above the pending nonce of the source.
    TooFarAhead,
}

/// The fetch decision for one announced hash of type `ty` with nonce `nonce`, given the account
/// nonce of its source at the head (`account_nonce`) and the next nonce with the executable pool
/// transactions applied (`pending_nonce`). `None` means fetch. Only types 0x00-0x04 are judged
/// ([`compares_account_nonce`]).
pub fn skip(ty: u8, nonce: u64, account_nonce: u64, pending_nonce: u64) -> Option<Skip> {
    if !compares_account_nonce(ty) {
        return None;
    }
    if nonce < account_nonce {
        return Some(Skip::Stale);
    }
    if nonce
        > pending_nonce
            .max(account_nonce)
            .saturating_add(MAX_NONCE_AHEAD)
    {
        return Some(Skip::TooFarAhead);
    }
    None
}

/// The pending-transaction identity an announcement may be matched on before the fetch, or
/// `None` when it has none and only the hash identifies it. EIP-8077: `<txsource, txnonce>` MUST
/// NOT be used as the identity of a frame transaction (type 6); under EIP-8250 that identity is
/// `<sender, nonce_keys, nonce_seq>`, which the announcement does not carry.
pub fn announced_identity(ty: u8, source: Address, nonce: u64) -> Option<(Address, u64)> {
    compares_account_nonce(ty).then_some((source, nonce))
}

/// EIP-8077 "Security Considerations": a fetched transaction whose source or nonce differs from
/// the announced ones is a protocol violation by the announcer. `fetched` is
/// [`super::propagate::announced_origin`] of the delivered transaction.
pub fn origin_mismatch(announced: (Address, u64), fetched: (Address, u64)) -> bool {
    announced != fetched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_legacy_to_setcode_nonce_below_the_account_nonce_is_stale() {
        for ty in 0x00..=0x04u8 {
            assert_eq!(skip(ty, 4, 5, 5), Some(Skip::Stale), "type {ty}");
            assert_eq!(skip(ty, 5, 5, 5), None, "type {ty}");
        }
    }

    #[test]
    fn a_nonce_far_above_the_pending_nonce_is_not_fetched() {
        assert_eq!(skip(2, 10 + MAX_NONCE_AHEAD, 3, 10), None);
        assert_eq!(
            skip(2, 11 + MAX_NONCE_AHEAD, 3, 10),
            Some(Skip::TooFarAhead)
        );
        // a pending nonce below the account nonce never narrows the window
        assert_eq!(skip(2, 7 + MAX_NONCE_AHEAD, 7, 0), None);
        assert_eq!(skip(2, u64::MAX, u64::MAX - 1, u64::MAX), None);
    }

    #[test]
    fn a_frame_transaction_nonce_is_never_compared_with_the_account_nonce() {
        // far below and far above the account nonce: both fetched
        assert_eq!(skip(0x06, 0, 1_000, 1_000), None);
        assert_eq!(skip(0x06, u64::MAX, 0, 0), None);
        assert!(!compares_account_nonce(0x06));
        assert!(announced_identity(0x06, Address::repeat_byte(1), 7).is_none());
        assert_eq!(
            announced_identity(0x02, Address::repeat_byte(1), 7),
            Some((Address::repeat_byte(1), 7))
        );
    }

    #[test]
    fn a_fetched_source_or_nonce_unlike_the_announced_one_is_a_mismatch() {
        let a = (Address::repeat_byte(0xaa), 3);
        assert!(!origin_mismatch(a, a));
        assert!(origin_mismatch(a, (Address::repeat_byte(0xbb), 3)));
        assert!(origin_mismatch(a, (Address::repeat_byte(0xaa), 4)));
    }
}
