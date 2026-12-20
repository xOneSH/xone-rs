//! EIP-8369 VOPS profiles: which transactions a FOCIL inclusion list can enforce from a small
//! partial state. The classifier reads the transaction alone; [`keep`] adds the Profile 1 check against the sender's
//! account, for the list `engine_getInclusionListV1` offers when `--engine.vops-profiles` is on.
//!
//! Decision record: `docs/decisions/vops-profiles-focil-eligibility.md` (accepted, 13 Dec 2026). EIP-8369 is Informational and
//! Draft; its binding rules are left to a future Standards Track extension of EIP-7805, so nothing
//! here changes payload validity, block building order or execution. The Profile 2 verdict is a
//! candidate only: stateful eligibility and omission replay wait for EIP-8250, EIP-8272 and the
//! extension (see the record). The verify budget is a parameter, not a default.

use crate::focil::Sender;
use alloy_primitives::{Address, U256};
use xone_evm::frame::{
    FrameTx, Mode, APPROVE_EXECUTION, APPROVE_PAYMENT, APPROVE_SCOPE, ATOMIC_BATCH, EXPIRY_VERIFIER,
};

/// The VERIFY budget the EIP names as a placeholder (`MAX_VERIFY_GAS_PER_IL = 2**20`). Callers pass
/// their own cap; this is not a default of the node.
pub const EIP_PLACEHOLDER_VERIFY_GAS_PER_IL: u64 = 1 << 20;

/// Why a transaction is outside both profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outside {
    /// An EIP-4844 transaction, or a frame transaction that carries blob hashes.
    Blobs,
    /// A transaction type neither profile names.
    Type,
    /// A frame transaction with no recognized validation prefix.
    Prefix,
    /// An atomic-batch flag on a frame of the validation prefix.
    AtomicBatchInPrefix,
    /// A VERIFY frame after the validation prefix.
    VerifyAfterPrefix,
    /// The prefix's execution gas is above the candidate cap.
    VerifyBudget,
}

/// The verdict of [`classify`] and [`classify_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Legacy, EIP-2930, EIP-1559 or EIP-7702 transaction with no blobs: Profile 1.
    Profile1,
    /// A frame transaction whose shape fits Profile 2. Stateful eligibility is not decided here.
    Profile2Candidate,
    /// Neither profile.
    Outside(Outside),
}

impl Class {
    /// Whether the verdict is Profile 1 or a Profile 2 candidate.
    pub const fn eligible(self) -> bool {
        !matches!(self, Self::Outside(_))
    }
}

/// Classify a transaction that is not a frame transaction, from its type byte and blob hash count.
/// Type 6 (EIP-8141) goes through [`classify_frame`] and is [`Outside::Prefix`] here.
pub const fn classify(ty: u8, blob_hashes: usize) -> Class {
    if ty == 3 || blob_hashes > 0 {
        return Class::Outside(Outside::Blobs);
    }
    match ty {
        0 | 1 | 2 | 4 => Class::Profile1,
        6 => Class::Outside(Outside::Prefix),
        _ => Class::Outside(Outside::Type),
    }
}

/// Classify a frame transaction (EIP-8141, type 6). The recognized validation prefixes are the
/// ones the public mempool recognizes: leading proof frames, an optional expiry VERIFY, an optional
/// deploy frame, then `self_verify` (one VERIFY on the sender approving payment and execution) or
/// `only_verify` followed by `pay` (execution on the sender, payment on a payer). The prefix has no atomic
/// batch, no VERIFY frame follows it, and its execution gas stays within `verify_gas_cap`.
pub fn classify_frame(f: &FrameTx, verify_gas_cap: u64) -> Class {
    if !f.blob_hashes.is_empty() {
        return Class::Outside(Outside::Blobs);
    }
    let frames = &f.frames;
    let mut i = frames.iter().take_while(|x| x.mode == Mode::Proof).count();
    if frames
        .get(i)
        .is_some_and(|x| x.mode == Mode::Verify && x.to == Some(EXPIRY_VERIFIER))
    {
        i += 1;
    }
    if frames
        .get(i)
        .is_some_and(|x| x.mode == Mode::Default && x.flags == 0)
    {
        i += 1;
    }
    let on_sender = |k: usize, flags: u8| {
        frames.get(k).is_some_and(|x| {
            x.mode == Mode::Verify && x.flags & APPROVE_SCOPE == flags && f.target(x) == f.sender
        })
    };
    let len = if on_sender(i, APPROVE_SCOPE) {
        i + 1
    } else if on_sender(i, APPROVE_EXECUTION)
        && frames
            .get(i + 1)
            .is_some_and(|x| x.mode == Mode::Verify && x.flags & APPROVE_SCOPE == APPROVE_PAYMENT)
    {
        i + 2
    } else {
        return Class::Outside(Outside::Prefix);
    };
    if frames[..len].iter().any(|x| x.flags & ATOMIC_BATCH != 0) {
        return Class::Outside(Outside::AtomicBatchInPrefix);
    }
    if frames[len..].iter().any(|x| x.mode == Mode::Verify) {
        return Class::Outside(Outside::VerifyAfterPrefix);
    }
    let gas = frames[..len]
        .iter()
        .fold(0u64, |a, x| a.saturating_add(x.execution_gas));
    if gas > verify_gas_cap {
        return Class::Outside(Outside::VerifyBudget);
    }
    Class::Profile2Candidate
}

/// The sender address a frame transaction names (for callers that group by sender).
pub const fn frame_sender(f: &FrameTx) -> Address {
    f.sender
}

/// What [`keep`] reads of a pool transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub ty: u8,
    pub blob_hashes: usize,
    pub nonce: u64,
    /// `gas * fee cap + value`: what the sender must hold.
    pub cost: U256,
    pub fee_cap: U256,
}

/// Whether the node offers a pool transaction in its inclusion list when the VOPS profiles are on:
/// it is Profile 1 by [`classify`] and the sender, as the node's own state at the head holds
/// it, has the transaction's nonce, holds its cost, has no code other than an EIP-7702 delegation,
/// and the fee cap covers the head's base fee (the next block's can differ, so this is the
/// pool's own admission test, not a guarantee). A sender the state does not hold is not offered.
/// It only removes entries from the offered list; a frame transaction is never listed (EIP-7805
/// step 2), so the Profile 2 verdict does not add any.
pub fn keep(c: &Candidate, sender: Option<Sender>, head_base_fee: Option<U256>) -> bool {
    if classify(c.ty, c.blob_hashes) != Class::Profile1 {
        return false;
    }
    let Some(s) = sender else {
        return false;
    };
    !s.has_code
        && s.nonce == c.nonce
        && s.balance >= c.cost
        && head_base_fee.is_none_or(|b| c.fee_cap >= b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, B256, U256};
    use xone_evm::frame::{Frame, Profile};

    const SENDER: Address = Address::with_last_byte(0xa1);
    const PAYER: Address = Address::with_last_byte(0xb2);

    fn frame(mode: Mode, flags: u8, to: Option<Address>, gas: u64) -> Frame {
        Frame {
            mode,
            flags,
            to,
            execution_gas: gas,
            state_gas: 0,
            value: U256::ZERO,
            data: Bytes::new(),
        }
    }

    fn tx(frames: Vec<Frame>) -> FrameTx {
        FrameTx {
            chain_id: 1,
            profile: Profile::Hegota0,
            nonce_keys: Vec::new(),
            nonce_seq: 0,
            sender: SENDER,
            frames,
            max_fee: Bytes::new(),
            max_priority_fee: Bytes::new(),
            blob_hashes: Vec::new(),
        }
    }

    fn self_verify() -> Frame {
        frame(Mode::Verify, APPROVE_SCOPE, None, 50_000)
    }

    fn call() -> Frame {
        frame(Mode::Sender, 0, Some(PAYER), 21_000)
    }

    const CAP: u64 = EIP_PLACEHOLDER_VERIFY_GAS_PER_IL;

    #[test]
    fn the_four_plain_types_are_profile_1() {
        for ty in [0u8, 1, 2, 4] {
            assert_eq!(classify(ty, 0), Class::Profile1, "type {ty}");
        }
    }

    #[test]
    fn an_eip_4844_transaction_is_outside_both_profiles() {
        assert_eq!(classify(3, 0), Class::Outside(Outside::Blobs));
        assert_eq!(classify(3, 2), Class::Outside(Outside::Blobs));
        assert_eq!(classify(2, 1), Class::Outside(Outside::Blobs));
    }

    #[test]
    fn an_unknown_type_is_outside_and_a_frame_type_needs_its_shape() {
        assert_eq!(classify(0x7e, 0), Class::Outside(Outside::Type));
        assert_eq!(classify(6, 0), Class::Outside(Outside::Prefix));
        assert!(!classify(0x7e, 0).eligible());
        assert!(classify(2, 0).eligible());
    }

    #[test]
    fn self_verify_then_a_call_is_a_profile_2_candidate() {
        let f = tx(vec![self_verify(), call()]);
        assert_eq!(classify_frame(&f, CAP), Class::Profile2Candidate);
    }

    #[test]
    fn only_verify_then_pay_is_a_candidate() {
        let f = tx(vec![
            frame(Mode::Verify, APPROVE_EXECUTION, None, 30_000),
            frame(Mode::Verify, APPROVE_PAYMENT, Some(PAYER), 30_000),
            call(),
        ]);
        assert_eq!(classify_frame(&f, CAP), Class::Profile2Candidate);
    }

    #[test]
    fn proofs_an_expiry_verify_and_a_deploy_frame_may_lead() {
        let f = tx(vec![
            frame(Mode::Proof, 0, None, 10_000),
            frame(Mode::Verify, 0, Some(EXPIRY_VERIFIER), 5_000),
            frame(Mode::Default, 0, Some(PAYER), 20_000),
            self_verify(),
            call(),
        ]);
        assert_eq!(classify_frame(&f, CAP), Class::Profile2Candidate);
    }

    #[test]
    fn a_frame_transaction_with_blob_hashes_is_outside() {
        let mut f = tx(vec![self_verify(), call()]);
        f.blob_hashes.push(B256::repeat_byte(1));
        assert_eq!(classify_frame(&f, CAP), Class::Outside(Outside::Blobs));
    }

    #[test]
    fn no_recognized_prefix_is_outside() {
        assert_eq!(
            classify_frame(&tx(vec![call()]), CAP),
            Class::Outside(Outside::Prefix)
        );
        assert_eq!(
            classify_frame(&tx(Vec::new()), CAP),
            Class::Outside(Outside::Prefix)
        );
        // A verify frame that targets another account is not a self_verify.
        let other = frame(Mode::Verify, APPROVE_SCOPE, Some(PAYER), 10_000);
        assert_eq!(
            classify_frame(&tx(vec![other, call()]), CAP),
            Class::Outside(Outside::Prefix)
        );
        // Execution approval without the payment frame.
        let half = frame(Mode::Verify, APPROVE_EXECUTION, None, 10_000);
        assert_eq!(
            classify_frame(&tx(vec![half, call()]), CAP),
            Class::Outside(Outside::Prefix)
        );
    }

    #[test]
    fn an_atomic_batch_in_the_prefix_is_outside_but_in_the_body_is_fine() {
        let mut batch = self_verify();
        batch.flags |= ATOMIC_BATCH;
        assert_eq!(
            classify_frame(&tx(vec![batch, call()]), CAP),
            Class::Outside(Outside::AtomicBatchInPrefix)
        );
        let mut body = call();
        body.flags |= ATOMIC_BATCH;
        assert_eq!(
            classify_frame(&tx(vec![self_verify(), body]), CAP),
            Class::Profile2Candidate
        );
    }

    #[test]
    fn a_verify_frame_after_the_prefix_is_outside() {
        let late = frame(Mode::Verify, 0, Some(PAYER), 1_000);
        assert_eq!(
            classify_frame(&tx(vec![self_verify(), call(), late]), CAP),
            Class::Outside(Outside::VerifyAfterPrefix)
        );
    }

    #[test]
    fn the_verify_budget_is_a_parameter() {
        let f = tx(vec![self_verify(), call()]);
        assert_eq!(classify_frame(&f, 50_000), Class::Profile2Candidate);
        assert_eq!(
            classify_frame(&f, 49_999),
            Class::Outside(Outside::VerifyBudget)
        );
        // The call frame's gas is not part of the prefix budget.
        assert_eq!(classify_frame(&f, 50_000), Class::Profile2Candidate);
    }

    #[test]
    fn frame_sender_names_the_sender() {
        assert_eq!(frame_sender(&tx(vec![self_verify()])), SENDER);
    }

    fn cand() -> Candidate {
        Candidate {
            ty: 2,
            blob_hashes: 0,
            nonce: 5,
            cost: U256::from(1_000),
            fee_cap: U256::from(10),
        }
    }

    const HOLDER: Sender = Sender {
        nonce: 5,
        balance: U256::from_limbs([1_000, 0, 0, 0]),
        has_code: false,
    };

    #[test]
    fn keep_takes_a_funded_sender_with_the_right_nonce() {
        assert!(keep(&cand(), Some(HOLDER), Some(U256::from(10))));
        assert!(keep(&cand(), Some(HOLDER), None));
    }

    #[test]
    fn keep_refuses_a_wrong_nonce_a_short_balance_code_or_an_unknown_sender() {
        let c = cand();
        let nonce = Sender { nonce: 4, ..HOLDER };
        assert!(!keep(&c, Some(nonce), None));
        let poor = Sender {
            balance: U256::from(999),
            ..HOLDER
        };
        assert!(!keep(&c, Some(poor), None));
        let code = Sender {
            has_code: true,
            ..HOLDER
        };
        assert!(!keep(&c, Some(code), None));
        assert!(!keep(&c, None, None));
    }

    #[test]
    fn keep_refuses_a_fee_cap_under_the_head_base_fee() {
        assert!(!keep(&cand(), Some(HOLDER), Some(U256::from(11))));
    }

    #[test]
    fn keep_refuses_blob_frame_and_unknown_types_whatever_the_sender() {
        for ty in [3u8, 6, 0x50, 0x7e] {
            let c = Candidate { ty, ..cand() };
            assert!(!keep(&c, Some(HOLDER), None), "type {ty}");
        }
        let blobs = Candidate {
            blob_hashes: 1,
            ..cand()
        };
        assert!(!keep(&blobs, Some(HOLDER), None));
    }

    /// With the key off the list is what `focil::build` gives; with it on, only entries
    /// [`keep`] refuses are missing, and the order of the rest does not change.
    #[test]
    fn the_filter_only_removes_entries_and_keeps_the_order() {
        use alloy_primitives::Bytes;
        // byte 0: sender, byte 1: nonce, byte 2: fee cap
        let pending = vec![
            Bytes::from(vec![1u8, 5, 30]),
            Bytes::from(vec![2u8, 9, 20]),
            Bytes::from(vec![3u8, 5, 10]),
        ];
        let sender = |a: u8| match a {
            1 | 3 => Some(HOLDER),
            _ => Some(Sender { nonce: 5, ..HOLDER }),
        };
        let fee_and_skip = |vops: bool| {
            move |r: &[u8]| {
                let c = Candidate {
                    nonce: u64::from(r[1]),
                    fee_cap: U256::from(r[2]),
                    ..cand()
                };
                let skip = vops && !keep(&c, sender(r[0]), Some(U256::from(1)));
                Some((u128::from(r[2]), skip))
            }
        };
        let off = crate::focil::build(pending.clone(), fee_and_skip(false));
        let on = crate::focil::build(pending.clone(), fee_and_skip(true));
        assert_eq!(off.len(), 3, "off: nothing is dropped");
        // sender 2 holds nonce 5 but the entry has nonce 9
        assert_eq!(on, vec![pending[0].clone(), pending[2].clone()]);
        assert_eq!(on[0], off[0]);
    }
}
