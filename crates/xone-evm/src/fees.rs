//! Who is paid the transaction fee, and how much.
//!
//! geth `core/state_transition.go:881-930`, for a transaction that ran in the EVM:
//!
//! * a special transaction (to 0x89 or 0x90) credits nothing (`:881`);
//! * up to and including block `TIPTRC21Fee` (the owner rule is strictly after it, `:900`, the
//!   `EffectiveTIPTRC21FeeBlock` comparison `> 0`) the block's author receives
//!   `gasUsed * (gasPrice - baseFee)`; the base fee is subtracted only when the header has one;
//! * after it the owner of the author's masternode, read from the validator contract 0x88 in the
//!   state at the start of the block (`core/state_processor.go:96-105`; the read is
//!   `xone_state::system_contracts::validator_0x88::candidate_owner`, a crate this one does not
//!   depend on), receives the full
//!   `gasUsed * gasPrice`. With no registered owner nothing is credited: the fee does not fall back
//!   to the author (`:900-912`). The base fee is not subtracted, so none of the fee is burned.
//!
//! The author is the recovered signer of the seal for V1 (the header's coinbase is zero) and for V2
//! (geth `engine.Author`, used for `Context.Coinbase` in `core/evm.go`): [`block_author`].

use crate::{route::is_special_tx, spec::XdcRules};
use alloy_primitives::{Address, U256};
use xone_chainspec::ChainSpec;
use xone_primitives::{Header, SealError};

/// The creator of a block, which geth uses as the EVM coinbase: the seal signer of a V1 header, the
/// `validator` signature signer of a V2 header (above the V2 switch block).
pub fn block_author(spec: &ChainSpec, h: &Header) -> Result<Address, SealError> {
    // Public Ethereum headers have no XDPoS seal; the coinbase is the author.
    if h.is_ethereum_layout() {
        return Ok(h.coinbase);
    }
    let switch = spec.xdpos.v2.as_ref().map_or(u64::MAX, |v| v.switch_block);
    if h.number > switch {
        // Stage 4: a proposer seal is the canonical hybrid encoding whose ECDSA half recovers to
        // the registered PQ signer, and header verification refuses a header whose coinbase is not
        // that signer. The author is the coinbase, so a half that does not recover is not an
        // error here and every caller names the same author.
        #[cfg(feature = "pq-devnet")]
        if spec.pq_devnet()
            && spec.pq_migration_stage(h.number) == xone_chainspec::PqMigrationStage::Stage4PurePq
            && hybrid_pq_id(spec)
                .and_then(xone_primitives::hybrid_signature_len)
                .is_some_and(|len| h.validator.len() == len)
        {
            return Ok(h.coinbase);
        }
        #[cfg(feature = "pq-devnet")]
        if let Some(a) = hybrid_seal_author(spec, h) {
            return a;
        }
        // Stage 4: a seal may be the PQ signature alone, with no ECDSA half to recover. The PQ
        // signature names its signer only against the registered keys, which header verification
        // checks; it also refuses a header whose coinbase is not that signer, so the coinbase is
        // the author
        #[cfg(feature = "pq-devnet")]
        if stage4_pq_only_seal(spec, h) {
            return Ok(h.coinbase);
        }
        // lab only: a profile seal (ECDSA then PQ) is signed over the profile intent, which needs
        // the round, epoch and gap; header verification recovers it (`v2::profile::seal_signer`)
        // and refuses a header whose coinbase is not that signer, so the coinbase is the author
        #[cfg(feature = "pq-profiles-lab")]
        if spec.pq_profile().is_some() {
            return Ok(h.coinbase);
        }
        spec.v2_signer(h)
    } else {
        h.v1_signer()
    }
}

/// Devnet only: bytes of a hybrid V2 seal, ECDSA (65) then ML-DSA-65 (3,309).
#[cfg(feature = "pq-devnet")]
pub const HYBRID_SEAL: usize = xone_primitives::CLASSICAL_SIG + 3_309;

/// The PQ id of the hybrid half of consensus on the chain of `spec`, the one mapping that
/// consensus (`v2::hybrid::pq_id` and the readiness gate of xone-consensus), `M'` and the block
/// author's recovery share: ML-DSA-65 (`0x0002`), or ML-DSA-87 (`0x0003`) when the policy row names
/// `ecdsa+mldsa87`. `None` for any other id ([`ChainSpec::pq_consensus_id`]): no hybrid signature
/// and no vote key counts on such a chain.
pub fn hybrid_pq_id(spec: &ChainSpec) -> Option<u16> {
    match spec.pq_consensus_id() {
        id @ (0x0002 | 0x0003) => Some(id),
        _ => None,
    }
}

/// The id read in place of [`hybrid_pq_id`] on a chain whose pair has none: no scheme has id 0, so
/// no key size, signature size or `M'` of a real scheme matches it.
pub const NO_PQ_ID: u16 = 0;

/// Devnet only: `M'` of `payload` in `domain` on the chain of `spec`, the bytes both halves
/// of a hybrid signature sign (`v2::hybrid::message` of xone-consensus is this function). The PQ
/// id is the chain's consensus pair ([`ChainSpec::pq_consensus_id`]): ML-DSA-65 (`0x0002`) unless
/// the policy row names `ecdsa+mldsa87` (`0x0003`).
#[cfg(feature = "pq-devnet")]
pub fn hybrid_message(
    spec: &ChainSpec,
    domain: xone_primitives::Domain,
    payload: &[u8],
) -> Vec<u8> {
    hybrid_message_for(
        spec,
        domain,
        hybrid_pq_id(spec).unwrap_or(NO_PQ_ID),
        payload,
    )
}

/// Devnet only: [`hybrid_message`] with the PQ id `pq_id` in `M'`, so a signature of one PQ
/// family never verifies as another (the SLH-DSA backup signs with id 4).
#[cfg(feature = "pq-devnet")]
pub fn hybrid_message_for(
    spec: &ChainSpec,
    domain: xone_primitives::Domain,
    pq_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tag = domain.tag().as_bytes();
    let mut pre = vec![u8::try_from(tag.len()).unwrap_or(u8::MAX)];
    pre.extend_from_slice(tag);
    pre.extend_from_slice(&spec.chain_id.to_be_bytes());
    pre.extend_from_slice(spec.genesis_hash.as_slice());
    pre.extend_from_slice(payload);
    xone_primitives::hybrid_message(
        domain,
        xone_primitives::AlgorithmId::Secp256k1Keccak.id(),
        pq_id,
        &pre,
    )
}

/// Devnet only: the author of a V2 header with a hybrid seal (`SealV2`), from its ECDSA half
/// over `keccak256(M')`. `None` (today's recovery) unless the chain spec sets `pq_devnet` and the
/// seal has the hybrid length. The ML-DSA half is checked by header verification, not here: this
/// only names the author, as the classical path does.
#[cfg(feature = "pq-devnet")]
fn hybrid_seal_author(spec: &ChainSpec, h: &Header) -> Option<Result<Address, SealError>> {
    // the seal length of the chain's pair: HYBRID_SEAL, or 65 + 4,627 for `ecdsa+mldsa87`; none
    // for a pair with no hybrid id
    let len = hybrid_pq_id(spec).and_then(xone_primitives::hybrid_signature_len);
    if !spec.pq_devnet() || Some(h.validator.len()) != len {
        return None;
    }
    let m = hybrid_message(
        spec,
        xone_primitives::Domain::SealV2,
        spec.v2_sig_hash(h).as_slice(),
    );
    Some(xone_primitives::signer_cache::recover(
        &alloy_primitives::keccak256(&m),
        &h.validator[..xone_primitives::CLASSICAL_SIG],
    ))
}

/// Devnet only: whether `h` is a V2 header of v0.5 Stage 4 whose seal is the PQ signature alone,
/// the hybrid seal length of the chain's pair less its 65-byte ECDSA half.
#[cfg(feature = "pq-devnet")]
fn stage4_pq_only_seal(spec: &ChainSpec, h: &Header) -> bool {
    spec.pq_devnet()
        && spec.pq_migration_stage(h.number) == xone_chainspec::PqMigrationStage::Stage4PurePq
        && hybrid_pq_id(spec)
            .and_then(xone_primitives::hybrid_signature_len)
            .is_some_and(|len| h.validator.len() + xone_primitives::CLASSICAL_SIG == len)
}

/// The fee credit of one transaction: who receives what, or `None` for no credit.
/// `price` is the effective gas price (`msg.GasPrice`), `base_fee` the header's base fee (zero
/// when the header has none), `gas_used` the receipt's gas.
pub fn credit(
    rules: &XdcRules,
    to: Option<Address>,
    author: Address,
    owner: Option<Address>,
    price: u128,
    base_fee: u128,
    gas_used: u64,
) -> Option<(Address, U256)> {
    if is_special_tx(to) {
        return None;
    }
    let (who, per_gas) = if rules.fee_to_owner {
        (owner?, price)
    } else {
        let header_base_fee = if rules.header_has_basefee {
            base_fee
        } else {
            0
        };
        (author, price.saturating_sub(header_base_fee))
    };
    Some((who, U256::from(per_gas) * U256::from(gas_used)))
}

/// geth `params.TRC21GasPriceForBlock` (`params/xdc_trc21.go:39-50`): the gas price of a transaction
/// to a registered TRC21 token, which replaces the transaction's own. The Gas2500x tier is the base
/// fee of that tier (`XDCBaseFeeForBlock`, `params/xdc_gas.go:36-42`), from `Gas50xBlock` 12.5 gwei
/// (`common.GasPrice50x`), strictly after `TIPTRC21Fee` 0.25 gwei (`common.TRC21GasPrice`), else
/// 2500 wei (`common.TRC21GasPriceBefore`), `common/types.go:132-134`.
pub fn trc21_gas_price(spec: &ChainSpec, number: u64) -> u128 {
    use xone_chainspec::ForkBlock;
    if spec.gas2500x.is_active(number) {
        u128::from(crate::basefee::XDC_BASE_FEE * crate::basefee::GAS_2500X_MULTIPLIER)
    } else if spec.effective.gas50x.is_active(number) {
        GAS_PRICE_50X
    } else if matches!(spec.effective.tip_trc21_fee, ForkBlock::At(b) if number > b) {
        TRC21_GAS_PRICE
    } else {
        TRC21_GAS_PRICE_BEFORE
    }
}

/// geth-XDC `common.GasPrice50x`: 12.5 gwei.
const GAS_PRICE_50X: u128 = 12_500_000_000;
/// geth-XDC `common.TRC21GasPrice`: 0.25 gwei.
const TRC21_GAS_PRICE: u128 = 250_000_000;
/// geth-XDC `common.TRC21GasPriceBefore`: 2500 wei.
const TRC21_GAS_PRICE_BEFORE: u128 = 2500;

#[cfg(test)]
mod tests {
    use super::*;
    use xone_chainspec::Network;

    /// The tiers of `TRC21GasPriceForBlock` on Apothem: strictly after `TIPTRC21Fee`, from
    /// `Gas50xBlock`, from `Gas2500xBlock`.
    #[test]
    fn trc21_gas_price_tiers() {
        let s = Network::Apothem.spec();
        for (n, want) in [
            (23_779_191, 2_500),
            (23_779_192, 250_000_000),
            (56_828_699, 250_000_000),
            (56_828_700, 12_500_000_000),
            (83_599_999, 12_500_000_000),
            (83_600_000, 625_000_000_000),
        ] {
            assert_eq!(trc21_gas_price(&s, n), want, "block {n}");
        }
    }
    /// Stage 4 of a devnet chain: `block_author` names the coinbase of a header sealed with the
    /// PQ signature alone, and the PQ-only seal length is still refused before Stage 4.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn stage4_pq_only_seal_author_is_the_coinbase() {
        use alloy_primitives::Bytes;
        use xone_chainspec::{ForkBlock, PqMigrationStage};

        let mut s = Network::Qnet.spec();
        s.set_pq_devnet(true);
        let switch = s.xdpos.v2.as_ref().map_or(0, |v| v.switch_block);
        s.pq_v05_stage1_block = ForkBlock::At(1);
        s.pq_v05_stage2_block = ForkBlock::At(1);
        s.pq_v05_stage3_block = ForkBlock::At(1);
        s.pq_v05_stage4_block = ForkBlock::At(100);
        let pq_only = hybrid_pq_id(&s)
            .and_then(xone_primitives::hybrid_signature_len)
            .map_or(0, |len| len - xone_primitives::CLASSICAL_SIG);
        assert!(pq_only > 0);
        let coinbase = Address::repeat_byte(0x42);
        let header = |number: u64, len: usize| Header {
            number,
            coinbase,
            validator: Bytes::from(vec![0u8; len]),
            ..Header::default()
        };
        let at4 = switch.max(100) + 1;
        assert_eq!(s.pq_migration_stage(at4), PqMigrationStage::Stage4PurePq);
        assert_eq!(block_author(&s, &header(at4, pq_only)), Ok(coinbase));
        // another wrong length is still refused in Stage 4
        assert!(block_author(&s, &header(at4, pq_only - 1)).is_err());
        assert!(block_author(&s, &header(at4, pq_only + 1)).is_err());
        // before Stage 4 the PQ-only length is not a seal
        let before = 2;
        assert!(before < 100);
        assert_ne!(s.pq_migration_stage(before), PqMigrationStage::Stage4PurePq);
        assert!(block_author(&s, &header(before, pq_only)).is_err());
    }

    /// hunt H36: in Stage 4 the ECDSA half of a hybrid-length seal is not verified by header
    /// verification (`pure_pq_signer` skips it), but `block_author` recovers the author from it.
    /// The secure rule: the author is the verified coinbase, as for the PQ-only form.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn hunt_h36_stage4_hybrid_seal_author_ignores_unverified_ecdsa_half() {
        use alloy_primitives::Bytes;
        use xone_chainspec::{ForkBlock, PqMigrationStage};

        let mut s = Network::Qnet.spec();
        s.set_pq_devnet(true);
        let switch = s.xdpos.v2.as_ref().map_or(0, |v| v.switch_block);
        s.pq_v05_stage1_block = ForkBlock::At(1);
        s.pq_v05_stage2_block = ForkBlock::At(1);
        s.pq_v05_stage3_block = ForkBlock::At(1);
        s.pq_v05_stage4_block = ForkBlock::At(100);
        let len = hybrid_pq_id(&s)
            .and_then(xone_primitives::hybrid_signature_len)
            .unwrap();
        let coinbase = Address::repeat_byte(0x42);
        let at4 = switch.max(100) + 1;
        assert_eq!(s.pq_migration_stage(at4), PqMigrationStage::Stage4PurePq);
        let with_half = |half: [u8; 65]| {
            let mut v = vec![0u8; len];
            v[..65].copy_from_slice(&half);
            Header {
                number: at4,
                coinbase,
                validator: Bytes::from(v),
                ..Header::default()
            }
        };
        let pq_only = Header {
            number: at4,
            coinbase,
            validator: Bytes::from(vec![0u8; len - xone_primitives::CLASSICAL_SIG]),
            ..Header::default()
        };
        let a_pq = block_author(&s, &pq_only);
        // zero half: unrecoverable
        let a_zero = block_author(&s, &with_half([0u8; 65]));
        // r=0x11.., s=0x22.., v=0: recovers to some other address
        let mut other = [0x11u8; 65];
        other[32..64].copy_from_slice(&[0x22u8; 32]);
        other[64] = 0;
        let a_other = block_author(&s, &with_half(other));
        assert_eq!(a_pq, Ok(coinbase));
        assert_eq!(
            a_other,
            Ok(coinbase),
            "fee author must not come from an unverified ECDSA half"
        );
        assert_eq!(
            a_zero,
            Ok(coinbase),
            "fee author must not come from an unverified ECDSA half"
        );
    }
}
