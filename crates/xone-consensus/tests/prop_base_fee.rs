//! Property (consensus): a post-London Ethereum header is accepted only with the EIP-1559 base
//! fee of its parent, computed without clamping. A parent base fee above u64::MAX has no valid
//! child (fixed earlier: the old code clamped it to u64::MAX and accepted
//! the child of the clamped value).
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::disallowed_types,
    reason = "test code: a panic is the failure signal; the LazyLock caches a test fixture"
)]

use alloy_primitives::{B256, U256};
use proptest::prelude::*;
use xone_chainspec::{ChainSpec, EthereumNetwork};
use xone_consensus::verify::{validate_header, HeaderError, EMPTY_OMMERS};
use xone_evm::basefee::eip1559_next_base_fee;
use xone_primitives::Header;

const OSAKA: u64 = 1_761_677_592; // Hoodi Osaka, before BPO1
const GAS_LIMIT: u64 = 30_000_000;

fn spec() -> &'static ChainSpec {
    static S: std::sync::LazyLock<ChainSpec> =
        std::sync::LazyLock::new(|| EthereumNetwork::Hoodi.spec().unwrap());
    &S
}

fn parent(base_fee: U256, gas_used: u64) -> Header {
    Header {
        number: 100,
        gas_limit: GAS_LIMIT,
        gas_used,
        timestamp: OSAKA + 100,
        base_fee: Some(base_fee),
        uncle_hash: EMPTY_OMMERS,
        layout: xone_primitives::HeaderLayout::Ethereum,
        // zero blob gas keeps the excess-blob-gas rule independent of the base fee
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        withdrawals_hash: Some(B256::with_last_byte(1)),
        parent_beacon_root: Some(B256::ZERO),
        requests_hash: Some(B256::with_last_byte(2)),
        ..Default::default()
    }
}

/// Parent base fees: half in u64, half above it (the class the clamp mishandled).
fn parent_fee() -> impl Strategy<Value = U256> {
    prop_oneof![
        any::<u64>().prop_map(U256::from),
        (any::<u64>(), 1u32..192)
            .prop_map(|(lo, shift)| (U256::from(1u8) << (63 + shift as usize)) | U256::from(lo)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn base_fee_is_accepted_iff_it_is_the_unclamped_next_fee(
        fee in parent_fee(),
        used in 0..=GAS_LIMIT,
        pick_clamped in any::<bool>(),
        other in any::<u64>(),
    ) {
        let p = parent(fee, used);
        let exact = u64::try_from(fee).ok().map(|b| eip1559_next_base_fee(b, used, GAS_LIMIT));
        // the clamped candidate is the value a saturating implementation would accept
        let clamped = eip1559_next_base_fee(u64::try_from(fee).unwrap_or(u64::MAX), used, GAS_LIMIT);
        let have = if pick_clamped { clamped } else { other };
        let child = Header {
            number: 101,
            timestamp: p.timestamp + 12,
            gas_used: 0,
            base_fee: Some(U256::from(have)),
            ..p.clone()
        };
        let r = validate_header(spec(), &child, &p);
        if exact == Some(have) {
            prop_assert_eq!(r, Ok(()));
        } else {
            prop_assert!(matches!(r, Err(HeaderError::InvalidBaseFee { .. })), "fee {} have {} -> {:?}", fee, have, r);
        }
    }
}
