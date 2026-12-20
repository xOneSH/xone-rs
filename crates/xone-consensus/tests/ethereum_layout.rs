#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! a header that decodes in the Ethereum layout (short `extraData`, empty validators, validator
//! and penalties) is refused on a chain with XDC rules instead of skipping the XDPoS seal checks.

use xone_consensus::verify::{Context, HeaderError, HeaderVerifier};
use xone_primitives::Header;

#[test]
fn an_ethereum_layout_header_is_refused_on_an_xdc_chain() {
    let spec = xone_chainspec::apothem();
    assert!(!spec.ethereum_rules);
    let parent = Header {
        number: 99,
        ..Header::default()
    };
    let header = Header {
        number: 100,
        parent_hash: parent.hash(),
        extra_data: vec![0u8; 40].into(),
        layout: xone_primitives::HeaderLayout::Ethereum,
        ..Header::default()
    };
    let ctx = Context::V2(Default::default());
    let r = HeaderVerifier::new(&spec).verify(&header, &parent, u64::MAX, &ctx);
    assert!(matches!(r, Err(HeaderError::EthereumLayout(100))), "{r:?}");
}

#[test]
fn ethereum_layout_pre_merge_runs_the_pre_merge_rules_and_paris_runs_validate_header() {
    let spec = xone_chainspec::EthereumNetwork::Sepolia.spec().unwrap();
    assert!(spec.ethereum_rules);
    let mut parent = Header {
        number: 1,
        gas_limit: 30_000_000,
        gas_used: 15_000_000,
        base_fee: Some(alloy_primitives::U256::from(1_000_000_000u64)),
        ..Header::default()
    };
    parent.difficulty = alloy_primitives::U256::from(1);
    let mut pre_merge = Header {
        number: 2,
        parent_hash: parent.hash(),
        difficulty: alloy_primitives::U256::from(1),
        gas_limit: 30_000_000,
        timestamp: 13,
        base_fee: parent.base_fee,
        layout: xone_primitives::HeaderLayout::Ethereum,
        ..Header::default()
    };
    pre_merge.difficulty = xone_consensus::verify::calc_difficulty(&spec, &pre_merge, &parent);
    let ctx = Context::V2(Default::default());
    // A pre-Merge header skips the post-Merge rules (zero difficulty, empty ommers) but not the gas ones.
    let v = HeaderVerifier::new(&spec);
    assert_eq!(v.verify(&pre_merge, &parent, u64::MAX, &ctx), Ok(()));
    let low = Header {
        gas_limit: 4_999,
        ..pre_merge.clone()
    };
    assert!(v.verify(&low, &parent, u64::MAX, &ctx).is_err());
    // Paris (post-merge, pre-Shanghai): difficulty == 0 triggers validate_header even when is_shanghai_at is false.
    let paris_bad = Header {
        number: 2,
        parent_hash: parent.hash(),
        difficulty: alloy_primitives::U256::ZERO,
        gas_limit: 30_000_000,
        timestamp: 0,
        layout: xone_primitives::HeaderLayout::Ethereum,
        ..Header::default()
    };
    assert!(HeaderVerifier::new(&spec)
        .verify(&paris_bad, &parent, u64::MAX, &ctx)
        .is_err());
}
