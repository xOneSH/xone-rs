#![allow(
    clippy::expect_used,
    clippy::disallowed_types,
    reason = "test code: a panic is the failure signal; the LazyLock caches a test fixture"
)]
//! Property: the pre-Merge Ethereum difficulty of `calc_difficulty` equals an inline model of
//! ethereum/execution-specs `calculate_block_difficulty`. The model keeps the mainnet
//! fork heights in one table and the bomb delay per era; it shares no code with `verify::eth_header`.
//! Generated: parent difficulty, seconds since the parent, a block number across every pre-Merge era,
//! and whether the parent has ommers.

use alloy_primitives::{B256, U256};
use proptest::prelude::*;
use xone_chainspec::EthereumNetwork;
use xone_consensus::verify::{calc_difficulty, EMPTY_OMMERS};
use xone_primitives::Header;

/// (first block, bomb delay) of each rule from Byzantium on; the glacier forks are mainnet heights.
const BOMB: [(u64, u64); 6] = [
    (4_370_000, 3_000_000),
    (7_280_000, 5_000_000),
    (9_200_000, 9_000_000),
    (12_965_000, 9_700_000),
    (13_773_000, 10_700_000),
    (15_050_000, 11_400_000),
];

static SPEC: std::sync::LazyLock<xone_chainspec::ChainSpec> =
    std::sync::LazyLock::new(|| EthereumNetwork::Mainnet.spec().expect("mainnet spec"));

fn model(parent: i128, dt: i128, number: i128, ommers: bool) -> i128 {
    let delay = BOMB
        .iter()
        .rev()
        .find(|(b, _)| number >= i128::from(*b))
        .map_or(0, |(_, d)| i128::from(*d));
    let base = if number >= 4_370_000 {
        parent + parent / 2048 * (if ommers { 2 } else { 1 } - dt / 9).max(-99)
    } else if number >= 1_150_000 {
        parent + parent / 2048 * (1 - dt / 10).max(-99)
    } else if dt < 13 {
        parent + parent / 2048
    } else {
        parent - parent / 2048
    };
    let period = (number - delay) / 100_000;
    let bomb = if period > 1 { 1i128 << (period - 2) } else { 0 };
    (base + bomb).max(131_072)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]
    #[test]
    fn pre_merge_difficulty_equals_reference(
        parent in 131_072u64..(1u64 << 60),
        dt in 1u64..400,
        number in 1u64..15_500_000,
        ommers in any::<bool>(),
    ) {
        let p = Header {
            number: number - 1,
            timestamp: 1_000,
            difficulty: U256::from(parent),
            uncle_hash: if ommers { B256::ZERO } else { EMPTY_OMMERS },
            ..Default::default()
        };
        let h = Header { number, timestamp: 1_000 + dt, ..Default::default() };
        let want = model(i128::from(parent), i128::from(dt), i128::from(number), ommers);
        prop_assert_eq!(calc_difficulty(&SPEC, &h, &p), U256::from(want));
    }
}
