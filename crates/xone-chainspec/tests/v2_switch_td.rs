#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! The pinned V2-switch total difficulty belongs to the built-in network it names.

use xone_chainspec::{apothem, mainnet, v2_total_difficulty, V2_SWITCH_TD};

#[test]
fn each_pinned_switch_td_matches_its_network() {
    for (spec, row) in [mainnet(), apothem()].iter().zip(V2_SWITCH_TD) {
        let (genesis, switch, _, td) = row;
        assert_eq!(spec.genesis_hash, genesis, "chain {}", spec.chain_id);
        assert_eq!(spec.xdpos.v2.as_ref().expect("v2").switch_block, switch);
        assert_eq!(v2_total_difficulty(genesis, switch), Some(td));
        // geth-XDC reported `td + 1` at `switch + 1` on both networks
        assert_eq!(v2_total_difficulty(genesis, switch + 1), Some(td + 1));
        assert_eq!(v2_total_difficulty(genesis, switch - 1), None);
    }
    assert_eq!(
        v2_total_difficulty(mainnet().genesis_hash, 80_370_001),
        Some(7_423_991_485)
    );
    assert_eq!(v2_total_difficulty(Default::default(), 90_000_000), None);
}
