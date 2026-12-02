//! The historical balance patch of XDC mainnet (XinFinOrg/XDPoSChain v3.0.0-testnet-2
//! `core/state_processor_historical_bypass.go`, ported to the geth-XDC pin as XDC-HUNT-45).
//!
//! For 60 blocks from 9,073,579 to 9,147,459, canonical sets the balance of one sender to a fixed
//! amount of XDC just before it applies that sender's EVM transaction (`SetBalance`, not an add).
//! Canonical has no chain-id gate; the executor applies it under XDC rules.

use alloy_primitives::{address, Address, U256};

/// The last block with a patch (`maxHistoricalBalanceBypassBlock`).
pub const HISTORICAL_BALANCE_LAST_BLOCK: u64 = 9_147_459;

/// `(block, sender, balance in whole XDC)`, in canonical order.
const TABLE: [(u64, Address, u64); 60] = [
    (
        9073579,
        address!("5248bfb72fd4f234e062d3e9bb76f08643004fcd"),
        29410,
    ),
    (
        9147130,
        address!("5ac26105b35ea8935be382863a70281ec7a985e9"),
        23551,
    ),
    (
        9147195,
        address!("09c4f991a41e7ca0645d7dfbfee160b55e562ea4"),
        25821,
    ),
    (
        9147200,
        address!("b3157bbc5b401a45d6f60b106728bb82ebaa585b"),
        20051,
    ),
    (
        9147206,
        address!("741277a8952128d5c2ffe0550f5001e4c8247674"),
        23937,
    ),
    (
        9147212,
        address!("10ba49c1caa97d74b22b3e74493032b180cebe01"),
        27320,
    ),
    (
        9147217,
        address!("07048d51d9e6179578a6e3b9ee28cdc183b865e4"),
        29758,
    ),
    (
        9147223,
        address!("4b899001d73c7b4ec404a771d37d9be13b8983de"),
        26148,
    ),
    (
        9147229,
        address!("85cb320a9007f26b7652c19a2a65db1da2d0016f"),
        27216,
    ),
    (
        9147234,
        address!("06869dbd0e3a2ea37ddef832e20fa005c6f0ca39"),
        29449,
    ),
    (
        9147240,
        address!("82e48bc7e2c93d89125428578fb405947764ad7c"),
        28084,
    ),
    (
        9147246,
        address!("1f9a78534d61732367cbb43fc6c89266af67c989"),
        29287,
    ),
    (
        9147251,
        address!("7c3b1fa91df55ff7af0cad9e0399384dc5c6641b"),
        21574,
    ),
    (
        9147257,
        address!("5888dc1ceb0ff632713486b9418e59743af0fd20"),
        28836,
    ),
    (
        9147263,
        address!("a512fa1c735fc3cc635624d591dd9ea1ce339ca5"),
        25515,
    ),
    (
        9147268,
        address!("0832517654c7b7e36b1ef45d76de70326b09e2c7"),
        22873,
    ),
    (
        9147274,
        address!("ca14e3c4c78bafb60819a78ff6e6f0f709d2aea7"),
        24968,
    ),
    (
        9147279,
        address!("652ce195a23035114849f7642b0e06647d13e57a"),
        24091,
    ),
    (
        9147285,
        address!("29a79f00f16900999d61b6e171e44596af4fb5ae"),
        20790,
    ),
    (
        9147291,
        address!("f9fd1c2b0af0d91b0b6754e55639e3f8478dd04a"),
        23331,
    ),
    (
        9147296,
        address!("b835710c9901d5fe940ef1b99ed918902e293e35"),
        28273,
    ),
    (
        9147302,
        address!("04dd29ce5c253377a9a3796103ea0d9a9e514153"),
        29956,
    ),
    (
        9147308,
        address!("2b4b56846eaf05c1fd762b5e1ac802efd0ab871c"),
        24911,
    ),
    (
        9147314,
        address!("1d1f909f6600b23ce05004f5500ab98564717996"),
        25637,
    ),
    (
        9147319,
        address!("0dfdcebf80006dc9ab7aae8c216b51c6b6759e86"),
        26378,
    ),
    (
        9147325,
        address!("2b373890a28e5e46197fbc04f303bbfdd344056f"),
        21109,
    ),
    (
        9147330,
        address!("a8a3ef3dc5d8e36aee76f3671ec501ec31e28254"),
        22072,
    ),
    (
        9147336,
        address!("4f3d18136fe2b5665c29bdaf74591fc6625ef427"),
        21650,
    ),
    (
        9147342,
        address!("175d728b0e0f1facb5822a2e0c03bde93596e324"),
        21588,
    ),
    (
        9145281,
        address!("d575c2611984fcd79513b80ab94f59dc5bab4916"),
        28971,
    ),
    (
        9145315,
        address!("0579337873c97c4ba051310236ea847f5be41bc0"),
        28344,
    ),
    (
        9145341,
        address!("ed12a519cc15b286920fc15fd86106b3e6a16218"),
        24443,
    ),
    (
        9145367,
        address!("492d26d852a0a0a2982bb40ec86fe394488c419e"),
        26623,
    ),
    (
        9145386,
        address!("ce5c7635d02dc4e1d6b46c256cae6323be294a32"),
        28459,
    ),
    (
        9145414,
        address!("8b94db158b5e78a6c032c7e7c9423dec62c8b11c"),
        21803,
    ),
    (
        9145436,
        address!("0e7c48c085b6b0aa7ca6e4cbcc8b9a92dc270eb4"),
        21739,
    ),
    (
        9145463,
        address!("206e6508462033ef8425edc6c10789d241d49acb"),
        21883,
    ),
    (
        9145493,
        address!("7710e7b7682f26cb5a1202e1cff094fbf7777758"),
        28907,
    ),
    (
        9145519,
        address!("cb06f949313b46bbf53b8e6b2868a0c260ff9385"),
        28932,
    ),
    (
        9145549,
        address!("f884e43533f61dc2997c0e19a6eff33481920c00"),
        27780,
    ),
    (
        9147352,
        address!("8b635ef2e4c8fe21fc2bda027eb5f371d6aa2fc1"),
        23115,
    ),
    (
        9147357,
        address!("10f01a27cf9b29d02ce53497312b96037357a361"),
        22716,
    ),
    (
        9147363,
        address!("693dd49b0ed70f162d733cf20b6c43dc2a2b4d95"),
        20020,
    ),
    (
        9147369,
        address!("e0bec72d1c2a7a7fb0532cdfac44ebab9f6f41ee"),
        23071,
    ),
    (
        9147375,
        address!("c8793633a537938cb49cdbbffd45428f10e45b64"),
        24652,
    ),
    (
        9147380,
        address!("0d07a6cbbe9fa5c4f154e5623bfe47fb4d857d8e"),
        21907,
    ),
    (
        9147386,
        address!("d4080b289da95f70a586610c38268d8d4cf1e4c4"),
        22719,
    ),
    (
        9147392,
        address!("8bcfb0caf41f0aa1b548cae76dcdd02e33866a1b"),
        29062,
    ),
    (
        9147397,
        address!("abfef22b92366d3074676e77ea911ccaabfb64c1"),
        23110,
    ),
    (
        9147403,
        address!("cc4df7a32faf3efba32c9688def5ccf9fefe443d"),
        21397,
    ),
    (
        9147408,
        address!("7ec1e48a582475f5f2b7448a86c4ea7a26ea36f8"),
        23105,
    ),
    (
        9147414,
        address!("e3de67289080f63b0c2612844256a25bb99ac0ad"),
        29721,
    ),
    (
        9147420,
        address!("3ba623300cf9e48729039b3c9e0dee9b785d636e"),
        25917,
    ),
    (
        9147425,
        address!("402f2cfc9c8942f5e7a12c70c625d07a5d52fe29"),
        24712,
    ),
    (
        9147431,
        address!("d62358d42afbde095a4ca868581d85f9adcc3d61"),
        24449,
    ),
    (
        9147437,
        address!("3969f86acb733526cd61e3c6e3b4660589f32bc6"),
        29579,
    ),
    (
        9147442,
        address!("67615413d7cdadb2c435a946aec713a9a9794d39"),
        26333,
    ),
    (
        9147448,
        address!("fe685f43acc62f92ab01a8da80d76455d39d3cb3"),
        29825,
    ),
    (
        9147453,
        address!("3538a544021c07869c16b764424c5987409cba48"),
        22746,
    ),
    (
        9147459,
        address!("e187cf86c2274b1f16e8225a7da9a75aba4f1f5f"),
        23734,
    ),
];

/// The balance canonical gives `from` before its transaction in block `number`, if any.
pub fn historical_balance(number: u64, from: Address) -> Option<U256> {
    if number > HISTORICAL_BALANCE_LAST_BLOCK {
        return None;
    }
    TABLE
        .iter()
        .find(|(n, a, _)| *n == number && *a == from)
        .map(|(_, _, xdc)| U256::from(*xdc) * U256::from(10u64).pow(U256::from(18)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_patch_matches_only_its_block_and_sender() {
        let a = address!("5248bfb72fd4f234e062d3e9bb76f08643004fcd");
        assert_eq!(
            historical_balance(9_073_579, a),
            Some(U256::from(29_410u64) * U256::from(10u64).pow(U256::from(18)))
        );
        assert_eq!(historical_balance(9_073_580, a), None);
        assert_eq!(historical_balance(9_073_579, Address::ZERO), None);
        let last = address!("e187cf86c2274b1f16e8225a7da9a75aba4f1f5f");
        assert!(historical_balance(HISTORICAL_BALANCE_LAST_BLOCK, last).is_some());
        // one patch per block, as in canonical's map
        let mut blocks: Vec<u64> = TABLE.iter().map(|e| e.0).collect();
        blocks.sort_unstable();
        blocks.dedup();
        assert_eq!(blocks.len(), TABLE.len());
    }
}
