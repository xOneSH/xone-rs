//! xOneGo #711: an XDPoS chain with a chain id nobody listed must still get the
//! XDC header format. The format follows the XDPoS config, never the chain id.

use alloy_rlp::{decode_exact, encode};
use xone_chainspec::{apothem, load, Network};
use xone_primitives::Header;

#[test]
fn custom_chain_id_with_xdpos_config_has_the_same_genesis_header() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/generated/forks.json");
    let mut table: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    table["networks"]["apothem"]["chainId"] = "987654321".into();
    let custom = load(Network::Apothem, &table.to_string()).unwrap();
    assert_eq!(custom.chain_id, 987_654_321);
    // The network constants (Gap G2, geth `SetNetworkConstants`) follow the chain id: chain 51 has
    // cap 15 from `tipIncreaseMasternodes`; a custom id gets geth's custom-chain backfill, cap 108 and
    // `tipIncreaseMasternodes` at 0 (#1573, #1574). Everything else is equal.
    assert_eq!(apothem().xdpos.max_masternodes_v2, 15);
    assert_eq!(custom.xdpos.max_masternodes_v2, 108);
    assert_eq!(
        custom.tip_increase_masternodes,
        xone_chainspec::ForkBlock::At(0)
    );
    let mut want = apothem().xdpos;
    want.max_masternodes_v2 = custom.xdpos.max_masternodes_v2;
    assert_eq!(custom.xdpos, want);

    let genesis = Network::Apothem.genesis().unwrap();
    let header = genesis.to_header(&custom).unwrap();
    assert_eq!(header.hash(), apothem().genesis_hash);
    assert_eq!(decode_exact::<Header>(&encode(&header)).unwrap(), header);
}
