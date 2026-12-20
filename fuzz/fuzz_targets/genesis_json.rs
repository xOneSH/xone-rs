//! Genesis JSON (`xone-chainspec` `genesis.rs`): key folding, `alloc`, the state root and the
//! header. The root depends only on `alloc`, an empty alloc is the empty trie, the header
//! carries the root, and the header round-trips through RLP. Nothing may panic.
#![no_main]
use alloy_primitives::{b256, Address, B256};
use libfuzzer_sys::fuzz_target;
use xone_chainspec::{Genesis, GenesisAccount};
use xone_primitives::Header;

/// keccak256 of the empty trie (`alloy_trie::EMPTY_ROOT_HASH`).
const EMPTY_ROOT: B256 = b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(g) = Genesis::from_json(s) {
        let root = g.state_root();
        if g.alloc.is_empty() {
            assert_eq!(root, EMPTY_ROOT);
        }
        // header fields are not part of the state root
        let mut other = g.clone();
        other.timestamp = other.timestamp.wrapping_add(1);
        other.gas_limit = other.gas_limit.wrapping_add(1);
        other.number = other.number.wrapping_add(1);
        other.coinbase = Address::repeat_byte(0xff);
        assert_eq!(other.state_root(), root);
        // empty accounts are kept, so a new address changes the root
        let extra = Address::repeat_byte(0x42);
        if !g.alloc.contains_key(&extra) {
            other.alloc.insert(extra, GenesisAccount::default());
            assert_ne!(other.state_root(), root);
        }
        if let Ok(h) = g.to_header(&xone_chainspec::apothem()) {
            assert_eq!(
                (h.state_root, h.number, h.timestamp),
                (root, g.number, g.timestamp)
            );
            // the header is canonical RLP: it decodes and re-encodes to the same bytes
            let rlp = alloy_rlp::encode(&h);
            let back =
                <Header as alloy_rlp::Decodable>::decode(&mut rlp.as_slice()).expect("decodes");
            assert_eq!(alloy_rlp::encode(&back), rlp);
        }
    }
});
