//! Genesis JSON (`xone-chainspec` `genesis.rs`): key folding, `alloc`, the state root and the
//! header. The root is stable, the header carries it, and the header round-trips through RLP.
//! Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_chainspec::Genesis;
use xone_primitives::Header;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(g) = Genesis::from_json(s) {
        let root = g.state_root();
        assert_eq!(root, g.state_root());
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
