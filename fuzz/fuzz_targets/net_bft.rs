//! BFT messages through the gossip filter, and discv4 packets. Never panics; an accepted BFT
//! message re-encodes to the input; each accepted message is delivered once.
#![no_main]
use libfuzzer_sys::fuzz_target;
#[path = "../../crates/xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use alloy_primitives::B512;
use bounded_canonical::assert_bounded_canonical;
use xone_net::bft_gossip::{Gossip, Receive};
use xone_net::eth::{codes, BftMessage};

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else {
        return;
    };
    let code = codes::VOTE + u64::from(sel % 3);
    // one message per body, canonical RLP only
    assert_bounded_canonical(
        |b| BftMessage::decode_body(code, b),
        |m: &BftMessage| m.encode_body(),
        |_| 1,
        1,
        body,
    );
    let peer = B512::repeat_byte(1);
    let mut g = Gossip::default();
    g.add_peer(peer);
    let first = g.receive(&peer, code, body);
    if matches!(first, Receive::Accepted { .. }) {
        assert_eq!(g.receive(&peer, code, body), Receive::Duplicate);
    }
    let _ = xone_net::discv4::decode(data);
});
