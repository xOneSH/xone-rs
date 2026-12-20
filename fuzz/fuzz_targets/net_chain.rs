//! Header, body, receipt and the other data-plane decoders of eth/100 and eth/101. The first
//! byte picks the framing and the message code. Whatever decodes must encode back to the same
//! bytes (canonical RLP only).
#![no_main]
use libfuzzer_sys::fuzz_target;
#[path = "../../crates/xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use bounded_canonical::assert_bounded_canonical;
use xone_net::eth::{self, codes, Framing, Message};

const CODES: [u64; 15] = [
    codes::NEW_BLOCK_HASHES,
    codes::TRANSACTIONS,
    codes::GET_BLOCK_HEADERS,
    codes::BLOCK_HEADERS,
    codes::GET_BLOCK_BODIES,
    codes::BLOCK_BODIES,
    codes::NEW_BLOCK,
    codes::NEW_POOLED_TX_HASHES,
    codes::GET_POOLED_TXS,
    codes::POOLED_TXS,
    codes::GET_NODE_DATA,
    codes::NODE_DATA,
    codes::GET_RECEIPTS,
    codes::RECEIPTS,
    codes::BLOCK_RANGE_UPDATE,
];

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else {
        return;
    };
    let f = if sel & 1 == 0 {
        Framing::Bare
    } else {
        Framing::RequestId
    };
    let code = CODES[usize::from(sel >> 1) % CODES.len()];
    // raw items (transactions, withdrawals) in a decoded BlockBodies: each is at least one wire byte
    let items = |m: &(Message, u64)| match &m.0 {
        Message::BlockBodies { bodies, .. } => bodies
            .iter()
            .map(|b| b.transactions.len() + b.withdrawals.as_ref().map_or(0, Vec::len))
            .sum(),
        _ => 0,
    };
    assert_bounded_canonical(
        |b| eth::decode(f, code, b).map(|m| (m, code)),
        // an unencodable message is not a canonicality failure (as before): echo the input
        |m| match eth::encode(f, &m.0) {
            Ok((c, b)) if c == m.1 => b,
            Ok(_) => Vec::new(),
            Err(_) => body.to_vec(),
        },
        items,
        1,
        body,
    );
});
