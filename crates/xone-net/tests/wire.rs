#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Byte-exact check of every eth/100, eth/101, base p2p and discv4 message against
//! `conformance/vectors/net/vectors.json`, which `conformance/vectors/net/oracle/run.sh` prints
//! from the pinned geth-XDC types. Offline. Non-canonical RLP is rejected.

use alloy_primitives::{Bytes, B256, B512, U256};
use alloy_rlp::Decodable;
use serde_json::Value;
use xone_net::eth::{
    self, codes, v100, v101, BftMessage, BlockAnnounce, Framing, GetHeaders, Message, Origin, Raw,
    Status62,
};
use xone_net::rlpx::{Cap, DisconnectReason, Hello};
use xone_primitives::{BlockInfo, Header, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../conformance/vectors/net/vectors.json"
    ))
    .unwrap()
}

fn vec_bytes(name: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(vectors()[name].as_str().unwrap()).unwrap()
}

/// `common.Hash{b, 0xaa, 0xbb}` in the oracle.
fn h(b: u8) -> B256 {
    let mut x = [0u8; 32];
    x[..3].copy_from_slice(&[b, 0xaa, 0xbb]);
    B256::from(x)
}

fn sig() -> Bytes {
    (0..65u8).collect::<Vec<_>>().into()
}

fn info() -> BlockInfo {
    BlockInfo {
        hash: h(1),
        round: 7,
        number: 1234,
    }
}

fn header() -> Header {
    Header {
        parent_hash: h(10),
        uncle_hash: alloy_primitives::b256!(
            "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
        ),
        coinbase: alloy_primitives::Address::from_slice(&{
            let mut a = [0u8; 20];
            a[..2].copy_from_slice(&[0x11, 0x22]);
            a
        }),
        state_root: h(11),
        tx_root: h(12),
        receipt_root: h(13),
        bloom: {
            let mut b = [0u8; 256];
            b[..3].copy_from_slice(&[1, 2, 3]);
            b.into()
        },
        difficulty: U256::from(1),
        number: 1234,
        gas_limit: 420_000_000,
        gas_used: 21_000,
        timestamp: 1_700_000_000,
        extra_data: Bytes::from_static(&[2, 0xc0]),
        validators: Bytes::from_static(&[0xaa, 0xbb]),
        validator: sig(),
        ..Default::default()
    }
}

/// Every eth vector: name, framing, code. `decode` then `encode` must give the oracle's bytes.
const ETH: &[(&str, Framing, u64)] = &[
    ("status62", Framing::Bare, codes::STATUS),
    ("status62", Framing::RequestId, codes::STATUS),
    ("status62_td_wide", Framing::Bare, codes::STATUS),
    ("new_block_hashes", Framing::Bare, codes::NEW_BLOCK_HASHES),
    (
        "new_block_hashes",
        Framing::RequestId,
        codes::NEW_BLOCK_HASHES,
    ),
    ("transactions", Framing::Bare, codes::TRANSACTIONS),
    ("transactions", Framing::RequestId, codes::TRANSACTIONS),
    ("get_headers_bare", Framing::Bare, codes::GET_BLOCK_HEADERS),
    (
        "get_headers_rid",
        Framing::RequestId,
        codes::GET_BLOCK_HEADERS,
    ),
    (
        "get_headers_hash_rid",
        Framing::RequestId,
        codes::GET_BLOCK_HEADERS,
    ),
    ("block_headers_bare", Framing::Bare, codes::BLOCK_HEADERS),
    (
        "block_headers_rid",
        Framing::RequestId,
        codes::BLOCK_HEADERS,
    ),
    ("get_bodies_bare", Framing::Bare, codes::GET_BLOCK_BODIES),
    (
        "get_bodies_rid",
        Framing::RequestId,
        codes::GET_BLOCK_BODIES,
    ),
    ("block_bodies_bare", Framing::Bare, codes::BLOCK_BODIES),
    ("block_bodies_rid", Framing::RequestId, codes::BLOCK_BODIES),
    ("new_block", Framing::Bare, codes::NEW_BLOCK),
    ("new_block", Framing::RequestId, codes::NEW_BLOCK),
    ("get_receipts_bare", Framing::Bare, codes::GET_RECEIPTS),
    ("get_receipts_rid", Framing::RequestId, codes::GET_RECEIPTS),
    ("receipts_bare", Framing::Bare, codes::RECEIPTS),
    ("receipts_rid", Framing::RequestId, codes::RECEIPTS),
    ("vote", Framing::Bare, codes::VOTE),
    ("vote", Framing::RequestId, codes::VOTE),
    ("timeout", Framing::Bare, codes::TIMEOUT),
    ("timeout", Framing::RequestId, codes::TIMEOUT),
    ("sync_info", Framing::Bare, codes::SYNC_INFO),
    ("sync_info", Framing::RequestId, codes::SYNC_INFO),
];

#[test]
fn every_message_round_trips_byte_exact() {
    for &(name, f, code) in ETH {
        let want = vec_bytes(name);
        let msg = eth::decode(f, code, &want).unwrap_or_else(|e| panic!("{name} {f:?}: {e}"));
        assert_eq!(msg.code(), code, "{name}");
        let (c, got) = eth::encode(f, &msg).unwrap();
        assert_eq!(
            (c, got),
            (code, want),
            "{name} {f:?}: re-encode differs from geth"
        );
    }
}

#[test]
fn versions_use_their_framing() {
    // 100 reads and writes the bare shape, 101 the request-id shape: same module API.
    let bare = vec_bytes("get_headers_bare");
    let rid = vec_bytes("get_headers_rid");
    let q = GetHeaders {
        origin: Origin::Number(0),
        amount: 1,
        skip: 0,
        reverse: false,
    };
    assert_eq!(
        v100::decode(codes::GET_BLOCK_HEADERS, &bare).unwrap(),
        Message::GetBlockHeaders {
            id: None,
            query: q.clone()
        }
    );
    assert_eq!(
        v101::decode(codes::GET_BLOCK_HEADERS, &rid).unwrap(),
        Message::GetBlockHeaders {
            id: Some(0x1122334455),
            query: q.clone()
        }
    );
    assert_eq!(
        v101::encode(&v101::decode(codes::GET_BLOCK_HEADERS, &rid).unwrap())
            .unwrap()
            .1,
        rid
    );
    // wrong framing for the version fails instead of guessing
    assert!(v100::decode(codes::GET_BLOCK_HEADERS, &rid).is_err());
    assert!(v101::decode(codes::GET_BLOCK_HEADERS, &bare).is_err());
    let with_id = Message::GetBlockHeaders {
        id: Some(1),
        query: q.clone(),
    };
    let without = Message::GetBlockHeaders { id: None, query: q };
    assert!(v100::encode(&with_id).is_err() && v101::encode(&without).is_err());
    assert_eq!((v100::VERSION, v101::VERSION), (100, 101));
}

#[test]
fn typed_values_equal_oracle_bytes() {
    let want = |n: &str| vec_bytes(n);
    let s = Status62 {
        version: 101,
        network_id: 5551,
        td: U256::from(1),
        head: h(2),
        genesis: h(3),
    };
    assert_eq!(alloy_rlp::encode(&s), want("status62"));
    assert_eq!(
        alloy_rlp::encode(vec![
            BlockAnnounce {
                hash: h(1),
                number: 5
            },
            BlockAnnounce {
                hash: h(2),
                number: 6
            }
        ]),
        want("new_block_hashes")
    );
    let hdrs = vec![header(), header()];
    assert_eq!(alloy_rlp::encode(&hdrs), want("block_headers_bare"));
    assert_eq!(
        eth::decode(
            Framing::RequestId,
            codes::BLOCK_HEADERS,
            &want("block_headers_rid")
        )
        .unwrap(),
        Message::BlockHeaders {
            id: Some(7),
            headers: hdrs
        }
    );
    // hash origin, skip and reverse
    assert_eq!(
        eth::decode(
            Framing::RequestId,
            codes::GET_BLOCK_HEADERS,
            &want("get_headers_hash_rid")
        )
        .unwrap(),
        Message::GetBlockHeaders {
            id: Some(1),
            query: GetHeaders {
                origin: Origin::Hash(h(4)),
                amount: 192,
                skip: 3,
                reverse: true
            }
        }
    );
    assert_eq!(
        eth::decode(
            Framing::Bare,
            codes::GET_BLOCK_BODIES,
            &want("get_bodies_bare")
        )
        .unwrap(),
        Message::GetBlockBodies {
            id: None,
            hashes: vec![h(1), h(2)]
        }
    );
    assert_eq!(
        eth::decode(
            Framing::RequestId,
            codes::GET_RECEIPTS,
            &want("get_receipts_rid")
        )
        .unwrap(),
        Message::GetReceipts {
            id: Some(10),
            first_index: 2,
            hashes: vec![h(1), h(2)]
        }
    );
    match eth::decode(Framing::RequestId, codes::RECEIPTS, &want("receipts_rid")).unwrap() {
        Message::Receipts {
            id,
            last_incomplete,
            per_block,
        } => {
            assert_eq!((id, last_incomplete, per_block.len()), (Some(11), true, 1));
        }
        m => panic!("{m:?}"),
    }
    match eth::decode(Framing::Bare, codes::NEW_BLOCK, &want("new_block")).unwrap() {
        Message::NewBlock(b) => {
            assert_eq!(b.block.header, header());
            assert_eq!(
                (b.td, b.block.transactions.len(), b.block.uncles.len()),
                (U256::from(1235), 2, 0)
            );
        }
        m => panic!("{m:?}"),
    }
    match eth::decode(
        Framing::Bare,
        codes::BLOCK_BODIES,
        &want("block_bodies_bare"),
    )
    .unwrap()
    {
        Message::BlockBodies { bodies, .. } => {
            assert_eq!((bodies.len(), bodies[0].transactions.len()), (1, 2));
            assert_eq!(bodies[0].uncles, vec![header()]);
        }
        m => panic!("{m:?}"),
    }
    // the typed (EIP-2718) transaction is a string inside the list, the legacy one a list
    match eth::decode(Framing::Bare, codes::TRANSACTIONS, &want("transactions")).unwrap() {
        Message::Transactions(t) => assert!(t[0].0[0] >= 0xc0 && (0x80..0xc0).contains(&t[1].0[0])),
        m => panic!("{m:?}"),
    }
}

#[test]
fn bft_messages_equal_oracle_bytes() {
    let want = |n: &str| vec_bytes(n);
    let vote = Vote {
        proposed_block_info: info(),
        signature: sig(),
        gap_number: 450,
    };
    assert_eq!(alloy_rlp::encode(&vote), want("vote"));
    let timeout = Timeout {
        round: 9,
        signature: sig(),
        gap_number: 450,
    };
    assert_eq!(alloy_rlp::encode(&timeout), want("timeout"));
    let qc = QuorumCert {
        proposed_block_info: info(),
        signatures: vec![sig(), sig()[..64].to_vec().into()],
        gap_number: 450,
    };
    let tc = TimeoutCert {
        round: 9,
        signatures: vec![sig()],
        gap_number: 450,
    };
    let si = SyncInfo {
        highest_quorum_cert: qc,
        highest_timeout_cert: tc,
    };
    assert_eq!(alloy_rlp::encode(&si), want("sync_info"));
    for (v, c) in [
        (BftMessage::Vote(vote), codes::VOTE),
        (BftMessage::Timeout(timeout), codes::TIMEOUT),
        (BftMessage::SyncInfo(si), codes::SYNC_INFO),
    ] {
        let body = v.encode_body();
        assert_eq!(BftMessage::decode_body(c, &body).unwrap(), v);
        assert!(body.len() <= codes::max_size(c));
        // trailing byte and a truncated body are errors
        let mut longer = body.clone();
        longer.push(0);
        assert!(BftMessage::decode_body(c, &longer).is_err());
        assert!(BftMessage::decode_body(c, &body[..body.len() - 1]).is_err());
    }
}

#[test]
fn hello_and_disconnect_equal_oracle_bytes() {
    let hello = Hello::decode(&mut &vec_bytes("hello")[..]).unwrap();
    assert_eq!(hello.version, 5);
    assert_eq!(hello.name, "XDC/v1.17.10-xdc.21/linux-amd64/go1.25.2");
    assert_eq!(hello.caps, vec![Cap::eth(101), Cap::eth(100)]);
    assert_eq!(hello.id, B512::ZERO);
    assert_eq!(alloy_rlp::encode(&hello), vec_bytes("hello"));
    assert_eq!(
        DisconnectReason::Quitting.encode(),
        vec_bytes("disconnect_quit")
    );
    assert_eq!(
        DisconnectReason::Requested.encode(),
        vec_bytes("disconnect_requested")
    );
}

/// A canonical item is the only accepted shape of an integer, a string length and a list length.
#[test]
fn non_canonical_rlp_is_rejected() {
    let status = vec_bytes("status62");
    let ok = |b: &[u8]| eth::decode(Framing::Bare, codes::STATUS, b).is_ok();
    assert!(ok(&status));
    // network id 5551 (82 15 af) with a leading zero byte, and as a long-form integer
    let at = status
        .windows(3)
        .position(|w| w == [0x82, 0x15, 0xaf])
        .unwrap();
    let mut leading_zero = status.clone();
    leading_zero[at] = 0x83;
    leading_zero.insert(at + 1, 0);
    leading_zero[1] += 1;
    assert!(!ok(&leading_zero));
    // version 101 (0x65) written as a one-byte string (81 65): single bytes below 0x80 are the byte
    let mut one_byte = status.clone();
    one_byte.splice(2..3, [0x81, 0x65]);
    one_byte[1] += 1;
    assert!(!ok(&one_byte));
    // a list whose long-form length is below 56 (f8 05 ...)
    assert!(eth::decode(Framing::Bare, codes::GET_BLOCK_BODIES, &[0xf8, 0x01, 0x80]).is_err());
    // a string length with a leading zero byte
    assert!(eth::decode(
        Framing::Bare,
        codes::TRANSACTIONS,
        &[0xc3, 0xb9, 0x00, 0x01]
    )
    .is_err());
    // an opaque item is walked: a non-canonical element nested in a transaction is rejected
    assert!(Raw::decode(&mut &[0xc2, 0x81, 0x05][..]).is_err());
    assert!(Raw::decode(&mut &[0xc2, 0x05, 0x80][..]).is_ok());
    // origin must be 32 bytes or at most 8
    let nine = [&[0xc9 + 8][..], &[0x89], &[1u8; 9], &[1, 0, 0]].concat();
    assert!(eth::decode(Framing::Bare, codes::GET_BLOCK_HEADERS, &nine).is_err());
    // trailing byte after a message
    let mut t = status.clone();
    t.push(0);
    assert!(!ok(&t));
    // unknown codes: reserved space and past the 229 messages
    assert!(matches!(
        eth::decode(Framing::Bare, 0x0b, &[0xc0]),
        Err(eth::WireError::UnknownCode(0x0b))
    ));
    assert!(eth::decode(Framing::Bare, codes::MESSAGE_COUNT, &[0xc0]).is_err());
    // nesting deeper than 32 is refused without recursion overflow; 20 levels are fine
    let nested = |levels: usize| {
        let mut item = vec![0xc0];
        for _ in 0..levels {
            let mut next = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: item.len(),
            }
            .encode(&mut next);
            next.extend(item);
            item = next;
        }
        item
    };
    assert!(Raw::decode(&mut &nested(20)[..]).is_ok());
    assert!(Raw::decode(&mut &nested(40)[..]).is_err());
}

#[test]
fn encoders_refuse_oversize_messages() {
    let big = BftMessage::Vote(Vote {
        proposed_block_info: info(),
        signature: vec![0u8; 2000].into(),
        gap_number: 1,
    });
    assert!(matches!(
        eth::encode(Framing::Bare, &Message::Bft(big)),
        Err(eth::WireError::TooLarge {
            code: codes::VOTE,
            max: 1024,
            ..
        })
    ));
}

/// discv4 datagrams from geth's `v4wire.Encode` with `UseXDCPing` (signature included): ours
/// decode to the same packet, recover the same sender, and encode back to the same bytes.
#[test]
fn discv4_packets_equal_oracle_bytes() {
    use xone_net::discv4::{self, Endpoint, Packet, WireNode};
    let key = secp256k1::SecretKey::from_secret_bytes(vec_bytes("discv4_key").try_into().unwrap())
        .unwrap();
    let sender = B512::from_slice(&vec_bytes("discv4_pubkey"));
    assert_eq!(xone_net::rlpx::peer_id(&key), sender);
    let ep = |ip: &[u8], udp, tcp| Endpoint {
        ip: Bytes::copy_from_slice(ip),
        udp,
        tcp,
    };
    let ping = Packet::Ping {
        version: 4,
        from: ep(&[10, 0, 0, 1], 30303, 30303),
        to: ep(&[10, 0, 0, 2], 30304, 30305),
        expiration: 1_700_000_020,
    };
    let ping_bytes = vec_bytes("discv4_ping_xdc");
    assert_eq!(ping_bytes[32 + 65], 5, "the XDC ping is packet type 5");
    let ping_hash = B256::from_slice(&ping_bytes[..32]);
    let mut v6 = [0u8; 16];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    v6[15] = 1;
    let node = |ip: &[u8], udp, tcp| WireNode {
        ip: Bytes::copy_from_slice(ip),
        udp,
        tcp,
        id: sender,
    };
    let cases = [
        ("discv4_ping_xdc", ping.clone()),
        (
            "discv4_pong",
            Packet::Pong {
                to: ep(&[10, 0, 0, 1], 30303, 30303),
                reply_tok: Bytes::copy_from_slice(ping_hash.as_slice()),
                expiration: 1_700_000_020,
            },
        ),
        (
            "discv4_findnode",
            Packet::FindNode {
                target: sender,
                expiration: 1_700_000_020,
            },
        ),
        (
            "discv4_neighbors",
            Packet::Neighbors {
                nodes: vec![node(&[10, 0, 0, 3], 30303, 30303), node(&v6, 30304, 30305)],
                expiration: 1_700_000_020,
            },
        ),
    ];
    for (name, want) in cases {
        let bytes = vec_bytes(name);
        let (got, from, hash) = discv4::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            (&got, from, hash.as_slice()),
            (&want, sender, &bytes[..32]),
            "{name}"
        );
        let (enc, h) = discv4::encode(&key, &want);
        assert_eq!(enc, bytes, "{name}: encode differs from geth");
        assert_eq!(h.as_slice(), &bytes[..32]);
    }
    // a one-bit change anywhere is rejected: hash, signature or payload
    for i in [0, 40, 96, 97, 100] {
        let mut b = ping_bytes.clone();
        b[i] ^= 1;
        assert!(discv4::decode(&b).is_err(), "flip at {i}");
    }
}

/// geth-XDC announces `BlockRangeUpdate` (0x11, `[earliest, latest, latestHash]`, no request
/// id) on eth/101 (`xdpos2rid`, `eth/protocols/eth/handler.go:306`). It decodes and re-encodes as is.
#[test]
fn block_range_update_is_accepted_on_eth101() {
    use alloy_rlp::Encodable;
    let mut p = Vec::new();
    0u64.encode(&mut p);
    776_545u64.encode(&mut p);
    h(3).encode(&mut p);
    let mut body = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: p.len(),
    }
    .encode(&mut body);
    body.extend(p);
    let m = v101::decode(codes::BLOCK_RANGE_UPDATE, &body).unwrap();
    assert!(matches!(
        m,
        Message::Opaque {
            code: codes::BLOCK_RANGE_UPDATE,
            ..
        }
    ));
    assert_eq!(v101::encode(&m).unwrap(), (codes::BLOCK_RANGE_UPDATE, body));
}

#[test]
fn block_range_update_is_invalid_when_earliest_is_above_latest() {
    use alloy_rlp::Encodable;
    use xone_net::eth::block_range_valid;
    fn list(earliest: u64, latest: u64, hash: B256) -> Vec<u8> {
        let mut p = Vec::new();
        earliest.encode(&mut p);
        latest.encode(&mut p);
        hash.encode(&mut p);
        let mut body = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut body);
        body.extend(p);
        body
    }
    assert!(block_range_valid(&list(0, 8, h(3))));
    assert!(!block_range_valid(&list(10, 8, h(3))));
    assert!(!block_range_valid(&list(8, 8, B256::ZERO)));
    assert!(!block_range_valid(&[0xc0]));
    // the decoded range raises the peer's rank by its latest block
    assert_eq!(
        xone_net::eth::block_range(&list(0, 8, h(3))),
        Some((0, 8, h(3)))
    );
    assert_eq!(xone_net::eth::block_range(&list(10, 8, h(3))), None);
}

/// eth/71 GetBlockAccessLists (0x12) / BlockAccessLists (0x13). An unavailable BAL is
/// the RLP empty string, not an empty list.
#[test]
fn block_access_lists_round_trip_on_eth71() {
    let hashes = vec![h(1), h(2)];
    let req = Message::GetBlockAccessLists {
        id: Some(7),
        hashes: hashes.clone(),
    };
    let (code, body) = v101::encode(&req).unwrap();
    assert_eq!(code, codes::GET_BLOCK_ACCESS_LISTS);
    match v101::decode(code, &body).unwrap() {
        Message::GetBlockAccessLists { id, hashes: got } => {
            assert_eq!(id, Some(7));
            assert_eq!(got, hashes);
        }
        other => panic!("unexpected {other:?}"),
    }

    let lists = vec![
        Raw(Bytes::from_static(&[0xc1, 0x80])),
        Raw(Bytes::from_static(&[0x80])),
    ];
    let ans = Message::BlockAccessLists {
        id: Some(7),
        lists: lists.clone(),
    };
    let (code, body) = v101::encode(&ans).unwrap();
    assert_eq!(code, codes::BLOCK_ACCESS_LISTS);
    match v101::decode(code, &body).unwrap() {
        Message::BlockAccessLists { id, lists: got } => {
            assert_eq!(id, Some(7));
            assert_eq!(got, lists);
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// a list message of tiny items is refused by count before the items are copied.
#[test]
fn list_messages_are_capped_by_item_count() {
    use alloy_rlp::Encodable;
    let list = |items: &[Vec<u8>]| {
        let len: usize = items.iter().map(Vec::len).sum();
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: len,
        }
        .encode(&mut out);
        for i in items {
            out.extend_from_slice(i);
        }
        out
    };
    let ones = list(&vec![vec![0x01]; 1 << 20]);
    assert!(matches!(
        eth::decode(Framing::Bare, codes::TRANSACTIONS, &ones),
        Err(eth::WireError::TooManyItems { .. })
    ));
    // 100 transactions of 100 bytes each (typed: an RLP string) still decode
    let tx = {
        let mut t = Vec::new();
        Bytes::from(vec![0x02; 100]).encode(&mut t);
        t
    };
    let txs = list(&vec![tx; 100]);
    match eth::decode(Framing::Bare, codes::TRANSACTIONS, &txs).unwrap() {
        Message::Transactions(v) => assert_eq!(v.len(), 100),
        other => panic!("{other:?}"),
    }
    // one-byte per-block entries (a block with no receipts) are legal up to the block cap
    let at_cap = list(&vec![vec![0xc0]; eth::MAX_BLOCK_ITEMS]);
    assert_eq!(
        eth::exact_capped(&at_cap, eth::MAX_BLOCK_ITEMS)
            .unwrap()
            .len(),
        eth::MAX_BLOCK_ITEMS
    );
    let over = list(&vec![vec![0xc0]; eth::MAX_BLOCK_ITEMS + 1]);
    assert!(eth::exact_capped(&over, eth::MAX_BLOCK_ITEMS).is_err());
}

/// NewPooledHashes (eth/68–72, code 0x08) caps types, sizes and hashes at 4096
/// (the geth txfetcher class). A body whose types and hashes are empty and
/// whose sizes list is a long run of single-byte values sits under the 10 MiB
/// decompressed-frame cap and must still be refused by count before a Vec of
/// sizes is allocated. Equal-length announcements at the cap still decode;
/// unequal lengths do not.
#[test]
fn pooled_hashes_are_capped_by_item_count() {
    use alloy_rlp::Encodable;
    use eth::NewPooledHashes;
    const MAX_ITEMS: usize = 4096;

    fn empty_list() -> Vec<u8> {
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: 0,
        }
        .encode(&mut out);
        out
    }

    fn list_of_single_bytes(n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: n,
        }
        .encode(&mut out);
        out.resize(out.len() + n, 0x01);
        out
    }

    fn body(types: &[u8], sizes: &[u8], hashes: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        Bytes::copy_from_slice(types).encode(&mut p);
        p.extend_from_slice(sizes);
        p.extend_from_slice(hashes);
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend(p);
        out
    }

    // Just under the 10 MiB frame cap: empty types, 10_400_000 single-byte
    // sizes, empty hashes. The message must be refused as too many items.
    let n = 10_400_000;
    let oversized = body(&[], &list_of_single_bytes(n), &empty_list());
    assert!(
        oversized.len() < codes::MAX_MESSAGE,
        "fixture must sit under the decompressed frame cap, got {}",
        oversized.len()
    );
    assert!(matches!(
        NewPooledHashes::decode(&oversized),
        Err(eth::WireError::TooManyItems { max: MAX_ITEMS })
    ));
    assert!(matches!(
        eth::decode_for(
            Framing::RequestId,
            72,
            codes::NEW_POOLED_TX_HASHES,
            &oversized
        ),
        Err(eth::WireError::TooManyItems { max: MAX_ITEMS })
    ));

    let at_cap = NewPooledHashes {
        types: Bytes::from(vec![0x02; MAX_ITEMS]),
        sizes: vec![1; MAX_ITEMS],
        hashes: vec![B256::ZERO; MAX_ITEMS],
        mask: None,
        sources: None,
        nonces: None,
    };
    let back = NewPooledHashes::decode(&at_cap.encode()).unwrap();
    assert_eq!(back, at_cap);

    let mut unequal = Vec::new();
    Bytes::from_static(&[0x02, 0x03]).encode(&mut unequal);
    vec![100u64, 200].encode(&mut unequal);
    vec![B256::ZERO].encode(&mut unequal);
    let mut unequal_body = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: unequal.len(),
    }
    .encode(&mut unequal_body);
    unequal_body.extend(unequal);
    assert!(NewPooledHashes::decode(&unequal_body).is_err());
}

/// eth/66-69 receipt messages carry no eth/70 fields; eth/70+ and XDC eth/101 do.
#[test]
fn receipt_messages_take_the_shape_of_the_session_version() {
    let get = Message::GetReceipts {
        id: Some(1),
        first_index: 0,
        hashes: vec![h(7)],
    };
    // eth/69: [1, [hash]]
    let (code, body69) = eth::encode_for(Framing::RequestId, 69, &get).unwrap();
    let mut plain = Vec::new();
    {
        use alloy_rlp::Encodable;
        let mut p = Vec::new();
        1u64.encode(&mut p);
        vec![h(7)].encode(&mut p);
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut plain);
        plain.extend(p);
    }
    assert_eq!(body69, plain);
    assert_eq!(
        eth::decode_for(Framing::RequestId, 69, code, &body69).unwrap(),
        get
    );
    assert!(eth::decode_for(Framing::RequestId, 70, code, &body69).is_err());
    // eth/70 and XDC eth/101 keep the extra field, and `encode` is the eth/101 shape
    let (_, body70) = eth::encode_for(Framing::RequestId, 70, &get).unwrap();
    assert_ne!(body70, body69);
    assert_eq!(eth::encode(Framing::RequestId, &get).unwrap().1, body70);
    assert_eq!(
        eth::decode_for(Framing::RequestId, 101, code, &body70).unwrap(),
        get
    );
    let rec = Message::Receipts {
        id: Some(1),
        last_incomplete: false,
        per_block: vec![Raw(Bytes::from_static(&[0xc0]))],
    };
    let (code, b69) = eth::encode_for(Framing::RequestId, 69, &rec).unwrap();
    assert_eq!(
        eth::decode_for(Framing::RequestId, 69, code, &b69).unwrap(),
        rec
    );
    let (_, b101) = eth::encode_for(Framing::RequestId, 101, &rec).unwrap();
    assert_eq!(b101.len(), b69.len() + 1);
}

/// Found by the `net_chain` fuzz target: an empty string in the withdrawals position of a
/// block body was read as "absent" and re-encoded as a shorter list. It is rejected, as geth's
/// `rlp:"optional"` list field does.
#[test]
fn an_empty_string_is_not_absent_withdrawals() {
    // body [[], [], ""]
    let bad = [0xc3, 0xc0, 0xc0, 0x80];
    assert!(eth::BlockBody::decode(&mut &bad[..]).is_err());
    // body [[], []] and [[], [], []] stay valid and round-trip
    for ok in [&[0xc2, 0xc0, 0xc0][..], &[0xc3, 0xc0, 0xc0, 0xc0][..]] {
        let b = eth::BlockBody::decode(&mut &ok[..]).unwrap();
        assert_eq!(alloy_rlp::encode(&b), ok);
    }
}

/// geth v1.17.5 and older nest the `GetCells` / `Cells` fields after the request id
/// (`[id, [hashes, (cells,) mask]]`, before go-ethereum #35428); both layouts decode to the same
/// message, and `nest_after_id` turns our EIP-8070 layout into the old one.
#[test]
fn get_cells_and_cells_decode_in_the_flat_and_the_nested_layout() {
    let get = Message::GetCells {
        id: Some(7),
        hashes: vec![B256::repeat_byte(1), B256::repeat_byte(2)],
        mask: [0xff; 16],
    };
    let (code, flat) = eth::encode_for(Framing::RequestId, 72, &get).unwrap();
    assert_eq!(code, codes::GET_CELLS);
    let nested = eth::nest_after_id(&flat).unwrap();
    assert_ne!(flat, nested);
    for body in [&flat, &nested] {
        let m = eth::decode_for(Framing::RequestId, 72, code, body).unwrap();
        assert!(
            matches!(m, Message::GetCells { id: Some(7), ref hashes, mask } if hashes.len() == 2 && mask == [0xff; 16]),
            "{m:?}"
        );
    }
    let cells = Message::Cells {
        id: Some(9),
        hashes: vec![B256::repeat_byte(3)],
        cells: Raw(alloy_rlp::encode(vec![vec![Bytes::from(vec![5u8; 2048])]]).into()),
        mask: [1; 16],
    };
    let (code, flat) = eth::encode_for(Framing::RequestId, 72, &cells).unwrap();
    let nested = eth::nest_after_id(&flat).unwrap();
    for body in [&flat, &nested] {
        let m = eth::decode_for(Framing::RequestId, 72, code, body).unwrap();
        assert!(
            matches!(m, Message::Cells { id: Some(9), ref hashes, .. } if hashes.len() == 1),
            "{m:?}"
        );
    }
    // an empty hash list in the flat layout is still flat
    let empty = Message::GetCells {
        id: Some(1),
        hashes: vec![],
        mask: [0; 16],
    };
    let (code, flat) = eth::encode_for(Framing::RequestId, 72, &empty).unwrap();
    assert!(
        matches!(eth::decode_for(Framing::RequestId, 72, code, &flat).unwrap(), Message::GetCells { ref hashes, .. } if hashes.is_empty())
    );
}

#[test]
fn only_geth_up_to_v1_17_5_gets_the_nested_cells_layout() {
    for (name, want) in [
        ("Geth/v1.17.5-stable-9621c6ad/linux-amd64/go1.24.0", true),
        ("Geth/v1.17.0-stable/linux-amd64/go1.24.0", true),
        ("Geth/v1.17.6-stable-3d84c6b2/linux-amd64/go1.26.5", false),
        ("Geth/v1.17.10-stable/linux-amd64/go1.26.5", false),
        ("Geth/v1.16.9-stable/linux-amd64/go1.24.0", false),
        ("Nethermind/v1.39.3", false),
        ("reth/v2.11.0", false),
    ] {
        assert_eq!(eth::nested_cells_client(name), want, "{name}");
    }
}

/// A NewBlock or BlockBodies whose transaction or withdrawal lists hold one-byte items is
/// refused before the items are copied. Each item is its own allocation (about 64 bytes of memory
/// per wire byte), and no real transaction or withdrawal is that small.
#[test]
fn block_item_count_amplification_is_refused() {
    let list = |payload: Vec<u8>| {
        let mut out = Vec::with_capacity(payload.len() + 9);
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend(payload);
        out
    };
    let ones = |n: usize| list(vec![0x01; n]);
    let empty = list(vec![]);
    let bodies = |b: Vec<u8>| eth::decode(Framing::Bare, codes::BLOCK_BODIES, &list(b));

    // NewBlock: [[header, txs, uncles], td]
    let block = list([alloy_rlp::encode(header()), ones(1_000_000), empty.clone()].concat());
    let new_block = list([block, alloy_rlp::encode(U256::from(1))].concat());
    assert!(eth::decode(Framing::Bare, codes::NEW_BLOCK, &new_block).is_err());
    // BlockBodies: one body with a long transaction list, then a long withdrawal list
    assert!(bodies(list([ones(1_000_000), empty.clone()].concat())).is_err());
    assert!(bodies(list(
        [empty.clone(), empty.clone(), ones(1_000_000)].concat()
    ))
    .is_err());
    // the count is per message: many bodies of a few items each, or many empty bodies
    assert!(bodies(list([ones(1000), empty.clone()].concat()).repeat(1000)).is_err());
    assert!(bodies(list([empty.clone(), empty.clone()].concat()).repeat(1_000_000)).is_err());
    // a body under the cap still decodes
    match bodies(list([ones(1000), empty].concat())).unwrap() {
        Message::BlockBodies { bodies, .. } => assert_eq!(bodies[0].transactions.len(), 1000),
        m => panic!("{m:?}"),
    }
}
