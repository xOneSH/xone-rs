//! #2439: tests for the xone-primitives mutation survivors (equivalent ones are listed in
//! docs/security/mutation-consensus-2026-11-20.md).
#![allow(clippy::unwrap_used, clippy::expect_used)] // tests: failure is a panic

use alloy_primitives::{Bytes, U256};
use xone_primitives::limits::{BoundedQueue, Offence, Overflow, PeerBudget, PeerLimits};
use xone_primitives::{Header, HeaderLayout, SealedHeader, WideBalance, HYBRID_FRAMING};

#[test]
fn wide_balance_subtracts_its_whole_value_and_converts_only_when_narrow() {
    let w = WideBalance::from(U256::from(7u64));
    assert_eq!(
        w.checked_sub(U256::from(7u64)).unwrap().to_u256(),
        Some(U256::ZERO)
    );
    assert!(w.checked_sub(U256::from(8u64)).is_err());
    assert_eq!(w.to_u256(), Some(U256::from(7u64)));
    let wide = WideBalance::from(U256::MAX)
        .checked_add(U256::from(1u64))
        .unwrap();
    assert!(wide.is_wide());
    assert_eq!(wide.to_u256(), None);
}

#[test]
fn hybrid_framing_is_version_two_ids_and_two_lengths() {
    assert_eq!(HYBRID_FRAMING, 1 + 2 + 2 + 2 + 4);
    assert_eq!(HYBRID_FRAMING, 11);
}

fn eth_header() -> Header {
    Header {
        number: 5,
        gas_limit: 30_000_000,
        ethereum_layout: true,
        base_fee: Some(U256::from(7u64)),
        // a `None` before a later `Some` is encoded as the 0x80 placeholder
        withdrawals_hash: None,
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        ..Header::default()
    }
}

#[test]
fn a_hash_placeholder_decodes_to_none_and_trailing_bytes_are_left() {
    let h = eth_header();
    let mut raw = alloy_rlp::encode(&h);
    raw.extend_from_slice(&[0xc0, 0x01]);
    let mut buf = raw.as_slice();
    let d = Header::decode_with_layout(&mut buf, true).unwrap();
    assert_eq!(d, h);
    assert_eq!(buf, &[0xc0, 0x01]);
    let mut buf = raw.as_slice();
    let d = <Header as alloy_rlp::Decodable>::decode(&mut buf).unwrap();
    assert_eq!(d.withdrawals_hash, None);
    assert_eq!(d.blob_gas_used, Some(0));
    assert!(
        d.ethereum_layout,
        "a short extraData that decodes both ways is Ethereum"
    );
    assert_eq!(buf, &[0xc0, 0x01]);
    let mut short = &raw[..raw.len() - 4];
    assert!(Header::decode_as(&mut short, HeaderLayout::Ethereum).is_err());
}

fn subnet_header(n: u64) -> Header {
    let mut extra = vec![0u8; 32 + 65];
    extra[0] = 2;
    Header {
        number: n,
        gas_limit: 30_000_000,
        extra_data: Bytes::from(extra),
        subnet_layout: true,
        next_validators: Bytes::from(vec![0x11; 20]),
        ..Header::default()
    }
}

#[test]
fn a_subnet_header_list_decodes_every_header_and_refuses_bad_framing() {
    let items: Vec<u8> = [subnet_header(1), subnet_header(2)]
        .iter()
        .flat_map(alloy_rlp::encode)
        .collect();
    let mut raw = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: items.len(),
    }
    .encode(&mut raw);
    raw.extend_from_slice(&items);
    let mut buf = raw.as_slice();
    let list = Header::decode_list_spec(&mut buf, true).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].number, 2);
    assert_eq!(list[1].next_validators, Bytes::from(vec![0x11; 20]));
    assert!(buf.is_empty());
    // a string, not a list
    assert!(Header::decode_list_spec(&mut &[0x83, 1, 2, 3][..], true).is_err());
    // cut short
    assert!(Header::decode_list_spec(&mut &raw[..raw.len() - 1], true).is_err());
    // the plain path is not the subnet decoder
    let mut buf = raw.as_slice();
    let plain = Header::decode_list_spec(&mut buf, false);
    assert!(plain.map_or(true, |l| l.iter().all(|h| !h.subnet_layout)));
}

#[test]
fn sealed_header_gives_back_the_header_it_sealed() {
    let h = eth_header();
    let s = SealedHeader::seal(h.clone());
    assert_eq!(s.header(), &h);
    assert_eq!(s.hash(), h.hash());
    assert_eq!(s.into_inner(), h);
}

#[test]
fn queue_and_peer_budget_report_their_state() {
    let mut q = BoundedQueue::new(2, Overflow::Reject);
    assert!(q.is_empty());
    let _ = q.push(1u8);
    assert!(!q.is_empty());
    let l = PeerLimits {
        decay_per_min: 1,
        threshold: 1_000_000,
        ..PeerLimits::default()
    };
    let mut b = PeerBudget::new(l, 0);
    assert_eq!(b.decayed_score(0), 0);
    let _ = b.record(0, Offence::Malformed);
    let s = b.decayed_score(0);
    assert!(s > 1, "{s}");
    assert_eq!(b.decayed_score(1), s - 1);
}
