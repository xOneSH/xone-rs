#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Each `HeaderLayout` hashes and round-trips as before the two layout bools became one enum.
//! The hashes were taken on the code with `ethereum_layout` / `subnet_layout`.

use alloy_primitives::{b256, Bytes, B256, U256};
use alloy_rlp::Encodable;
use xone_primitives::{Header, HeaderLayout};

#[test]
fn every_layout_hashes_as_before_and_round_trips() {
    let golden = [
        (
            HeaderLayout::Xdc,
            b256!("f07b068c440485614e688e40e7defeba463c3b89f473f342fd67d182412d8297"),
        ),
        (
            HeaderLayout::Ethereum,
            b256!("fc738746dd4471a0c3b687744d414e8bbcd6ce23badea6d19423b271018ffc37"),
        ),
        (
            HeaderLayout::XdcSubnet,
            b256!("9619442cd899cd95075e1d22c2b0b63a6c4237e93e67e1146804e2c50d850e99"),
        ),
    ];
    for (layout, hash) in golden {
        let h = Header {
            layout,
            number: 7,
            gas_limit: 9,
            timestamp: 11,
            extra_data: Bytes::from(vec![1u8; 40]),
            parent_hash: B256::repeat_byte(3),
            base_fee: Some(U256::from(5)),
            validators: Bytes::from(vec![2u8; 40]),
            validator: Bytes::from(vec![4u8; 65]),
            penalties: Bytes::from(vec![6u8; 20]),
            next_validators: Bytes::from(vec![8u8; 20]),
            ..Default::default()
        };
        assert_eq!(h.hash(), hash, "{layout:?}");
        let mut out = Vec::new();
        h.encode(&mut out);
        let back = Header::decode_as(&mut out.as_slice(), layout).unwrap();
        assert_eq!(back.layout, layout);
        assert_eq!(back.hash(), hash, "{layout:?} round trip");
    }
}
