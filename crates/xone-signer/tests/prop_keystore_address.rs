#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P6: the `address` field of a keystore file is bounded and canonical. Whatever prefix
//! a writer put in front (none, `0x`, `0X`, `xdc`, `XDC`, `Xdc`) and in either hex case, a field
//! of exactly 20 bytes is listed as that address and no other; a field of any other length is
//! never listed. Without the shared `address_field` parser (as before the fix) `list` skipped the
//! `xdc` forms that `decrypt` accepted, so one file was two different accounts.

use alloy_primitives::{hex, Address};
use proptest::prelude::*;
use xone_signer::keystore_dir::list;

const PREFIXES: [&str; 6] = ["", "0x", "0X", "xdc", "XDC", "Xdc"];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn the_address_field_lists_exactly_twenty_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..=24),
        prefix in 0..PREFIXES.len(),
        upper in any::<bool>(),
    ) {
        let hex = hex::encode(&bytes);
        let hex = if upper { hex.to_uppercase() } else { hex };
        let dir = tempfile::tempdir().unwrap();
        let text = serde_json::json!({ "address": format!("{}{hex}", PREFIXES[prefix]) });
        std::fs::write(dir.path().join("key"), text.to_string()).unwrap();
        let got = list(dir.path()).unwrap();
        if bytes.len() == 20 {
            prop_assert_eq!(got.iter().map(|a| a.address).collect::<Vec<_>>(), vec![Address::from_slice(&bytes)]);
        } else {
            prop_assert!(got.is_empty(), "{} bytes were listed", bytes.len());
        }
    }
}
