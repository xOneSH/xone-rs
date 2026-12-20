//! Shared by the test files: the vector path and an account; the state is `xone_state::testkit::MemState`.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    reason = "test code"
)]

use alloy_primitives::{keccak256, U256};
use std::path::PathBuf;
use xone_state::Account;

pub fn vectors(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/txpool")
        .join(name)
}

pub fn account(nonce: u64, balance: U256, code: &[u8]) -> Account {
    Account {
        nonce,
        balance: balance.into(),
        code_hash: if code.is_empty() {
            Account::default().code_hash
        } else {
            keccak256(code)
        },
        ..Account::default()
    }
}
