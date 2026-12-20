//! Official precompile input/output and gas for BLS12 G1ADD and P256VERIFY.
//!
//! Gas figures are the EIP/revm constants, not measured from a receipt: G1ADD is 375
//! (EIP-2537 `G1_ADD_BASE_GAS_FEE`); P256VERIFY at Osaka is 6900
//! (`P256VERIFY_BASE_GAS_FEE_OSAKA`). Inputs are published test vectors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{address, hex, Address};
use xone_chainspec::Network;
use xone_evm::{
    precompiles::{row, PrecompileRow},
    spec::rules,
};

fn prague_row() -> PrecompileRow {
    let spec = Network::Net2040.spec();
    let n = 18_000; // pragueBlock
    let r = rules(&spec, n).expect("prague rules");
    row(&spec, &r, n)
}

fn osaka_row() -> PrecompileRow {
    let spec = Network::Net2040.spec();
    let n = 19_800; // osakaBlock
    let r = rules(&spec, n).expect("osaka rules");
    row(&spec, &r, n)
}

const G1ADD: Address = address!("000000000000000000000000000000000000000b");
const P256: Address = address!("0000000000000000000000000000000000000100");

/// Infinity + infinity = infinity. 256 zero bytes in, 128 zero bytes out, 375 gas (EIP-2537).
#[test]
fn bls12_g1add_infinity_plus_infinity() {
    let row = prague_row();
    assert!(row.executing().contains(&G1ADD));
    let out = row
        .run(&G1ADD, &[0u8; 256])
        .expect("G1ADD is a precompile at Prague");
    let out = out.expect("G1ADD runs");
    assert_eq!(out.gas_used, 375, "EIP-2537 G1_ADD_BASE_GAS_FEE");
    assert_eq!(out.bytes.len(), 128);
    assert!(out.bytes.iter().all(|b| *b == 0));
}

/// The RIP-7212 / revm `ok_1` vector.
fn p256_ok_1() -> Vec<u8> {
    hex::decode(
        "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4d\
a73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac36\
dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d604aeb\
d3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff37618b0\
65f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e",
    )
    .unwrap()
}

/// RIP-7212 / revm `ok_1` vector: a valid P-256 signature verifies. Osaka gas is 6900.
#[test]
fn p256verify_osaka_official_ok_1() {
    let row = osaka_row();
    assert!(row.executing().contains(&P256));
    let input = p256_ok_1();
    assert_eq!(input.len(), 160);
    let out = row
        .run(&P256, &input)
        .expect("P256VERIFY is a precompile at Osaka")
        .expect("P256VERIFY runs");
    assert_eq!(out.gas_used, 6900, "P256VERIFY_BASE_GAS_FEE_OSAKA");
    assert_eq!(
        out.bytes.as_ref(),
        &hex::decode("0000000000000000000000000000000000000000000000000000000000000001").unwrap()
    );
}

/// The same two probes on the evm2 provider.
#[cfg(feature = "evm2-backend")]
#[test]
fn the_probes_on_evm2() {
    use xone_evm::{evm2_precompiles::call, precompiles::Outcome};
    assert_eq!(
        call(&prague_row(), &G1ADD, &[0u8; 256], u64::MAX),
        Some(Outcome::Success(375, vec![0u8; 128].into()))
    );
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(
        call(&osaka_row(), &P256, &p256_ok_1(), u64::MAX),
        Some(Outcome::Success(6900, one.to_vec().into()))
    );
}
