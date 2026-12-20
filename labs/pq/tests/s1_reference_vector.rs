#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Native reference vector for the statement S1 of `docs/pq/proposals/emergency-recovery.md`
//! (`sk = KDF(seed)`, `address = keccak256([sk]G)[12..]`). This is NOT a proof and NOT a
//! leanVM guest: it is plain Rust (k256, hmac, sha2, keccak256), so that a future guest has a
//! fixed expected input and output (`docs/pq/lab-results-2026-12-07-leanvm-seed-proof.md`).
//!
//! The path `m/44'/550'/0'/0/0` is lab-chosen: `docs/pq/key-tooling.md` defines no classical
//! wallet path. The seed is the BIP-39 seed of the public test mnemonic (`abandon` x11
//! `about`, empty passphrase) already used in key-tooling.md. The BIP-32 master key of the
//! published test vector 1 is checked too, so the derivation code itself is pinned to an
//! outside vector.

use alloy_primitives::{hex, keccak256};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use sha2::Sha512;

const HARDENED: u32 = 0x8000_0000;

/// BIP-39 seed of "abandon abandon abandon abandon abandon abandon abandon abandon abandon
/// abandon abandon about" with an empty passphrase (as in docs/pq/key-tooling.md).
const TEST_SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

/// Lab-chosen path, not a wallet standard of this project.
const LAB_PATH: [u32; 5] = [44 | HARDENED, 550 | HARDENED, HARDENED, 0, 0];

// Guarded values. Mutating any of them must make `s1_reference_vector_is_pinned` fail.
const S1_MASTER_KEY: &str = "1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67";
const S1_SK: &str = "f5f43f03dd8bc815a911f505156fe0c67a3b390db3839472ca4995fd6087df25";
const S1_PK: &str = "025db1bc2f5fd23435367b26017537a2fc3208705740412eaff7b92103287a95ac";
const S1_ADDRESS: &str = "f4f4ec5a2380a1599ff802b798fc002f83a001a8";

type Node = ([u8; 32], [u8; 32]); // (private key, chain code)

fn hmac512(key: &[u8], data: &[&[u8]]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).unwrap();
    for d in data {
        mac.update(d);
    }
    mac.finalize().into_bytes().into()
}

fn split(i: [u8; 64]) -> ([u8; 32], [u8; 32]) {
    (i[..32].try_into().unwrap(), i[32..].try_into().unwrap())
}

fn scalar(b: &[u8; 32]) -> Scalar {
    Option::from(Scalar::from_repr((*b).into())).expect("value is below the curve order")
}

fn pubkey_compressed(sk: &[u8; 32]) -> [u8; 33] {
    let p = (ProjectivePoint::GENERATOR * scalar(sk)).to_affine();
    p.to_encoded_point(true).as_bytes().try_into().unwrap()
}

fn master(seed: &[u8]) -> Node {
    split(hmac512(b"Bitcoin seed", &[seed]))
}

/// BIP-32 CKDpriv. The two invalid cases of the spec (IL >= n, child key zero) panic: the
/// fixed vectors below do not hit them.
fn ckd(parent: &Node, index: u32) -> Node {
    let (k, c) = parent;
    let i = if index >= HARDENED {
        hmac512(c, &[&[0u8], k, &index.to_be_bytes()])
    } else {
        hmac512(c, &[&pubkey_compressed(k), &index.to_be_bytes()])
    };
    let (il, cc) = split(i);
    let child = scalar(&il) + scalar(k);
    assert!(!bool::from(child.is_zero()), "child key is zero");
    (child.to_bytes().into(), cc)
}

fn derive(seed: &[u8], path: &[u32]) -> Node {
    path.iter().fold(master(seed), |n, &i| ckd(&n, i))
}

/// S1 output: the address is the last 20 bytes of keccak256 of the 64-byte uncompressed
/// public key without its 0x04 prefix.
fn address(sk: &[u8; 32]) -> [u8; 20] {
    let p = (ProjectivePoint::GENERATOR * scalar(sk)).to_affine();
    let enc = p.to_encoded_point(false);
    keccak256(&enc.as_bytes()[1..])[12..].try_into().unwrap()
}

#[test]
fn bip32_published_test_vector_1() {
    // BIP-32 test vector 1, seed 000102030405060708090a0b0c0d0e0f.
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = master(&seed);
    assert_eq!(
        hex::encode(m.0),
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
    );
    assert_eq!(
        hex::encode(m.1),
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
    );
    // m/0H (hardened step) and m/0H/1 (non-hardened step).
    let m0h = ckd(&m, HARDENED);
    assert_eq!(
        hex::encode(m0h.0),
        "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"
    );
    let m0h1 = ckd(&m0h, 1);
    assert_eq!(
        hex::encode(m0h1.0),
        "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"
    );
}

#[test]
fn s1_reference_vector_is_pinned() {
    let seed = hex::decode(TEST_SEED).unwrap();
    assert_eq!(hex::encode(master(&seed).0), S1_MASTER_KEY);
    let (sk, _) = derive(&seed, &LAB_PATH);
    assert_eq!(hex::encode(sk), S1_SK);
    assert_eq!(hex::encode(pubkey_compressed(&sk)), S1_PK);
    assert_eq!(hex::encode(address(&sk)), S1_ADDRESS);
}
