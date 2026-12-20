//! End-to-end Wave 23 verification matrix for XDPoS PQ Consensus v0.5 on QNet 5051.
//!
//! Covers:
//! 1. QNet 5051 schedule alignment (Type `0x50` remains off; Stage 4 at 7,560; extended
//!    `0x0101` at 55,000) and post-46,500 `0x009b` `PQRegistry` runtime bytecode pinning
//!    (18,938 bytes + pinned keccak256).
//! 2. All 19 enabled `0x0101` `PQ_VERIFY` scheme IDs (`0x0002`, `0x0003`, `0x0004`, `0x0006`,
//!    `0x0008`, and `0x0009..=0x0016`) across the `pqVerifyExtendedBlock` (55,000) boundary.

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, keccak256, Address, B256};
use xone_chainspec::{ForkBlock, Network, QNET_PQ_VERIFY_EXTENDED_BLOCK};
use xone_evm::precompiles::{row, Outcome};
use xone_evm::spec::rules;
use xone_primitives::pq_scheme::SCHEMES;

const PQ_VERIFY: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01,
]);

fn encode_0101(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    fn push_u256(out: &mut Vec<u8>, v: usize) {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&u64::try_from(v).unwrap().to_be_bytes());
        out.extend_from_slice(&w);
    }
    fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
        push_u256(out, b.len());
        out.extend_from_slice(b);
        let pad = (32 - (b.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    let padded = |n: usize| 32 + n.div_ceil(32) * 32;
    let off_pk = 128usize;
    let off_msg = off_pk + padded(pk.len());
    let off_sig = off_msg + padded(msg.len());
    let mut out = Vec::with_capacity(off_sig + padded(sig.len()));
    push_u256(&mut out, usize::from(scheme_id));
    push_u256(&mut out, off_pk);
    push_u256(&mut out, off_msg);
    push_u256(&mut out, off_sig);
    push_bytes(&mut out, pk);
    push_bytes(&mut out, msg);
    push_bytes(&mut out, sig);
    out
}

#[test]
fn qnet_5051_v05_schedule_and_registry_pinned() {
    let spec = Network::Qnet.spec();
    assert_eq!(spec.chain_id, 5051);
    assert_eq!(QNET_PQ_VERIFY_EXTENDED_BLOCK, 55_000);
    assert_eq!(
        spec.pq_tx_block,
        ForkBlock::Never,
        "Type 0x50 must remain permanently OFF on QNet 5051"
    );
    assert_eq!(
        spec.pq_verify_extended_block,
        ForkBlock::At(55_000),
        "pqVerifyExtendedBlock must be scheduled at block 55,000 on QNet 5051"
    );

    // Historical block-46,500 (18,938 bytes) and v2 (19,102 bytes) 0x009b PQRegistry pins
    let v1_hex = include_str!("../../xone-consensus/contracts/PQRegistry.v1.bin-runtime").trim();
    let v1_bytes = hex::decode(v1_hex).expect("valid hex in PQRegistry.v1.bin-runtime");
    assert_eq!(v1_bytes.len(), 18_938, "block-46500 v1 PQRegistry length");
    let hex_str = include_str!("../../xone-consensus/contracts/PQRegistry.bin-runtime").trim();
    let bytecode = hex::decode(hex_str).expect("valid hex in PQRegistry.bin-runtime");
    assert_eq!(bytecode.len(), 19_102, "v2 PQRegistry length");
    let expected_hash: B256 = "0xeca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263"
        .parse()
        .unwrap();
    assert_eq!(
        keccak256(&bytecode),
        expected_hash,
        "post-46500 PQRegistry keccak256 must match live 5051"
    );
}

#[test]
fn wave23_all_19_pq_schemes_registered_and_routed_on_0101() {
    let expected_ids: [u16; 19] = [
        0x0002, 0x0003, 0x0004, 0x0006, 0x0008, 0x0009, 0x000a, 0x000b, 0x000c, 0x000d, 0x000e,
        0x000f, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016,
    ];

    let spec = Network::Qnet.spec();
    let pre_n = QNET_PQ_VERIFY_EXTENDED_BLOCK - 1;
    let post_n = QNET_PQ_VERIFY_EXTENDED_BLOCK;
    let pre_row = row(&spec, &rules(&spec, pre_n).unwrap(), pre_n);
    let post_row = row(&spec, &rules(&spec, post_n).unwrap(), post_n);
    assert!(!pre_row.pq_verify_extended);
    assert!(post_row.pq_verify_extended);

    let msg = b"xone-5051-wave23-extended-matrix";
    for sid in expected_ids {
        let info = SCHEMES
            .iter()
            .find(|s| s.id == sid)
            .unwrap_or_else(|| panic!("scheme 0x{sid:04x} missing from pq_scheme::SCHEMES"));
        let pk = vec![0x11u8; info.public_key];
        let sig = vec![0x22u8; info.signature];
        let input = encode_0101(sid, &pk, msg, &sig);

        let post = post_row.call(&PQ_VERIFY, &input, 10_000_000);
        assert!(
            matches!(post, Some(Outcome::Success(_, ref out)) if out.len() == 32 && out[31] == 0),
            "post-fork invalid probe for scheme 0x{sid:04x} must return 0, got {post:?}"
        );

        if (0x0009..=0x0016).contains(&sid) {
            let pre = pre_row.call(&PQ_VERIFY, &input, 10_000_000);
            assert!(
                matches!(pre, Some(Outcome::Success(5_000, ref out)) if out.len() == 32 && out[31] == 0),
                "pre-fork 0x0101 must reject extended scheme 0x{sid:04x} at 5,000 gas, got {pre:?}"
            );
        }
    }

    // Positive verification on SLH-DSA-SHA2-256f (0x000f, 49,856 B signature > 24 KiB pre-fork cap)
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256f>::slh_keygen_internal(
        &[0x44; 32],
        &[0x55; 32],
        &[0x66; 32],
    );
    let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256f> = sk.as_ref();
    let pk_bytes = vk.to_vec();
    let sig_bytes = sk.try_sign_with_context(msg, &[], None).unwrap().to_vec();
    assert_eq!(sig_bytes.len(), 49_856);
    let valid_input = encode_0101(0x000f, &pk_bytes, msg, &sig_bytes);
    let ok = post_row.call(&PQ_VERIFY, &valid_input, 10_000_000);
    assert!(
        matches!(ok, Some(Outcome::Success(_, ref out)) if out.len() == 32 && out[31] == 1),
        "valid 49,856 B SLH-DSA-SHA2-256f signature must return 1 post-fork, got {ok:?}"
    );

    // Malformed ABI & unknown scheme return 0 cleanly without revert
    let mal = post_row.call(&PQ_VERIFY, &[0u8; 31], 1_000_000);
    assert!(matches!(mal, Some(Outcome::Success(5_000, ref out)) if out[31] == 0));
    let unk = post_row.call(
        &PQ_VERIFY,
        &encode_0101(0x9999, &[1u8; 32], msg, &[2u8; 64]),
        1_000_000,
    );
    assert!(matches!(unk, Some(Outcome::Success(5_000, ref out)) if out[31] == 0));
}
