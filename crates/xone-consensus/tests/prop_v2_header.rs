#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Property group P1b (V2 header slice): one-field mutations of the seal and of the QC block info of
//! recorded geth-XDC V2 headers. The verdict is an inline model, not the code under test:
//!
//! - canonical XDPoSChain `verifyMsgSignature` (v2.7.1 `utils.go:234`, `hasLowS`; the geth-XDC pin
//!   does not check this, xOneRS is stricter): a seal whose `s` is above half the
//!   curve order is refused, although its `(r, N-s, v^1)` twin recovers the same signer;
//! - pin `VerifyBlockInfo` (`utils.go:628-633`): the QC of a header must certify the parent, by hash
//!   and by number (the QC of the grandparent is refused although its signatures are valid);
//! - pin `verifyNoUnsealedFields` (`xdpos.go:766`): a V2 header carrying any optional Ethereum field
//!   (withdrawals root, blob gas, beacon root, requests hash, access list hash, slot number) is
//!   refused although its seal covers it.
//!
//! A stand-in key is the only masternode, so QC signatures and seal are valid unless the edit
//! breaks them. The unedited twin must pass (the recorded verdict).

#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::{Signature, SigningKey};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use vector::Vector;
use xone_consensus::v2::cert;
use xone_consensus::verify::{Context, HeaderVerifier, V2Context};
use xone_primitives::Header;

fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

fn vectors() -> Vec<Vector> {
    {
        let mut out = vec![];
        for net in ["apothem", "net2040"] {
            let all: Vec<Vector> =
                vector::load_file(&vector::vectors_dir().join(format!("valid/{net}.jsonl")));
            for v in all.into_iter().filter(|v| v.class == "v2") {
                let spec = vector::spec_of(&v);
                let sw = spec.xdpos.v2.as_ref().unwrap().switch_block;
                if header_of(&v.parent).number > sw + 1 && header_of(&v.parent).number > 2 {
                    out.push(v);
                }
            }
        }
        out
    }
}

fn sign_with(key: &SigningKey, digest: &B256) -> Bytes {
    let (sig, id) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut b = sig.to_bytes().to_vec();
    b.push(id.to_byte());
    b.into()
}

fn address_of(key: &SigningKey) -> Address {
    let point = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

/// The `(r, N-s, v^1)` twin of a seal.
fn twin(seal: &[u8]) -> Bytes {
    let sig = Signature::from_slice(&seal[..64]).unwrap();
    let (r, s) = sig.split_scalars();
    let mut out = Signature::from_scalars(r.to_bytes(), (-s).to_bytes())
        .unwrap()
        .to_bytes()
        .to_vec();
    out.push(seal[64] ^ 1);
    out.into()
}

/// geth `hasLowS`, from the signature bytes alone.
fn model_low_s(seal: &[u8]) -> bool {
    Signature::from_slice(&seal[..64])
        .unwrap()
        .normalize_s()
        .is_none()
}

#[test]
fn a_mutated_v2_seal_or_qc_info_gets_the_verdict_of_the_geth_rule() {
    let vs = &vectors();
    assert!(vs.len() >= 20, "{} V2 vectors", vs.len());
    let key = SigningKey::from_slice(&keccak256(b"p1b-v2-header")[..]).unwrap();
    let me = address_of(&key);
    // (vector, high-S twin?, QC hash: 0 parent / 1 grandparent / 2 other, QC number: 0 parent / 1 below / 2 above,
    // unsealed field: 0 none / 1..=7 one optional Ethereum field set)
    let strat = (0..vs.len(), any::<bool>(), 0u8..3, 0u8..3, 0u8..8);
    let mut runner = TestRunner::new(Config {
        cases: 1000,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&strat, |(vi, high, hash, num, unsealed)| {
            let v = &vs[vi];
            let spec = vector::spec_of(v);
            let (h, parent) = (header_of(&v.header), header_of(&v.parent));
            let mut extra = h.extra_fields_v2().unwrap();
            let info = &mut extra.quorum_cert.proposed_block_info;
            info.hash = match hash {
                0 => parent.hash(),
                1 => parent.parent_hash,
                _ => B256::repeat_byte(0x5a),
            };
            info.number = match num {
                0 => parent.number,
                1 => parent.number - 1,
                _ => parent.number + 1,
            };
            let qc = &mut extra.quorum_cert;
            qc.signatures = vec![sign_with(&key, &cert::qc_digest(qc))];
            let mut m = h.clone();
            m.extra_data = extra.encode_extra().into();
            m.coinbase = me;
            match unsealed {
                1 => m.withdrawals_hash = Some(B256::repeat_byte(1)),
                2 => m.blob_gas_used = Some(0),
                3 => m.excess_blob_gas = Some(0),
                4 => m.parent_beacon_root = Some(B256::ZERO),
                5 => m.requests_hash = Some(B256::repeat_byte(2)),
                6 => m.block_access_list_hash = Some(B256::repeat_byte(3)),
                7 => m.slot_number = Some(1),
                _ => {}
            }
            m.validator = sign_with(&key, &spec.v2_sig_hash(&m));
            if high {
                m.validator = twin(&m.validator);
            }
            let ctx = V2Context {
                masternodes: vec![me],
                parent_masternodes: Some(vec![me]),
                penalties: v.context.penalties.clone(),
                next_validators: Vec::new(),
                parent_epoch_switch: v.context.parent_epoch_switch.unwrap(),
                pq_keys: Default::default(),
            };
            let got = HeaderVerifier::new(&spec)
                .verify(&m, &parent, v.context.now, &Context::V2(ctx))
                .is_ok();
            let want = model_low_s(&m.validator) && hash == 0 && num == 0 && unsealed == 0;
            prop_assert_eq!(
                got,
                want,
                "{} high {} hash {} number {} unsealed {}",
                v.id,
                high,
                hash,
                num,
                unsealed
            );
            Ok(())
        })
        .unwrap();
}
